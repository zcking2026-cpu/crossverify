package intel

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	maxWorkflowScanFiles        = 250
	maxWorkflowFileBytes        = 256 * 1024
	maxWorkflowTraversalHops    = 3
	maxWorkflowItems            = 30
	maxWorkflowGaps             = 25
	maxWorkflowSchemaInfraPaths = 25
)

type wfBranchFrame struct {
	GroupID      int
	Arm          int
	ExitsEarly   bool
	InLoop       bool
	Conditional  bool
	OwnerFuncKey string
	InvocationID int
	StartOrder   int
	EndOrder     int
}

type wfOrderStep struct {
	FuncKey      string
	InvocationID int
	Order        int
}

type wfCallSite struct {
	FuncKey    string
	Name       string
	Line       int
	Order      int
	OrderStack []wfOrderStep
	BranchPath []wfBranchFrame
}

type wfCalleeSite struct {
	RawName     string
	ResolvedKey string
	Line        int
	Order       int
	BranchPath  []wfBranchFrame
}

type wfDiscardedError struct {
	Kind               string // ignored_err | empty_catch | except_pass
	Call               string
	Line               int
	VerifiedExactError bool
}

type wfStatusMutation struct {
	Entity          string
	FieldName       string
	FromState       string
	ToState         string
	IsDynamicTo     bool
	EntityHeuristic bool
	Line            int
	Guarded         bool
	GuardExpr       string
}

type wfRMWSite struct {
	Target string
	Line   int
}

type wfFuncFact struct {
	Key                     string
	Name                    string
	Receiver                string
	Module                  string
	PkgKey                  string
	Path                    string
	Line                    int
	EndLine                 int
	Lang                    string
	IsExported              bool
	IsConstructor           bool
	IsGetter                bool
	IsHTTPHandler           bool
	HTTPMethod              string
	RoutePath               string
	ParamTypes              []string
	ReturnTypes             []string
	ReturnsError            bool
	HasErrorProp            bool
	HasTxBoundary           bool
	HasRollbackOrComp       bool
	HasIdempotencyGuard     bool
	HasLockOrCAS            bool
	HasTimeout              bool
	HasRetryOrRecovery      bool
	StatusGuardExpr         string
	StatusMutations         []wfStatusMutation
	DiscardedErrors         []wfDiscardedError
	WriteCalls              []wfCallSite
	ReadCalls               []wfCallSite
	OutboundHTTPCalls       []wfCallSite
	ExternalServiceCalls    []wfCallSite
	AsyncSites              []wfCallSite
	RMWRaceMutations        []wfRMWSite
	UncheckedAfterState     []wfCallSite
	RawCalls                []string
	LocalCallees            []string
	LocalCalleeSites        []wfCalleeSite
	HasUnresolvedCall       bool
	HasInterfaceCall        bool
	HasDynamicCall          bool
	HasDynamicStateMutation bool
	HasAsyncBoundary        bool
	HasExternalServiceCall  bool
	HasAmbiguousControlFlow bool
	HasORMHook              bool
	HasDIContainer          bool
	HasEventDrivenBoundary  bool
	HasFrameworkLifecycle   bool
	HasDynamicRouting       bool
	HasCrossLangTransaction bool
	ExtraBoundaries         map[string]bool
	FromGoAST               bool
	Stale                   bool
}

func (ff *wfFuncFact) addBoundaryTag(tag string) {
	if ff == nil || strings.TrimSpace(tag) == "" {
		return
	}
	if ff.ExtraBoundaries == nil {
		ff.ExtraBoundaries = map[string]bool{}
	}
	ff.ExtraBoundaries[tag] = true
}

type wfEnumFact struct {
	Name         string
	Module       string
	PkgKey       string
	Path         string
	Line         int
	Lang         string
	States       []string
	StateAliases map[string]string // lower/canonical state token -> declared symbol/literal
	FromGoAST    bool
}

type wfEntityFact struct {
	Name         string
	Module       string
	PkgKey       string
	Path         string
	Line         int
	Lang         string
	Fields       []string
	StatusFields []string
	FieldTypes   map[string]string
	FromGoAST    bool
}

type goFuncSig struct {
	params  []string
	results []string
}

type goStructInfo struct {
	fields   map[string]string
	embedded []string
}

type goInterfaceInfo struct {
	methods     map[string]goFuncSig
	hasEmbedded bool
}

type goFileImport struct {
	importPath    string
	explicitAlias bool
}

type goPackageInfo struct {
	pkgKey                    string
	module                    string
	pkgName                   string
	interfaces                map[string]goInterfaceInfo
	structs                   map[string]goStructInfo
	funcs                     map[string]goFuncSig
	methods                   map[string]goFuncSig // TypeName.MethodName -> sig
	pkgVars                   map[string]string
	pkgVarHasHTTPTimeout      map[string]bool
	structFieldHasHTTPTimeout map[string]bool // StructType.FieldName -> true
	definedTypes              map[string]bool
	declaredIdents            map[string]bool
}

type wfWorkspaceState struct {
	coverageIncomplete             bool
	otherCoverageIncomplete        bool
	hasUninspectedSchemaOrInfra    bool
	schemaOrInfraMayAffectWorkflow bool
	scannedFiles                   int
	staleFiles                     map[string]bool
	fileLineCounts                 map[string]int
	funcsByKey                     map[string]*wfFuncFact
	funcsByName                    map[string][]*wfFuncFact
	funcsByModuleName              map[string][]*wfFuncFact
	entities                       []*wfEntityFact
	enums                          []*wfEnumFact
	transitions                    []wfTransitionFact
	interfaceTypes                 map[string]bool
	qualifiedInterfaces            map[string]bool
	pkgQualifiedInterfaces         map[string]map[string]bool
	pkgInterfaces                  map[string]map[string]bool
	goPackages                     map[string]*goPackageInfo
	moduleHasORMHook               map[string]bool
	moduleHasEventDriven           map[string]bool
	moduleHasFrameworkLifecycle    map[string]bool
	moduleHasDynamicRouting        map[string]bool
	moduleHasDIContainer           map[string]bool
	moduleHasCrossLangTx           map[string]bool
	abstained                      map[string]bool
	abstainedReasons               map[string]string
	warnings                       []string
	nextBranchGroupID              int
	scannedByLanguage              map[string]int
	parseFailuresTotal             int
	parseFailuresByLang            map[string]int
	unresolvedCallSiteCount        int
	interfaceCallCount             int
	dynamicCallCount               int
	asyncBoundaryCount             int
	externalServiceCount           int
	truncatedChainCount            int
	outputTruncated                bool
}

func (st *wfWorkspaceState) allocBranchGroupID() int {
	st.nextBranchGroupID++
	return st.nextBranchGroupID
}

type wfTransitionFact struct {
	Entity          string
	FieldName       string
	FromState       string
	ToState         string
	IsDynamicTo     bool
	EntityHeuristic bool
	FuncKey         string
	TriggerSymbol   string
	GuardSummary    string
	Module          string
	Path            string
	Line            int
	Lang            string
	Guarded         bool
	FromGoAST       bool
}

func (st *wfWorkspaceState) abstain(detector string) {
	st.abstainReason(detector, "")
}

func (st *wfWorkspaceState) abstainReason(detector, reason string) {
	if st.abstained == nil {
		st.abstained = map[string]bool{}
	}
	st.abstained[detector] = true
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return
	}
	if st.abstainedReasons == nil {
		st.abstainedReasons = map[string]string{}
	}
	existing := strings.TrimSpace(st.abstainedReasons[detector])
	if existing == "" {
		st.abstainedReasons[detector] = reason
		return
	}
	parts := strings.Split(existing, ",")
	for _, p := range parts {
		if strings.TrimSpace(p) == reason {
			return
		}
	}
	parts = append(parts, reason)
	sort.Strings(parts)
	st.abstainedReasons[detector] = strings.Join(parts, ",")
}

func (st *wfWorkspaceState) incompleteCoverageReason() string {
	if st.schemaOrInfraMayAffectWorkflow {
		if !st.otherCoverageIncomplete {
			return "schema_or_infra_may_affect_workflow"
		}
		return "incomplete_coverage,schema_or_infra_may_affect_workflow"
	}
	return "incomplete_coverage"
}

func (st *wfWorkspaceState) addQualifiedInterface(pkgOrMod, ifaceName string) {
	pkgOrMod = strings.TrimSpace(pkgOrMod)
	ifaceName = strings.TrimSpace(ifaceName)
	if pkgOrMod == "" || ifaceName == "" {
		return
	}
	if st.qualifiedInterfaces == nil {
		st.qualifiedInterfaces = map[string]bool{}
	}
	st.qualifiedInterfaces[pkgOrMod+"."+ifaceName] = true
	if st.pkgQualifiedInterfaces == nil {
		st.pkgQualifiedInterfaces = map[string]map[string]bool{}
	}
	if st.pkgQualifiedInterfaces[pkgOrMod] == nil {
		st.pkgQualifiedInterfaces[pkgOrMod] = map[string]bool{}
	}
	st.pkgQualifiedInterfaces[pkgOrMod][ifaceName] = true
}

func (st *wfWorkspaceState) markModuleFlag(m *map[string]bool, mod string) {
	if strings.TrimSpace(mod) == "" {
		return
	}
	if *m == nil {
		*m = map[string]bool{}
	}
	(*m)[mod] = true
}

func (st *wfWorkspaceState) recordParseFailure(lang string) {
	st.coverageIncomplete = true
	st.parseFailuresTotal++
	if lang == "" {
		lang = "unknown"
	}
	if st.parseFailuresByLang == nil {
		st.parseFailuresByLang = map[string]int{}
	}
	st.parseFailuresByLang[lang]++
}

func (st *wfWorkspaceState) ensureGoPackage(pkgKey, modDir, pkgName string) *goPackageInfo {
	if st.goPackages == nil {
		st.goPackages = map[string]*goPackageInfo{}
	}
	if pkg, ok := st.goPackages[pkgKey]; ok {
		return pkg
	}
	pkg := &goPackageInfo{
		pkgKey:                    pkgKey,
		module:                    modDir,
		pkgName:                   pkgName,
		interfaces:                map[string]goInterfaceInfo{},
		structs:                   map[string]goStructInfo{},
		funcs:                     map[string]goFuncSig{},
		methods:                   map[string]goFuncSig{},
		pkgVars:                   map[string]string{},
		pkgVarHasHTTPTimeout:      map[string]bool{},
		structFieldHasHTTPTimeout: map[string]bool{},
		definedTypes:              map[string]bool{},
		declaredIdents:            map[string]bool{},
	}
	st.goPackages[pkgKey] = pkg
	return pkg
}

func isWorkflowCodeFile(relPath string) bool {
	ext := strings.ToLower(path.Ext(normalizeSlashPath(relPath)))
	switch ext {
	case ".go", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".py":
		return true
	default:
		return false
	}
}

// unsupportedRuntimeLanguageExts enumerates non-Go/TS/JS/Python runtime source file
// extensions. Every legacy runtime extension from isUnsupportedWorkflowCodeFile is preserved
// here and strictly disjoint from schemaOrInfraFileExts.
var unsupportedRuntimeLanguageExts = map[string]bool{
	".java": true, ".kt": true, ".kts": true, ".scala": true, ".groovy": true,
	".rs": true, ".rb": true, ".cs": true, ".fs": true, ".vb": true, ".php": true,
	".swift": true, ".m": true, ".mm": true, ".c": true, ".cc": true, ".cpp": true, ".cxx": true,
	".h": true, ".hh": true, ".hpp": true, ".hxx": true,
	".ex": true, ".exs": true, ".erl": true, ".hrl": true, ".hs": true, ".clj": true, ".cljs": true,
	".lua": true, ".r": true, ".jl": true, ".dart": true, ".zig": true, ".nim": true,
	".pl": true, ".pm": true,
	".vue": true, ".svelte": true, ".astro": true, ".sol": true,
}

// schemaOrInfraFileExts enumerates schema, IDL, infrastructure-as-code, and shell script
// extensions separated from runtime languages so declarative schema/IDL files cap epistemic
// tiers below CONFIRMED without causing a blind global abstention cliff on Go/TS/Python code.
var schemaOrInfraFileExts = map[string]bool{
	".sql": true, ".proto": true, ".graphql": true, ".gql": true,
	".sh": true, ".bash": true, ".zsh": true, ".ps1": true,
	".tf": true, ".hcl": true, ".prisma": true,
}

var executableInfraScriptExts = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".ps1": true,
}

var (
	// wfSQLTriggerOrProcRe matches executable SQL routine/trigger headers after comment stripping
	// and string-interior masking (e.g. CREATE DEFINER='root'@'localhost' TRIGGER,
	// CREATE [OR REPLACE] [TEMP|TEMPORARY] FUNCTION, CREATE [OR REPLACE] PROCEDURE,
	// CREATE [CONSTRAINT|EVENT] TRIGGER, CREATE [OR ALTER] PROCEDURE|FUNCTION|TRIGGER).
	wfSQLTriggerOrProcRe = regexp.MustCompile(
		`(?i)\bCREATE\s+` +
			`(?:(?:` +
			`OR\s+(?:REPLACE|ALTER)` +
			`|DEFINER\s*=\s*(?:CURRENT_USER(?:\s*\(\s*\))?|(?:(?:'[^']*'|` + "`[^`]*`" + `|"[^"]*"|[A-Za-z0-9_.%$-]+)(?:\s*@\s*(?:'[^']*'|` + "`[^`]*`" + `|"[^"]*"|[A-Za-z0-9_.%$-]+))?))` +
			`|TEMP(?:ORARY)?` +
			`|CONSTRAINT` +
			`|EVENT` +
			`|AGGREGATE` +
			`|(?:NON)?EDITIONABLE` +
			`|SECURE` +
			`|EXTERNAL` +
			`)\s+)*` +
			`(?:TRIGGER|FUNCTION|PROCEDURE)\b`,
	)
	// wfSQLDoBlockRe matches PostgreSQL anonymous DO code blocks (DO $$ ... $$, DO $tag$ ... $tag$, DO '...', DO LANGUAGE ...).
	wfSQLDoBlockRe = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_$.])DO\s+(?:LANGUAGE\s+(?:'[^']*'|"[^"]*"|[A-Za-z_][A-Za-z0-9_]*)\s+)?(?:\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$|[Ee]?')`,
	)
)

func isUnsupportedRuntimeLanguageFile(relPath string) bool {
	ext := strings.ToLower(path.Ext(normalizeSlashPath(relPath)))
	return unsupportedRuntimeLanguageExts[ext]
}

func isSchemaOrInfraFile(relPath string) bool {
	ext := strings.ToLower(path.Ext(normalizeSlashPath(relPath)))
	return schemaOrInfraFileExts[ext]
}

func isExecutableInfraScriptFile(relPath string) bool {
	ext := strings.ToLower(path.Ext(normalizeSlashPath(relPath)))
	return executableInfraScriptExts[ext]
}

func isSQLIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func matchSQLDollarQuoteTag(s []byte, i int) (string, bool) {
	if i >= len(s) || s[i] != '$' {
		return "", false
	}
	if i > 0 && isSQLIdentByte(s[i-1]) {
		return "", false
	}
	j := i + 1
	if j < len(s) && s[j] == '$' {
		return "$$", true
	}
	if j >= len(s) || !((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || s[j] == '_') {
		return "", false
	}
	j++
	for j < len(s) && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9') || s[j] == '_') {
		j++
	}
	if j < len(s) && s[j] == '$' {
		return string(s[i : j+1]), true
	}
	return "", false
}

// stripSQLComments removes single-line (`-- ...`) and ordinary block (`/* ... */`, including nested)
// SQL comments while unwrapping MySQL executable comments (`/*! ... */`, `/*!50003 ... */`) and
// preserving single-quoted string literals (`'...'`, `E'...'`), quoted identifiers
// (`"..."`, `` `...` ``), and PostgreSQL dollar-quoted strings.
func stripSQLComments(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var out strings.Builder
	out.Grow(len(data))
	n := len(data)
	execCommentDepth := 0
	for i := 0; i < n; {
		b := data[i]
		if b == '-' && i+1 < n && data[i+1] == '-' {
			i += 2
			for i < n && data[i] != '\n' {
				i++
			}
			if i < n && data[i] == '\n' {
				out.WriteByte('\n')
				i++
			} else {
				out.WriteByte(' ')
			}
			continue
		}
		if b == '/' && i+1 < n && data[i+1] == '*' {
			if i+2 < n && data[i+2] == '!' {
				// MySQL executable/versioned comment (`/*! ... */` or `/*!50003 ... */`):
				// unwrap the opening marker + optional version digits into a space so SQL
				// tokens inside (such as mysqldump triggers/functions) remain visible, while
				// continuing to parse quotes and ordinary comments inside.
				i += 3
				for i < n && data[i] >= '0' && data[i] <= '9' {
					i++
				}
				execCommentDepth++
				out.WriteByte(' ')
				continue
			}
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if data[i] == '/' && i+1 < n && data[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if data[i] == '*' && i+1 < n && data[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			out.WriteByte(' ')
			continue
		}
		if execCommentDepth > 0 && b == '*' && i+1 < n && data[i+1] == '/' {
			execCommentDepth--
			out.WriteByte(' ')
			i += 2
			continue
		}
		if b == '\'' {
			escapeBackslash := i > 0 && (data[i-1] == 'E' || data[i-1] == 'e') && (i == 1 || !isSQLIdentByte(data[i-2]))
			out.WriteByte(b)
			i++
			for i < n {
				c := data[i]
				out.WriteByte(c)
				if escapeBackslash && c == '\\' && i+1 < n {
					i++
					out.WriteByte(data[i])
					i++
					continue
				}
				if c == '\'' {
					if i+1 < n && data[i+1] == '\'' {
						out.WriteByte(data[i+1])
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		if b == '"' || b == '`' {
			quote := b
			out.WriteByte(b)
			i++
			for i < n {
				c := data[i]
				out.WriteByte(c)
				if c == quote {
					if i+1 < n && data[i+1] == quote {
						out.WriteByte(data[i+1])
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		if b == '$' {
			if tag, ok := matchSQLDollarQuoteTag(data, i); ok {
				out.WriteString(tag)
				i += len(tag)
				for i < n {
					if data[i] == '$' && i+len(tag) <= n && string(data[i:i+len(tag)]) == tag {
						out.WriteString(tag)
						i += len(tag)
						break
					}
					out.WriteByte(data[i])
					i++
				}
				continue
			}
		}
		out.WriteByte(b)
		i++
	}
	return out.String()
}

// blankSQLStringInteriors empties the interior of single-quoted and dollar-quoted literals
// while preserving their outer delimiters so headers like `DO '...'`, `DO $$ ... $$`, and
// `CREATE DEFINER='root'@'localhost' TRIGGER` still match while prose inside string literals
// does not falsely classify declarative DDL as executable routines.
func blankSQLStringInteriors(sql string) string {
	if sql == "" {
		return ""
	}
	data := []byte(sql)
	var out strings.Builder
	out.Grow(len(data))
	n := len(data)
	for i := 0; i < n; {
		b := data[i]
		if b == '\'' {
			escapeBackslash := i > 0 && (data[i-1] == 'E' || data[i-1] == 'e') && (i == 1 || !isSQLIdentByte(data[i-2]))
			out.WriteByte('\'')
			i++
			for i < n {
				c := data[i]
				if escapeBackslash && c == '\\' && i+1 < n {
					i += 2
					continue
				}
				if c == '\'' {
					if i+1 < n && data[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			out.WriteByte('\'')
			continue
		}
		if b == '"' || b == '`' {
			quote := b
			out.WriteByte(b)
			i++
			for i < n {
				c := data[i]
				out.WriteByte(c)
				if c == quote {
					if i+1 < n && data[i+1] == quote {
						out.WriteByte(data[i+1])
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		if b == '$' {
			if tag, ok := matchSQLDollarQuoteTag(data, i); ok {
				out.WriteString(tag)
				i += len(tag)
				for i < n {
					if data[i] == '$' && i+len(tag) <= n && string(data[i:i+len(tag)]) == tag {
						i += len(tag)
						break
					}
					i++
				}
				out.WriteString(tag)
				continue
			}
		}
		out.WriteByte(b)
		i++
	}
	return out.String()
}

func sqlContainsWorkflowTriggerOrProc(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	stripped := stripSQLComments(data)
	if strings.TrimSpace(stripped) == "" {
		return false
	}
	masked := blankSQLStringInteriors(stripped)
	return wfSQLTriggerOrProcRe.MatchString(masked) || wfSQLDoBlockRe.MatchString(masked)
}

func isUnsupportedWorkflowCodeFile(relPath string) bool {
	return isUnsupportedRuntimeLanguageFile(relPath)
}

func workflowFileLanguage(relPath string) string {
	ext := strings.ToLower(path.Ext(normalizeSlashPath(relPath)))
	switch ext {
	case ".go":
		return "go"
	case ".ts", ".tsx", ".mts", ".cts":
		return "typescript"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".py":
		return "python"
	default:
		return strings.TrimPrefix(ext, ".")
	}
}

func isWorkflowTestFile(relPath string) bool {
	norm := strings.ToLower(normalizeSlashPath(relPath))
	base := path.Base(norm)
	if strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, "_test.py") ||
		strings.HasPrefix(base, "test_") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") {
		return true
	}
	return isTestFocusPath(norm)
}

func isGeneratedWorkflowFile(relPath string, data []byte) bool {
	lowPath := strings.ToLower(normalizeSlashPath(relPath))
	if strings.HasSuffix(lowPath, ".pb.go") ||
		strings.HasSuffix(lowPath, "_gen.go") ||
		strings.HasSuffix(lowPath, ".generated.ts") ||
		strings.HasSuffix(lowPath, ".generated.js") ||
		strings.HasSuffix(lowPath, ".d.ts") {
		return true
	}
	headLen := len(data)
	if headLen > 512 {
		headLen = 512
	}
	head := strings.ToLower(string(data[:headLen]))
	return strings.Contains(head, "code generated") && strings.Contains(head, "do not edit")
}

// AnalyzeBusinessWorkflows extracts domain entities, state machines/transitions,
// multi-hop business workflows (up to 3 hops), and 7 evidence-grounded gap classes
// strictly from the existing ProjectKnowledgeGraph + read-only Sandbox (INV-1, INV-13, F-004).
func AnalyzeBusinessWorkflows(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	focusPaths []string,
) *types.BusinessWorkflowMap {
	cov := &types.WorkflowScanCoverage{}
	res := &types.BusinessWorkflowMap{
		ScanCoverage: cov,
	}
	if sb == nil || g == nil {
		res.CoverageIncomplete = true
		res.Warnings = []string{"sandbox or knowledge graph unavailable"}
		return res
	}

	sensitiveFocusCount := 0
	for _, raw := range focusPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		norm := normalizeSlashPath(trimmed)
		if norm == "" || sb.IsSensitivePath(norm) || sb.IsSensitivePath(trimmed) {
			sensitiveFocusCount++
		}
	}
	safeFocus, hadSensitiveFocus := normalizeQueryTargetPaths(sb, focusPaths)
	if hadSensitiveFocus && sensitiveFocusCount == 0 {
		sensitiveFocusCount = 1
	}
	if hadSensitiveFocus {
		res.Warnings = appendUniqueWarning(res.Warnings, "filtered sensitive focus path from business workflow analysis")
	}

	unpurgedSensitiveInGraph := 0
	for gp := range g.Files {
		norm := normalizeSlashPath(gp)
		if norm != "" && sb.IsSensitivePath(norm) {
			unpurgedSensitiveInGraph++
		}
	}

	// Convention: focusPaths == nil => omitted (scan workspace);
	// focusPaths != nil && len(safeFocus) == 0 (empty slice, blank entries, dot, outside root, or all denied)
	// => explicit empty/invalid focus: fail closed with FocusInvalidOrEmpty=true, CoverageIncomplete=true, 0 files scanned.
	if focusPaths != nil && len(safeFocus) == 0 {
		cov.FocusInvalidOrEmpty = true
		cov.SkippedByDenyCount = sensitiveFocusCount + g.PurgedDeniedCount + unpurgedSensitiveInGraph
		res.CoverageIncomplete = true
		res.Warnings = appendUniqueWarning(res.Warnings, "no valid non-sensitive focus paths remained after filtering")
		return res
	}

	st := &wfWorkspaceState{
		staleFiles:                  map[string]bool{},
		fileLineCounts:              map[string]int{},
		funcsByKey:                  map[string]*wfFuncFact{},
		funcsByName:                 map[string][]*wfFuncFact{},
		funcsByModuleName:           map[string][]*wfFuncFact{},
		interfaceTypes:              map[string]bool{},
		qualifiedInterfaces:         map[string]bool{},
		pkgQualifiedInterfaces:      map[string]map[string]bool{},
		pkgInterfaces:               map[string]map[string]bool{},
		goPackages:                  map[string]*goPackageInfo{},
		moduleHasORMHook:            map[string]bool{},
		moduleHasEventDriven:        map[string]bool{},
		moduleHasFrameworkLifecycle: map[string]bool{},
		moduleHasDynamicRouting:     map[string]bool{},
		moduleHasDIContainer:        map[string]bool{},
		moduleHasCrossLangTx:        map[string]bool{},
		abstained:                   map[string]bool{},
		abstainedReasons:            map[string]string{},
		scannedByLanguage:           map[string]int{},
		parseFailuresByLang:         map[string]int{},
	}

	if !g.Complete || !g.AuthoritativeEnumeration || g.HintOnly || g.DenyPolicyDigest != sb.DenyPolicyDigest() {
		st.coverageIncomplete = true
	}
	for _, n := range g.Nodes {
		if n.Kind == types.NodeDataModel && strings.EqualFold(n.Metadata["type_kind"], "interface") && isSafeGraphNode(sb, n) {
			st.interfaceTypes[n.Name] = true
			if pkgName := strings.TrimSpace(n.Metadata["package"]); pkgName != "" {
				st.addQualifiedInterface(pkgName, n.Name)
			}
			if modDir := normalizeSlashPath(n.Module); modDir != "" && modDir != "." {
				if base := path.Base(modDir); base != "" && base != "." {
					st.addQualifiedInterface(base, n.Name)
				}
			}
		}
	}

	entries, walkStats, walkErr := sb.WalkWorkspaceFilesWithStats(maxWorkflowScanFiles)
	truncated := walkStats.TruncatedByBudget
	if walkErr != nil {
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, "live workspace walk failed during business workflow analysis")
	}
	if truncated {
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, "workspace file walk truncated at 250-file budget")
	}

	cov.SkippedByDenyCount = walkStats.ObservedDeniedCount + sensitiveFocusCount + g.PurgedDeniedCount + unpurgedSensitiveInGraph
	cov.DeniedSubtreePruned = walkStats.DeniedSubtreePruned
	if cov.SkippedByDenyCount > 0 || cov.DeniedSubtreePruned || g.PurgedDeniedCount > 0 {
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, "workflow scan excluded sensitive file(s) or directory subtree(s) under active deny policy")
	}

	allCandidates := map[string]bool{}
	walkCodeSet := make(map[string]bool, len(entries))
	for _, e := range entries {
		norm := normalizeSlashPath(e.RelPath)
		if norm == "" || norm == "." || sb.IsSensitivePath(norm) {
			continue
		}
		allCandidates[norm] = true
		if isWorkflowCodeFile(norm) {
			walkCodeSet[norm] = true
		}
		if _, indexed := g.Files[norm]; !indexed && isWorkflowCodeFile(norm) {
			st.coverageIncomplete = true
		}
	}
	for p := range g.Files {
		norm := normalizeSlashPath(p)
		if norm == "" || norm == "." || sb.IsSensitivePath(norm) {
			continue
		}
		allCandidates[norm] = true
		if !truncated && walkErr == nil && isWorkflowCodeFile(norm) && !walkCodeSet[norm] {
			st.coverageIncomplete = true
		}
	}
	for _, fp := range safeFocus {
		norm := normalizeSlashPath(fp)
		if norm != "" && norm != "." && !sb.IsSensitivePath(norm) && path.Ext(norm) != "" {
			allCandidates[norm] = true
		}
	}

	eligibleCode := map[string]bool{}
	var schemaOrInfraPaths []string
	candKeys := make([]string, 0, len(allCandidates))
	for p := range allCandidates {
		candKeys = append(candKeys, p)
	}
	sort.Strings(candKeys)
	for _, norm := range candKeys {
		if isUnsupportedRuntimeLanguageFile(norm) {
			cov.UnsupportedLanguageFileCount++
			continue
		}
		if isSchemaOrInfraFile(norm) {
			cov.SchemaOrInfraFileCount++
			cov.HasUninspectedSchemaOrInfra = true
			if len(schemaOrInfraPaths) < maxWorkflowSchemaInfraPaths {
				schemaOrInfraPaths = append(schemaOrInfraPaths, norm)
			}
			ext := strings.ToLower(path.Ext(norm))
			if isExecutableInfraScriptFile(norm) {
				cov.SchemaOrInfraMayAffectWorkflow = true
			} else if ext == ".sql" {
				sqlBytes, _, _, sqlTooLarge, sqlErr := sb.ReadWorkspaceBytesLimited(norm, maxWorkflowFileBytes)
				if sqlErr != nil || sqlTooLarge || sqlContainsWorkflowTriggerOrProc(sqlBytes) {
					cov.SchemaOrInfraMayAffectWorkflow = true
				}
			}
			continue
		}
		if isWorkflowCodeFile(norm) {
			if isWorkflowTestFile(norm) {
				cov.SkippedTestOrGeneratedCount++
				continue
			}
			eligibleCode[norm] = true
		}
	}
	if len(schemaOrInfraPaths) > 0 {
		cov.SchemaOrInfraPaths = schemaOrInfraPaths
	}

	// Build focus-first 250-file scan budget.
	scanList := make([]string, 0, maxWorkflowScanFiles)
	inScan := make(map[string]bool, maxWorkflowScanFiles)
	addScanPath := func(raw string) {
		norm := normalizeSlashPath(raw)
		if norm == "" || norm == "." || sb.IsSensitivePath(norm) || !isWorkflowCodeFile(norm) || isWorkflowTestFile(norm) {
			return
		}
		if inScan[norm] {
			return
		}
		if len(scanList) >= maxWorkflowScanFiles {
			st.coverageIncomplete = true
			return
		}
		inScan[norm] = true
		scanList = append(scanList, norm)
	}

	// 1. Focus paths get first claim on the 250-file budget.
	if len(safeFocus) > 0 {
		var focusCandidates []string
		seenCand := map[string]bool{}
		addCand := func(p string) {
			norm := normalizeSlashPath(p)
			if norm == "" || norm == "." || sb.IsSensitivePath(norm) || !isWorkflowCodeFile(norm) || isWorkflowTestFile(norm) {
				return
			}
			if !seenCand[norm] {
				seenCand[norm] = true
				focusCandidates = append(focusCandidates, norm)
			}
		}
		for _, fp := range safeFocus {
			if isWorkflowCodeFile(fp) {
				addCand(fp)
			}
			for _, e := range entries {
				if e.RelPath == fp || strings.HasPrefix(e.RelPath, fp+"/") {
					addCand(e.RelPath)
				}
			}
			for gp := range g.Files {
				norm := normalizeSlashPath(gp)
				if norm == fp || strings.HasPrefix(norm, fp+"/") {
					addCand(norm)
				}
			}
		}
		sort.Strings(focusCandidates)
		for _, fc := range focusCandidates {
			addScanPath(fc)
		}
	}

	// 2. Fill remaining budget deterministically from sorted live WalkWorkspaceFiles.
	for _, e := range entries {
		addScanPath(e.RelPath)
	}
	for norm := range eligibleCode {
		if !inScan[norm] {
			cov.SkippedByBudgetCount++
			st.coverageIncomplete = true
		}
	}
	if truncated && cov.SkippedByBudgetCount == 0 {
		cov.SkippedByBudgetCount = 1
	}

	type scannedPayload struct {
		path string
		data []byte
		sha  string
	}
	var goPayloads []wfGoSourcePayload
	var otherPayloads []scannedPayload
	for _, rel := range scanList {
		data, sha, relSlash, tooLarge, rerr := sb.ReadWorkspaceBytesLimited(rel, maxWorkflowFileBytes)
		if rerr != nil {
			cov.SkippedUnreadableCount++
			st.coverageIncomplete = true
			st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("unreadable file %s skipped", rel))
			continue
		}
		if tooLarge {
			cov.SkippedBySizeCount++
			st.coverageIncomplete = true
			st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("skipped oversized file %s (>256KiB)", rel))
			continue
		}
		norm := normalizeSlashPath(relSlash)
		if isGeneratedWorkflowFile(norm, data) {
			cov.SkippedTestOrGeneratedCount++
			continue
		}
		fs, indexed := g.Files[norm]
		if !indexed || !fs.ContentDigestVerified || fs.Stale || fs.HintReused || fs.ContentSHA256 == "" || fs.ContentSHA256 != sha {
			st.coverageIncomplete = true
			st.staleFiles[norm] = true
			cov.StaleFileCount++
		}
		st.scannedFiles++
		lang := workflowFileLanguage(norm)
		st.scannedByLanguage[lang]++
		st.fileLineCounts[norm] = 1 + strings.Count(string(data), "\n")
		if strings.EqualFold(path.Ext(norm), ".go") {
			goPayloads = append(goPayloads, wfGoSourcePayload{
				path:  norm,
				data:  data,
				stale: st.staleFiles[norm],
			})
		} else {
			otherPayloads = append(otherPayloads, scannedPayload{path: norm, data: data, sha: sha})
		}
	}

	// 3. Parse every scanned file cleanly into unified facts (2-pass Go AST for same-package visibility).
	if len(goPayloads) > 0 {
		st.extractAllGoWorkflowFacts(goPayloads)
	}
	for _, p := range otherPayloads {
		ext := strings.ToLower(path.Ext(p.path))
		switch ext {
		case ".ts", ".tsx", ".mts", ".cts":
			st.extractTSJSWorkflowFacts(p.path, p.data, "typescript", st.staleFiles[p.path])
		case ".js", ".jsx", ".mjs", ".cjs":
			st.extractTSJSWorkflowFacts(p.path, p.data, "javascript", st.staleFiles[p.path])
		case ".py":
			st.extractPythonWorkflowFacts(p.path, p.data, st.staleFiles[p.path])
		}
	}

	// Link resolved local calls across inspected functions.
	st.resolveLocalCallees()

	// Finalize completeness flags & warnings before gap detection so absence detectors respect all coverage gaps.
	if cov.UnsupportedLanguageFileCount > 0 {
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("skipped %d unsupported-language source file(s); cross-language workflow paths may be incomplete", cov.UnsupportedLanguageFileCount))
	}
	if st.parseFailuresTotal > 0 {
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("encountered %d syntax/parse anomaly across scanned files; coverage is incomplete", st.parseFailuresTotal))
	}
	if cov.SkippedByBudgetCount > 0 {
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("workflow scan budget (%d files) skipped %d additional candidate file(s)", maxWorkflowScanFiles, cov.SkippedByBudgetCount))
	}
	if cov.SkippedByDenyCount > 0 || cov.DeniedSubtreePruned || g.PurgedDeniedCount > 0 ||
		cov.UnsupportedLanguageFileCount > 0 || st.parseFailuresTotal > 0 ||
		cov.SkippedByBudgetCount > 0 || cov.SkippedBySizeCount > 0 || cov.SkippedUnreadableCount > 0 {
		st.coverageIncomplete = true
	}
	st.otherCoverageIncomplete = st.coverageIncomplete
	if cov.SchemaOrInfraFileCount > 0 {
		st.hasUninspectedSchemaOrInfra = true
		st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("observed %d schema/IDL/infra file(s); workflow completeness claims remain capped below CONFIRMED", cov.SchemaOrInfraFileCount))
	}
	if cov.SchemaOrInfraMayAffectWorkflow {
		st.schemaOrInfraMayAffectWorkflow = true
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, "observed executable script or SQL trigger/procedure file(s) that may affect workflow state outside scanned runtime code; absence detectors abstain conservatively")
	}

	// 4. Assemble Entities, StateTransitions, Workflows, and 7 Gaps.
	entities := st.buildBusinessEntities(safeFocus)
	transitions := st.buildBusinessStateTransitions(safeFocus)
	workflows := st.buildBusinessWorkflows(sb, g, safeFocus)
	gaps := st.detectWorkflowGaps(sb, g, safeFocus, workflows)

	cov.ScannedFileCount = st.scannedFiles
	if len(st.scannedByLanguage) > 0 {
		cov.ScannedByLanguage = st.scannedByLanguage
	}
	cov.TotalCandidateFiles = cov.ScannedFileCount +
		cov.SkippedTestOrGeneratedCount +
		cov.SkippedByBudgetCount +
		cov.SkippedBySizeCount +
		cov.SkippedUnreadableCount +
		cov.UnsupportedLanguageFileCount +
		cov.SchemaOrInfraFileCount
	cov.ParseFailuresTotal = st.parseFailuresTotal
	if len(st.parseFailuresByLang) > 0 {
		cov.ParseFailuresByLanguage = st.parseFailuresByLang
	}
	cov.UnresolvedCallSiteCount = st.unresolvedCallSiteCount
	cov.InterfaceCallCount = st.interfaceCallCount
	cov.DynamicCallCount = st.dynamicCallCount
	cov.AsyncBoundaryCount = st.asyncBoundaryCount
	cov.ExternalServiceCallCount = st.externalServiceCount
	cov.TruncatedChainCount = st.truncatedChainCount
	cov.OutputTruncated = st.outputTruncated
	if len(st.abstainedReasons) > 0 {
		cov.AbstainedByDetector = cloneStringMap(st.abstainedReasons)
	}

	res.Entities = entities
	res.StateTransitions = transitions
	res.Workflows = workflows
	res.Gaps = gaps
	res.CoverageIncomplete = st.coverageIncomplete
	res.ScannedFileCount = st.scannedFiles
	for k := range st.abstained {
		res.AbstainedDetectors = append(res.AbstainedDetectors, k)
	}
	sort.Strings(res.AbstainedDetectors)
	for _, w := range st.warnings {
		res.Warnings = appendUniqueWarning(res.Warnings, redactText(w))
	}
	sort.Strings(res.Warnings)
	return res
}

// -----------------------------------------------------------------------------
// Domain Classification & Utility Helpers
// -----------------------------------------------------------------------------

var wfStatusFieldNames = map[string]bool{
	"status": true, "state": true, "stage": true, "phase": true,
	"workflow_state": true, "workflowstate": true, "order_status": true,
	"orderstatus": true, "payment_status": true, "paymentstatus": true,
	"task_status": true, "taskstatus": true, "invoice_status": true,
}

var wfDomainEntityTokens = map[string]bool{
	"order": true, "invoice": true, "payment": true, "inventory": true,
	"subscription": true, "account": true, "booking": true, "shipment": true,
	"refund": true, "transfer": true, "reservation": true, "task": true,
	"workflow": true, "wallet": true, "ledger": true, "cart": true,
	"checkout": true, "ticket": true, "claim": true, "dispute": true,
	"balance": true, "quota": true, "stock": true, "payout": true,
}

var wfRecoveryStateTokens = []string{
	"cancelled", "canceled", "refunded", "expired", "failed",
	"rolled_back", "rolledback", "voided", "aborted", "rejected", "reverted",
}

var wfPersistenceOrExternalCallNames = map[string]bool{
	"save": true, "create": true, "createmany": true, "insert": true, "update": true,
	"updates": true, "updatemany": true, "updatecolumn": true, "updatecolumns": true,
	"delete": true, "deletemany": true,
	"exec": true, "execute": true, "execcontext": true, "writefile": true,
	"publish": true, "publish_event": true, "produce": true, "enqueue": true,
	"sendmessage": true, "send_message": true,
	"charge": true, "refund": true, "transfer": true,
	"persist": true, "debit": true, "credit": true, "upsert": true,
	"post": true, "put": true,
}

var wfReadStoreCallNames = map[string]bool{
	"get": true, "load": true, "find": true, "fetch": true, "read": true,
	"lookup": true, "queryrow": true, "query": true, "select": true,
	"get_by_id": true, "find_by_id": true, "load_by_id": true,
}

var wfRMWFieldTokens = map[string]bool{
	"balance": true, "stock": true, "qty": true, "quantity": true,
	"quota": true, "inventory": true, "available": true, "credits": true,
	"amount": true, "status": true, "state": true, "count": true,
	"reserved": true, "spent": true,
}

var wfKnownBenignCallPrefixes = map[string]bool{
	"errors": true, "fmt": true, "strings": true, "strconv": true,
	"bytes": true, "time": true, "math": true, "sort": true, "path": true,
	"filepath": true, "json": true, "log": true, "slog": true, "context": true,
	"unicode": true, "utf8": true, "regexp": true, "io": true, "http": true,
	"console": true, "JSON": true, "Math": true, "Object": true, "Array": true,
	"String": true, "Number": true, "Date": true, "Map": true,
	"Set": true, "Error": true, "TypeError": true, "ValueError": true,
	"RuntimeError": true, "KeyError": true, "logging": true, "typing": true,
	"dataclasses": true, "enum": true,
}

var wfKnownBenignCallNames = map[string]bool{
	"len": true, "cap": true, "make": true, "new": true, "append": true,
	"copy": true, "delete": true, "panic": true, "recover": true, "print": true,
	"println": true, "close": true, "str": true, "int": true, "float": true,
	"bool": true, "list": true, "dict": true, "set": true, "tuple": true,
	"sorted": true, "enumerate": true, "range": true, "isinstance": true,
	"hasattr": true, "super": true,
	"type": true, "parseint": true, "parsefloat": true, "trim": true,
	"tolowercase": true, "touppercase": true, "push": true, "join": true,
	"split": true, "slice": true, "map": true, "filter": true, "reduce": true,
	"foreach": true, "includes": true, "keys": true, "values": true,
	"writeheader": true, "header": true, "error": true, "status": true,
	"marshal": true, "unmarshal": true, "encode": true, "decode": true,
	"maxbytesreader": true, "limitreader": true, "readall": true,
}

func isStatusFieldName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	if wfStatusFieldNames[low] {
		return true
	}
	return strings.HasSuffix(low, "_status") ||
		strings.HasSuffix(low, "_state") ||
		strings.HasSuffix(name, "Status") ||
		strings.HasSuffix(name, "State")
}

func isBusinessDomainFieldName(name string) bool {
	if isStatusFieldName(name) {
		return true
	}
	for _, tok := range splitIdentifierTokens(name) {
		if wfDomainEntityTokens[tok] {
			return true
		}
	}
	return false
}

func isBusinessEntityTypeName(name string, fields []string, statusFields []string) bool {
	if len(statusFields) > 0 {
		return true
	}
	if len(fields) < 2 {
		return false
	}
	hasDomainName := false
	for _, tok := range splitIdentifierTokens(name) {
		if wfDomainEntityTokens[tok] && tok != "amount" {
			hasDomainName = true
			break
		}
	}
	if !hasDomainName {
		return false
	}
	for _, f := range fields {
		if isBusinessDomainFieldName(f) {
			return true
		}
	}
	return false
}

func isLifecycleConstToken(low string) bool {
	if low == "" {
		return false
	}
	for _, tok := range []string{
		"pending", "paid", "shipped", "delivered", "completed", "active", "inactive",
		"queued", "running", "processing", "confirmed", "approved", "draft",
		"cancelled", "canceled", "refunded", "expired", "failed", "rolledback", "rolled_back",
		"voided", "aborted", "rejected", "reverted",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func isRecoveryStateName(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	for _, tok := range wfRecoveryStateTokens {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func canonicalStateToken(s string) string {
	low := strings.ToLower(strings.TrimSpace(strings.Trim(s, `"'`)))
	if dot := strings.LastIndexByte(low, '.'); dot >= 0 {
		low = low[dot+1:]
	}
	low = strings.TrimPrefix(low, "status_")
	low = strings.TrimPrefix(low, "state_")
	low = strings.TrimPrefix(low, "status")
	low = strings.TrimPrefix(low, "state")
	low = strings.Trim(low, "_- ")
	return low
}

func isConstructorFuncName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "__init__" || low == "constructor" {
		return true
	}
	for _, pref := range []string{"new", "init", "build", "make", "create", "createtask", "create_"} {
		if low == pref || strings.HasPrefix(low, pref) {
			// Ensure CreateOrder / NewOrder / InitState are treated as initializers.
			if pref == "create" && strings.Contains(low, "orupdate") {
				return false
			}
			return true
		}
	}
	return false
}

func isReadOnlyGetterName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(low, "checkout") {
		return false
	}
	for _, pref := range []string{
		"get", "load", "find", "fetch", "list", "read", "check", "is", "has",
		"can", "validate", "format", "parse", "compute", "calculate", "lookup",
		"__getattr__", "__dir__",
	} {
		if strings.HasPrefix(low, pref) {
			return true
		}
	}
	return false
}

func clearGetterFlagIfMutating(ff *wfFuncFact) {
	if ff == nil || !ff.IsGetter {
		return
	}
	hasMutatingHTTP := false
	for _, oc := range ff.OutboundHTTPCalls {
		lowOC := strings.ToLower(oc.Name)
		if !strings.HasPrefix(lowOC, "http.get") &&
			!strings.HasPrefix(lowOC, "requests.get") &&
			!strings.HasPrefix(lowOC, "httpx.get") &&
			!strings.HasPrefix(lowOC, "axios.get") &&
			!strings.HasPrefix(lowOC, "got.get") &&
			!strings.HasPrefix(lowOC, "resty.get") &&
			!strings.HasPrefix(lowOC, "fasthttp.get") {
			hasMutatingHTTP = true
			break
		}
	}
	if len(ff.StatusMutations) > 0 || len(ff.WriteCalls) > 0 || hasMutatingHTTP {
		ff.IsGetter = false
	}
}

func isBusinessWorkflowFuncName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{
		"checkout", "pay", "payment", "charge", "order", "transfer", "refund",
		"subscribe", "subscription", "booking", "book", "invoice", "cancel",
		"ship", "fulfill", "settle", "capture", "authorize", "confirm", "withdraw",
		"deposit", "reserve", "allocate", "transition", "submit", "approve", "place",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isIdempotencyKeywordText(text string) bool {
	low := strings.ToLower(text)
	for _, kw := range []string{
		"idempoten", "dedup", "dedup_key", "dedupkey", "request_id", "requestid",
		"event_id", "eventid", "message_id", "messageid", "msg_id", "msgid",
		"delivery_tag", "deliverytag", "correlation_id", "correlationid",
		"processed_events", "processedevents",
		"nonce", "on conflict", "on_conflict", "upsert", "if_not_exists",
		"if not exists", "already_exists", "alreadyexists", "unique",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isTxKeywordText(text string) bool {
	low := strings.ToLower(text)
	for _, kw := range []string{
		"begintx", "begin_tx", ".begin(", "withtx", "with_tx", "runintx",
		"run_in_tx", "transaction", "$transaction", "atomic", "db.tx",
		"session.begin", "begin_nested",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isRollbackOrCompKeywordText(text string) bool {
	low := strings.ToLower(text)
	for _, kw := range []string{
		"rollback", "compensat", "revert", "undo", "cleanup",
		".refund(", "refund(", ".cancel(", "cancel(", ".release(", "release(",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isLockOrCASKeywordText(text string) bool {
	low := strings.ToLower(text)
	for _, kw := range []string{
		".lock(", ".rlock(", "mutex", "rwmutex", "compareandswap", "compare_and_swap",
		"expected_version", "expectedversion", "for update", "for_update",
		"serializable", "optimistic", "synchronized", "with_lock", "acquire(",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isRetryRecoveryKeywordText(text string) bool {
	low := strings.ToLower(text)
	for _, kw := range []string{
		"retry", "retries", "backoff", "circuit", "breaker", "dlq",
		"dead_letter", "deadletter", "fallback", "max_attempts", "maxattempts",
		"max_retries", "maxretries", "autoretry_for", "retry_backoff",
		"acks_late", "ackslate", "redrivepolicy", "redrive_policy",
		"visibilitytimeout", "visibility_timeout",
		"basic_nack", "basic_reject", ".nack(", ".reject(", "nack(",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isTimeoutKeywordText(text string) bool {
	low := strings.ToLower(text)
	for _, kw := range []string{
		"withtimeout", "withdeadline", "timeout", "abortcontroller",
		"abortsignal", "signal:", "deadline", "responseheadertimeout",
		"tlshandshaketimeout", "expectcontinuetimeout",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isWriteSideEffectName(fullCall, leafName string) bool {
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	hasDot := strings.Contains(lowFull, ".")
	// Never treat Go's builtin map delete(m, k) or bare local flush/sync closures as storage writes.
	if !hasDot && (lowLeaf == "delete" || lowLeaf == "flush" || lowLeaf == "sync" || lowLeaf == "do" || lowLeaf == "send" || lowLeaf == "commit" || lowLeaf == "rollback") {
		return false
	}
	// Exclude in-memory loggers/formatters/buffers/encoders.
	for _, skipPref := range []string{
		"fmt.", "log.", "slog.", "logger.", "buf.", "b.", "sb.",
		"strings.", "bytes.", "h.", "hash.", "json.", "yaml.",
		"w.", "rw.", "res.", "sync.", "flag.", "flags.",
	} {
		if strings.HasPrefix(lowFull, skipPref) {
			return false
		}
	}
	if lowLeaf == "encode" || lowLeaf == "marshal" || lowLeaf == "writestring" || lowLeaf == "writebyte" || lowLeaf == "writeheader" {
		return false
	}
	if lowLeaf == "fetch" || lowFull == "got" {
		return true
	}
	if strings.HasPrefix(lowFull, "http.post") || strings.HasPrefix(lowFull, "http.postform") || strings.HasPrefix(lowFull, "http.do") ||
		strings.HasPrefix(lowFull, "requests.post") || strings.HasPrefix(lowFull, "requests.put") ||
		strings.HasPrefix(lowFull, "httpx.post") || strings.HasPrefix(lowFull, "httpx.put") ||
		strings.HasPrefix(lowFull, "axios.post") || strings.HasPrefix(lowFull, "axios.put") ||
		strings.HasPrefix(lowFull, "got.post") || strings.HasPrefix(lowFull, "got.put") ||
		strings.HasPrefix(lowFull, "undici.request") || strings.HasPrefix(lowFull, "undici.fetch") ||
		strings.HasPrefix(lowFull, "fasthttp.do") || strings.HasPrefix(lowFull, "fasthttp.post") ||
		strings.HasPrefix(lowFull, "resty.") {
		return true
	}
	if lowLeaf == "do" && hasDot {
		return strings.Contains(lowFull, "http.") || strings.Contains(lowFull, "client.") || strings.Contains(lowFull, "gateway.") || strings.Contains(lowFull, "api.") || strings.Contains(lowFull, "fasthttp.")
	}
	if hasDot && wfPersistenceOrExternalCallNames[lowLeaf] {
		return true
	}
	for _, pref := range []string{"save", "insert", "update", "charge", "refund", "transfer", "publish", "upsert", "writefile", "produce", "enqueue", "sendmessage"} {
		if strings.HasPrefix(lowLeaf, pref) && len(lowLeaf) > len(pref) {
			return true
		}
	}
	if hasDot && (strings.HasPrefix(lowLeaf, "delete") || strings.HasPrefix(lowLeaf, "exec")) && len(lowLeaf) > 4 {
		return true
	}
	return false
}

func isReadStoreCallName(fullCall, leafName string) bool {
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	if strings.HasPrefix(lowFull, "http.get") || strings.HasPrefix(lowFull, "requests.get") ||
		strings.HasPrefix(lowFull, "httpx.get") || strings.HasPrefix(lowFull, "got.get") ||
		strings.HasPrefix(lowFull, "fasthttp.get") || strings.HasPrefix(lowFull, "resty.get") {
		return false
	}
	if strings.HasPrefix(lowFull, "r.header.") || strings.HasPrefix(lowFull, "os.getenv") || strings.HasPrefix(lowFull, "flags.") {
		return false
	}
	if wfReadStoreCallNames[lowLeaf] {
		return true
	}
	for _, pref := range []string{"get", "load", "find", "fetch", "lookup", "read"} {
		if strings.HasPrefix(lowLeaf, pref) && len(lowLeaf) > len(pref) {
			// Require receiver prefix like store.GetOrder / repo.FindByID / db.LoadAccount.
			return strings.Contains(lowFull, ".")
		}
	}
	return false
}

func isOutboundHTTPClientCall(fullCall, leafName string) bool {
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	if lowLeaf == "fetch" || lowFull == "got" {
		return true
	}
	for _, pat := range []string{
		"http.get", "http.post", "http.postform", "http.head", "http.do", "http.defaultclient",
		"requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.request",
		"httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.patch", "httpx.request",
		"axios.get", "axios.post", "axios.put", "axios.delete", "axios.patch",
		"got.get", "got.post", "got.put", "got.delete", "got.patch", "got.head", "got.extend",
		"undici.request", "undici.fetch", "undici.stream",
		"resty.new", "fasthttp.do", "fasthttp.dotimeout", "fasthttp.get", "fasthttp.post",
		"aiohttp.clientsession",
	} {
		if strings.HasPrefix(lowFull, pat) {
			return true
		}
	}
	return false
}

func isExternalServiceSDKCall(fullCall, leafName, recvType string) bool {
	if isOutboundHTTPClientCall(fullCall, leafName) {
		return true
	}
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	lowRecv := strings.ToLower(strings.TrimSpace(recvType))
	if strings.HasPrefix(lowFull, "aws.") && (lowLeaf == "string" || lowLeaf == "int" || lowLeaf == "int64" || lowLeaf == "bool" || lowLeaf == "float64") {
		return false
	}
	for _, sdk := range []string{
		"grpc.", "kafka.", "nats.", "sqs.", "pubsub.", "redis.", "stripe.", "aws.",
		"resty.", "fasthttp.", "undici.", "got.", "aiohttp.", "sarama.", "sqsclient.",
		"stripeclient.", "rdb.", "nc.", "s3.", "sns.", "dynamodb.",
	} {
		if strings.HasPrefix(lowFull, sdk) {
			return true
		}
	}
	for _, tok := range []string{"grpc", "kafka", "nats", "sqs", "pubsub", "redis", "stripe", "aws", "resty", "fasthttp", "aiohttp"} {
		if strings.Contains(lowRecv, tok) {
			return true
		}
	}
	return false
}

func isEventDrivenCallName(fullCall, leafName string) bool {
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	switch lowLeaf {
	case "dispatchevent", "dispatch_event", "publishevent", "publish_event", "emitevent", "emit_event":
		return true
	case "emit":
		return strings.Contains(lowFull, ".")
	case "publish":
		if !strings.Contains(lowFull, ".") {
			return false
		}
		for _, tok := range []string{"bus", "event", "broker", "topic", "pubsub", "nats", "sns", "kafka", "amqp", "rabbit", "stream", "dispatch", "channel"} {
			if strings.Contains(lowFull, tok) {
				return true
			}
		}
	case "send", "send_robust":
		if !strings.Contains(lowFull, ".") {
			return false
		}
		for _, tok := range []string{"signal", "event", "bus"} {
			if strings.Contains(lowFull, tok) {
				return true
			}
		}
	case "dispatch":
		if !strings.Contains(lowFull, ".") {
			return false
		}
		for _, tok := range []string{"event", "bus", "signal"} {
			if strings.Contains(lowFull, tok) {
				return true
			}
		}
	}
	return strings.HasPrefix(lowFull, "eventbus.") ||
		strings.HasPrefix(lowFull, "event_bus.") ||
		strings.HasPrefix(lowFull, "bus.publish") ||
		strings.HasPrefix(lowFull, "emitter.emit") ||
		strings.HasPrefix(lowFull, "signal.send")
}

func isAsyncConsumerCallName(fullCall, leafName string) bool {
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	switch lowFull {
	case "channel.consume", "ch.consume", "consumer.run", "consumer.subscribe",
		"asynq.newservemux", "asynq.newtask", "producer.send", "queue.add":
		return true
	}
	if lowLeaf == "basic_consume" || lowLeaf == "consume" {
		for _, tok := range []string{"ch.", "channel.", "amqp", "consumer", "broker", "queue"} {
			if strings.Contains(lowFull, tok) {
				return true
			}
		}
	}
	if lowLeaf == "add" && strings.Contains(lowFull, "queue.") {
		return true
	}
	if lowLeaf == "send" && strings.Contains(lowFull, "producer.") {
		return true
	}
	if lowLeaf == "run" && strings.Contains(lowFull, "consumer.") {
		return true
	}
	if lowLeaf == "enqueue" && strings.Contains(lowFull, ".") {
		return true
	}
	return false
}

func isAsyncBoundaryCallName(fullCall, leafName string) bool {
	if isEventDrivenCallName(fullCall, leafName) || isAsyncConsumerCallName(fullCall, leafName) {
		return true
	}
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	switch lowFull {
	case "promise.all", "promise.race", "promise.allsettled", "promise.any",
		"settimeout", "setinterval", "setimmediate",
		"asyncio.create_task", "asyncio.gather", "asyncio.ensure_future",
		"threading.thread", "asynq.newtask", "asynq.newclient":
		return true
	}
	if lowLeaf == "add_task" || lowLeaf == "apply_async" || lowLeaf == "delay" || lowLeaf == "enqueue" {
		return strings.Contains(lowFull, ".")
	}
	if strings.Contains(lowFull, "celery") || strings.Contains(lowFull, "backgroundtasks") || strings.Contains(lowFull, "eventemitter") || strings.Contains(lowFull, "bullmq") {
		return true
	}
	return false
}

func isGoDIContainerCallName(fullCall, leafName string) bool {
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	switch lowFull {
	case "fx.invoke", "fx.provide", "fx.new", "fx.module", "fx.populate",
		"wire.build", "wire.bind", "wire.newset", "wire.struct", "wire.value",
		"dig.provide", "dig.invoke", "dig.new":
		return true
	}
	return false
}

func isFrameworkLifecycleCallName(fullCall, leafName string) bool {
	lowFull := strings.ToLower(strings.TrimSpace(fullCall))
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	switch lowFull {
	case "r.use", "router.use", "mux.use", "e.use", "echo.use", "app.use", "server.use",
		"gin.recovery", "http.timeouthandler", "middleware.timeout", "middleware.recoverer",
		"fastify.addhook", "app.add_middleware", "router.add_middleware",
		"grpc.withunaryinterceptor", "grpc.withchainunaryinterceptor":
		return true
	}
	if lowLeaf == "use" && strings.Contains(lowFull, ".") {
		for _, tok := range []string{"router.", "mux.", "echo.", "gin.", "app.", "server.", "engine.", "chi.", "fiber.", "hono."} {
			if strings.HasPrefix(lowFull, tok) || strings.Contains(lowFull, "."+tok) {
				return true
			}
		}
	}
	if lowLeaf == "timeouthandler" || lowLeaf == "add_middleware" || lowLeaf == "addhook" {
		return strings.Contains(lowFull, ".")
	}
	return false
}

func isStdHTTPOrCtxParam(rootIdent, paramType string) bool {
	if rootIdent == "w" || rootIdent == "r" || rootIdent == "rw" || rootIdent == "req" || rootIdent == "res" || rootIdent == "ctx" {
		return true
	}
	lowPT := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(paramType), "*"))
	return lowPT == "http.responsewriter" || lowPT == "http.request" || lowPT == "context.context"
}

func isBenignOrHandledCall(fullCall, leafName string, paramNames map[string]bool) bool {
	if isAsyncBoundaryCallName(fullCall, leafName) || isExternalServiceSDKCall(fullCall, leafName, "") {
		return false
	}
	if strings.EqualFold(fullCall, "Promise.resolve") || strings.EqualFold(fullCall, "Promise.reject") {
		return true
	}
	if dot := strings.IndexByte(fullCall, '.'); dot > 0 {
		prefix := fullCall[:dot]
		if wfKnownBenignCallPrefixes[prefix] || wfKnownBenignCallPrefixes[strings.ToLower(prefix)] {
			return true
		}
		root := strings.Split(fullCall, ".")[0]
		if isStdHTTPOrCtxParam(root, "") {
			return true
		}
	}
	if paramNames[leafName] || paramNames[strings.Split(fullCall, ".")[0]] {
		// Calling an injected callback or parameter interface/dependency is an unresolved delegation!
		return false
	}
	lowLeaf := strings.ToLower(strings.TrimSpace(leafName))
	if wfKnownBenignCallNames[lowLeaf] {
		return true
	}
	return false
}

func isFocusMatchingPath(p string, focusPaths []string) bool {
	if len(focusPaths) == 0 {
		return true
	}
	norm := normalizeSlashPath(p)
	for _, fp := range focusPaths {
		if norm == fp || strings.HasPrefix(norm, fp+"/") || path.Dir(norm) == fp {
			return true
		}
	}
	return false
}
