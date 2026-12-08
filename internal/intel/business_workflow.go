package intel

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	maxWorkflowScanFiles     = 250
	maxWorkflowFileBytes     = 256 * 1024
	maxWorkflowTraversalHops = 3
	maxWorkflowItems         = 30
	maxWorkflowGaps          = 25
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
	Kind string // ignored_err | empty_catch | except_pass
	Call string
	Line int
}

type wfStatusMutation struct {
	Entity      string
	FieldName   string
	FromState   string
	ToState     string
	IsDynamicTo bool
	Line        int
	Guarded     bool
	GuardExpr   string
}

type wfRMWSite struct {
	Target string
	Line   int
}

type wfFuncFact struct {
	Key                 string
	Name                string
	Receiver            string
	Module              string
	Path                string
	Line                int
	EndLine             int
	Lang                string
	IsExported          bool
	IsConstructor       bool
	IsGetter            bool
	IsHTTPHandler       bool
	HTTPMethod          string
	RoutePath           string
	ReturnsError        bool
	HasErrorProp        bool
	HasTxBoundary       bool
	HasRollbackOrComp   bool
	HasIdempotencyGuard bool
	HasLockOrCAS        bool
	HasTimeout          bool
	HasRetryOrRecovery  bool
	StatusGuardExpr     string
	StatusMutations     []wfStatusMutation
	DiscardedErrors     []wfDiscardedError
	WriteCalls          []wfCallSite
	ReadCalls           []wfCallSite
	OutboundHTTPCalls   []wfCallSite
	RMWRaceMutations    []wfRMWSite
	UncheckedAfterState []wfCallSite
	RawCalls                []string
	LocalCallees            []string
	LocalCalleeSites        []wfCalleeSite
	HasUnresolvedCall       bool
	HasInterfaceCall        bool
	HasAmbiguousControlFlow bool
	FromGoAST               bool
	Stale                   bool
}

type wfEnumFact struct {
	Name         string
	Module       string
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
	Path         string
	Line         int
	Lang         string
	Fields       []string
	StatusFields []string
	FieldTypes   map[string]string
	FromGoAST    bool
}

type wfWorkspaceState struct {
	coverageIncomplete bool
	scannedFiles       int
	staleFiles         map[string]bool
	fileLineCounts     map[string]int
	funcsByKey         map[string]*wfFuncFact
	funcsByName        map[string][]*wfFuncFact
	funcsByModuleName  map[string][]*wfFuncFact
	entities           []*wfEntityFact
	enums              []*wfEnumFact
	transitions        []wfTransitionFact
	interfaceTypes     map[string]bool
	abstained          map[string]bool
	warnings           []string
	nextBranchGroupID  int
}

func (st *wfWorkspaceState) allocBranchGroupID() int {
	st.nextBranchGroupID++
	return st.nextBranchGroupID
}

type wfTransitionFact struct {
	Entity        string
	FieldName     string
	FromState     string
	ToState       string
	IsDynamicTo   bool
	TriggerSymbol string
	GuardSummary  string
	Module        string
	Path          string
	Line          int
	Lang          string
	Guarded       bool
	FromGoAST     bool
}

func (st *wfWorkspaceState) abstain(detector string) {
	if st.abstained == nil {
		st.abstained = map[string]bool{}
	}
	st.abstained[detector] = true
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
	res := &types.BusinessWorkflowMap{}
	if sb == nil || g == nil {
		res.CoverageIncomplete = true
		res.Warnings = []string{"sandbox or knowledge graph unavailable"}
		return res
	}

	safeFocus, hadSensitiveFocus := normalizeQueryTargetPaths(sb, focusPaths)
	if hadSensitiveFocus {
		res.Warnings = appendUniqueWarning(res.Warnings, "filtered sensitive focus path from business workflow analysis")
	}
	if len(focusPaths) > 0 && len(safeFocus) == 0 {
		res.Warnings = appendUniqueWarning(res.Warnings, "no valid non-sensitive focus paths remained after filtering")
		return res
	}

	st := &wfWorkspaceState{
		staleFiles:        map[string]bool{},
		fileLineCounts:    map[string]int{},
		funcsByKey:        map[string]*wfFuncFact{},
		funcsByName:       map[string][]*wfFuncFact{},
		funcsByModuleName: map[string][]*wfFuncFact{},
		interfaceTypes:    map[string]bool{},
		abstained:         map[string]bool{},
	}

	if !g.Complete || !g.AuthoritativeEnumeration || g.HintOnly || g.DenyPolicyDigest != sb.DenyPolicyDigest() {
		st.coverageIncomplete = true
	}
	for _, n := range g.Nodes {
		if n.Kind == types.NodeDataModel && strings.EqualFold(n.Metadata["type_kind"], "interface") && isSafeGraphNode(sb, n) {
			st.interfaceTypes[n.Name] = true
		}
	}

	entries, truncated, walkErr := sb.WalkWorkspaceFiles(maxWorkflowScanFiles)
	if walkErr != nil {
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, "live workspace walk failed during business workflow analysis")
	}
	if truncated {
		st.coverageIncomplete = true
		st.warnings = appendUniqueWarning(st.warnings, "workspace file walk truncated at 250-file budget")
	}

	walkCodeSet := make(map[string]bool, len(entries))
	for _, e := range entries {
		norm := normalizeSlashPath(e.RelPath)
		if norm == "" || norm == "." || sb.IsSensitivePath(norm) {
			continue
		}
		if isWorkflowCodeFile(norm) {
			walkCodeSet[norm] = true
		}
		if _, indexed := g.Files[norm]; !indexed && isWorkflowCodeFile(norm) {
			st.coverageIncomplete = true
		}
	}
	if !truncated && walkErr == nil {
		for p, fs := range g.Files {
			norm := normalizeSlashPath(p)
			if norm == "" || sb.IsSensitivePath(norm) || !isWorkflowCodeFile(norm) {
				continue
			}
			_ = fs
			if !walkCodeSet[norm] {
				st.coverageIncomplete = true
			}
		}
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
	for gp := range g.Files {
		norm := normalizeSlashPath(gp)
		if isWorkflowCodeFile(norm) && !isWorkflowTestFile(norm) && !sb.IsSensitivePath(norm) && !inScan[norm] {
			st.coverageIncomplete = true
		}
	}

	type scannedPayload struct {
		path string
		data []byte
		sha  string
	}
	payloads := make([]scannedPayload, 0, len(scanList))
	for _, rel := range scanList {
		data, sha, relSlash, tooLarge, rerr := sb.ReadWorkspaceBytesLimited(rel, maxWorkflowFileBytes)
		if rerr != nil {
			st.coverageIncomplete = true
			st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("unreadable file %s skipped", rel))
			continue
		}
		if tooLarge {
			st.coverageIncomplete = true
			st.warnings = appendUniqueWarning(st.warnings, fmt.Sprintf("skipped oversized file %s (>256KiB)", rel))
			continue
		}
		norm := normalizeSlashPath(relSlash)
		if isGeneratedWorkflowFile(norm, data) {
			continue
		}
		fs, indexed := g.Files[norm]
		if !indexed || !fs.ContentDigestVerified || fs.Stale || fs.HintReused || fs.ContentSHA256 == "" || fs.ContentSHA256 != sha {
			st.coverageIncomplete = true
			st.staleFiles[norm] = true
		}
		st.scannedFiles++
		st.fileLineCounts[norm] = 1 + strings.Count(string(data), "\n")
		payloads = append(payloads, scannedPayload{path: norm, data: data, sha: sha})
	}

	// 3. Parse every scanned file cleanly into unified facts.
	for _, p := range payloads {
		ext := strings.ToLower(path.Ext(p.path))
		switch ext {
		case ".go":
			st.extractGoWorkflowFacts(p.path, p.data, st.staleFiles[p.path])
		case ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs":
			st.extractTSJSWorkflowFacts(p.path, p.data, st.staleFiles[p.path])
		case ".py":
			st.extractPythonWorkflowFacts(p.path, p.data, st.staleFiles[p.path])
		}
	}

	// Link resolved local calls across inspected functions.
	st.resolveLocalCallees()

	// 4. Assemble Entities, StateTransitions, Workflows, and 7 Gaps.
	entities := st.buildBusinessEntities(safeFocus)
	transitions := st.buildBusinessStateTransitions(safeFocus)
	workflows := st.buildBusinessWorkflows(sb, g, safeFocus)
	gaps := st.detectWorkflowGaps(sb, g, safeFocus)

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
	"save": true, "create": true, "insert": true, "update": true, "delete": true,
	"exec": true, "execute": true, "execcontext": true, "writefile": true,
	"publish": true, "charge": true, "refund": true, "transfer": true,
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
	"String": true, "Number": true, "Date": true, "Promise": true, "Map": true,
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
	"hasattr": true, "getattr": true, "setattr": true, "super": true,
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
			!strings.HasPrefix(lowOC, "axios.get") {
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
		"idempoten", "dedup", "request_id", "requestid", "event_id", "eventid",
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
		"run_in_tx", "transaction", "atomic", "db.tx", "session.begin",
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
		"abortsignal", "signal:", "deadline",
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
	if lowLeaf == "fetch" {
		return true
	}
	if strings.HasPrefix(lowFull, "http.post") || strings.HasPrefix(lowFull, "http.do") ||
		strings.HasPrefix(lowFull, "requests.post") || strings.HasPrefix(lowFull, "requests.put") ||
		strings.HasPrefix(lowFull, "httpx.post") || strings.HasPrefix(lowFull, "httpx.put") {
		return true
	}
	if lowLeaf == "do" && hasDot {
		return strings.Contains(lowFull, "http.") || strings.Contains(lowFull, "client.") || strings.Contains(lowFull, "gateway.") || strings.Contains(lowFull, "api.")
	}
	if hasDot && wfPersistenceOrExternalCallNames[lowLeaf] {
		return true
	}
	for _, pref := range []string{"save", "insert", "update", "charge", "refund", "transfer", "publish", "upsert", "writefile"} {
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
	if strings.HasPrefix(lowFull, "http.get") || strings.HasPrefix(lowFull, "requests.get") || strings.HasPrefix(lowFull, "httpx.get") {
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
	if lowLeaf == "fetch" {
		return true
	}
	for _, pat := range []string{
		"http.get", "http.post", "http.head", "http.do", "http.defaultclient",
		"requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.request",
		"httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.patch", "httpx.request",
		"axios.get", "axios.post", "axios.put", "axios.delete", "axios.patch",
	} {
		if strings.HasPrefix(lowFull, pat) {
			return true
		}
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
