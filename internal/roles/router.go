package roles

import (
	"path"
	"sort"
	"strings"
	"unicode"

	"crossverify/internal/types"
)

// SelectionInput carries audit metadata used to deterministically select logical reviewer roles.
type SelectionInput struct {
	AuditType     types.AuditType
	ChangedPaths  []string
	Objective     string
	ExplicitRoles []string
	ReviewerCount int
}

type roleObjectiveMatcher struct {
	tokens  map[string]struct{}
	phrases []string
}

var objectiveMatchers = map[types.ReviewerRoleID]roleObjectiveMatcher{
	RoleArchitecture: {
		tokens: tokenSet(
			"architecture", "architectural", "boundary", "boundaries",
			"modularity", "modular", "coupling", "decouple", "decoupling",
			"dependency", "dependencies", "scalability", "scalable", "layering",
		),
		phrases: []string{
			"system boundary", "system boundaries", "dependency direction",
			"package boundary", "package boundaries",
		},
	},
	RoleSecurity: {
		tokens: tokenSet(
			"security", "secure", "auth", "authn", "authz", "oauth", "jwt", "rbac", "acl",
			"injection", "xss", "csrf", "ssrf", "secret", "secrets", "redact", "redaction",
			"egress", "privilege", "sandbox", "override", "crypto", "cryptographic",
			"encryption", "hmac", "vulnerability", "threat", "hook",
		),
		phrases: []string{
			"threat model", "privilege escalation", "privilege boundary",
			"access control", "secret leak", "egress leak",
		},
	},
	RoleCorrectness: {
		tokens: tokenSet(
			"correctness", "invariant", "invariants", "bug", "bugs",
			"consistency", "panic", "overflow", "underflow",
		),
		phrases: []string{
			"edge case", "edge cases", "state transition", "state transitions",
			"state machine", "error handling", "data consistency", "off by one",
		},
	},
	RoleFunctionalCompleteness: {
		tokens: tokenSet(
			"requirement", "requirements", "acceptance", "completeness", "gaps",
		),
		phrases: []string{
			"acceptance criteria", "user flow", "user flows",
			"business rule", "business rules", "functional completeness",
			"missing feature", "missing flow",
		},
	},
	RoleReliability: {
		tokens: tokenSet(
			"reliability", "reliable", "concurrency", "concurrent", "race", "races",
			"deadlock", "deadlocks", "recovery", "recover", "atomic", "atomicity",
			"retry", "retries", "timeout", "timeouts", "leak", "leaks",
			"crash", "crashes", "resilience", "resilient", "failover",
			"idempotent", "idempotency", "lock", "locks", "worker", "workers",
			"async", "asynchronous", "orchestrator",
		),
		phrases: []string{
			"crash recovery", "race condition", "race conditions",
			"resource leak", "resource leaks", "atomic persistence",
		},
	},
	RolePerformance: {
		tokens: tokenSet(
			"performance", "perf", "latency", "throughput", "allocation", "allocations",
			"alloc", "complexity", "contention", "benchmark", "benchmarks",
			"cache", "caches", "caching", "pool", "pools", "pooling",
			"buffer", "buffers", "optimization", "optimize", "pprof", "profiler",
		),
		phrases: []string{
			"hot path", "lock contention", "token efficiency",
			"context efficiency", "io amplification", "i o amplification",
		},
	},
	RoleTesting: {
		tokens: tokenSet(
			"test", "tests", "testing", "coverage", "assertion", "assertions",
			"mock", "mocks", "mocking", "fuzz", "fuzzing", "regression",
			"flaky", "determinism", "deterministic", "eval", "evals", "tautological",
		),
		phrases: []string{
			"test integrity", "unit test", "unit tests", "integration test",
			"integration tests", "test plan", "mock fidelity",
		},
	},
	RoleUXWorkflow: {
		tokens: tokenSet(
			"ux", "ergonomics", "ergonomic", "usability", "cli", "mcp", "api", "ui",
			"defaults", "friction", "onboarding", "compatibility",
		),
		phrases: []string{
			"backward compatibility", "backwards compatibility",
			"error clarity", "error message", "error messages",
			"workflow friction", "developer experience",
		},
	},
	RoleMaintainability: {
		tokens: tokenSet(
			"maintainability", "maintainable", "readability", "readable",
			"refactor", "refactoring", "cleanup", "abstraction", "debt",
			"documentation", "docstring", "hygiene",
		),
		phrases: []string{
			"dead code", "technical debt", "abstraction debt",
			"schema hygiene", "contract hygiene", "documentation accuracy",
		},
	},
	RoleAdversarialChallenger: {
		tokens: tokenSet(
			"adversarial", "redteam", "counterexample", "counterexamples",
			"assumption", "assumptions", "challenger", "tradeoff", "tradeoffs",
			"alternative", "alternatives",
		),
		phrases: []string{
			"red team", "failure mode", "failure modes",
			"blind spot", "blind spots", "alternative strategy", "alternative strategies",
		},
	},
}

var (
	securityPathExactTokens = tokenSet(
		"security", "auth", "authn", "authz", "oauth", "jwt", "rbac", "acl",
		"hook", "hooks", "prehook", "posthook", "crypto", "cryptography",
		"sandbox", "sandboxes", "redact", "redactor", "redaction", "redacted",
		"override", "overrides", "secret", "secrets", "threat",
		"credential", "credentials", "permission", "permissions", "policy", "policies",
	)
	reliabilityPathExactTokens = tokenSet(
		"session", "sessions", "store", "stores", "storage", "persist", "persistence",
		"lock", "locks", "lockfile", "locking", "mutex", "deadlock",
		"orchestrator", "orchestrate", "orchestration", "recovery", "recover",
		"concurrent", "concurrency", "worker", "workers", "async", "asynchronous",
		"retry", "retries", "timeout", "timeouts", "circuit", "failover", "checkpoint", "wal",
	)
	uxPathExactTokens = tokenSet(
		"mcp", "cli", "api", "apis", "transport", "transports",
		"ui", "ux", "tui", "gui", "webui",
		"handler", "handlers", "route", "routes", "router", "routing",
		"endpoint", "endpoints", "workflow", "workflows",
	)
	testingPathExactTokens = tokenSet(
		"test", "tests", "testing", "bench", "benchmark", "benchmarks",
		"fuzz", "fuzzer", "fuzzing", "eval", "evals", "evaluation",
		"fixture", "fixtures", "mock", "mocks", "golden",
	)
	performancePathExactTokens = tokenSet(
		"perf", "performance", "bench", "benchmark", "benchmarks",
		"cache", "caches", "caching", "pool", "pools", "pooling",
		"buffer", "buffers", "ringbuf", "alloc", "allocator",
		"pprof", "profile", "profiler", "latency", "throughput",
	)
)

// SelectRoles deterministically selects logical reviewer roles for an audit.
// When ExplicitRoles is non-empty, it validates and returns those exact roles without silent overrides.
// Otherwise, it scores roles from AuditType, ChangedPaths, and Objective and selects N = max(1, ReviewerCount)
// capped at the total number of canonical roles.
func SelectRoles(in SelectionInput) ([]types.ReviewerRoleSpec, error) {
	if len(in.ExplicitRoles) > 0 {
		return ValidateRoleIDs(in.ExplicitRoles)
	}

	targetCount := in.ReviewerCount
	if targetCount < 1 {
		targetCount = 1
	}
	if targetCount > len(canonicalRoles) {
		targetCount = len(canonicalRoles)
	}

	scores := make(map[types.ReviewerRoleID]int, len(canonicalRoles))
	isCodeDelivery := false

	switch in.AuditType {
	case types.AuditDesignOrPlan, types.AuditOptionSelection:
		scores[RoleArchitecture] = 120
		scores[RoleFunctionalCompleteness] = 100
		scores[RoleAdversarialChallenger] = 80
		scores[RoleSecurity] = 60
	case types.AuditGeneralArtifact:
		scores[RoleSecurity] = 120
		scores[RoleFunctionalCompleteness] = 100
		scores[RoleMaintainability] = 80
	case types.AuditCodeDelivery:
		isCodeDelivery = true
		scores[RoleCorrectness] = 70
	default:
		isCodeDelivery = true
		scores[RoleCorrectness] = 70
	}

	pathHits, distinctDirCount := analyzeChangedPaths(in.ChangedPaths)

	if isCodeDelivery {
		applyCappedBoost(scores, RoleSecurity, pathHits[RoleSecurity], 55, 10, 20)
		applyCappedBoost(scores, RoleReliability, pathHits[RoleReliability], 50, 10, 20)
		applyCappedBoost(scores, RoleUXWorkflow, pathHits[RoleUXWorkflow], 44, 8, 16)
		applyCappedBoost(scores, RolePerformance, pathHits[RolePerformance], 42, 8, 16)
		applyCappedBoost(scores, RoleTesting, pathHits[RoleTesting], 34, 6, 16)
		if distinctDirCount >= 4 {
			extra := min((distinctDirCount-4)*4, 12)
			scores[RoleArchitecture] += 48 + extra
		}
	} else {
		for roleID, hits := range pathHits {
			applyCappedBoost(scores, roleID, hits, 20, 5, 10)
		}
		if distinctDirCount >= 4 {
			scores[RoleArchitecture] += 20
		}
	}

	objectiveBoost := 15
	if isCodeDelivery {
		objectiveBoost = 25
	}
	applyObjectiveBoosts(scores, in.Objective, objectiveBoost)

	type scoredRole struct {
		spec         types.ReviewerRoleSpec
		score        int
		canonicalIdx int
	}

	ranked := make([]scoredRole, len(canonicalRoles))
	for i, spec := range canonicalRoles {
		ranked[i] = scoredRole{
			spec:         spec,
			score:        scores[spec.ID],
			canonicalIdx: i,
		}
	}

	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		if ranked[i].spec.DefaultWeight != ranked[j].spec.DefaultWeight {
			return ranked[i].spec.DefaultWeight > ranked[j].spec.DefaultWeight
		}
		return ranked[i].canonicalIdx < ranked[j].canonicalIdx
	})

	selected := make([]types.ReviewerRoleSpec, targetCount)
	for i := 0; i < targetCount; i++ {
		selected[i] = cloneRoleSpec(ranked[i].spec)
	}
	return selected, nil
}

// AssignRolesToReviewers deterministically assigns selected roles round-robin to reviewer aliases
// in first-seen alias order. Empty/whitespace aliases are ignored, and each assigned role spec is deep-cloned.
func AssignRolesToReviewers(reviewerAliases []string, selected []types.ReviewerRoleSpec) map[string]types.ReviewerRoleSpec {
	out := make(map[string]types.ReviewerRoleSpec)
	if len(reviewerAliases) == 0 || len(selected) == 0 {
		return out
	}

	assignedIdx := 0
	for _, raw := range reviewerAliases {
		alias := strings.TrimSpace(raw)
		if alias == "" {
			continue
		}
		if _, exists := out[alias]; exists {
			continue
		}
		out[alias] = cloneRoleSpec(selected[assignedIdx%len(selected)])
		assignedIdx++
	}
	return out
}

func applyCappedBoost(scores map[types.ReviewerRoleID]int, roleID types.ReviewerRoleID, hits, base, perExtra, maxExtra int) {
	if hits <= 0 {
		return
	}
	extra := min((hits-1)*perExtra, maxExtra)
	scores[roleID] += base + extra
}

func analyzeChangedPaths(changedPaths []string) (map[types.ReviewerRoleID]int, int) {
	hits := make(map[types.ReviewerRoleID]int)
	seenPaths := make(map[string]struct{}, len(changedPaths))
	distinctDirs := make(map[string]struct{}, len(changedPaths))

	for _, raw := range changedPaths {
		norm := normalizeChangedPath(raw)
		if norm == "" {
			continue
		}
		if _, dup := seenPaths[norm]; dup {
			continue
		}
		seenPaths[norm] = struct{}{}
		distinctDirs[path.Dir(norm)] = struct{}{}

		tokens := tokenize(norm)
		lowerBase := strings.ToLower(path.Base(norm))

		if matchesSecurityPath(tokens) {
			hits[RoleSecurity]++
		}
		if matchesReliabilityPath(tokens) {
			hits[RoleReliability]++
		}
		if matchesUXPath(tokens) {
			hits[RoleUXWorkflow]++
		}
		if isTestFilename(lowerBase) || matchesTestingPath(tokens) {
			hits[RoleTesting]++
		}
		if matchesPerformancePath(tokens) {
			hits[RolePerformance]++
		}
	}

	return hits, len(distinctDirs)
}

func normalizeChangedPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	cleaned := path.Clean(slashed)
	if cleaned == "." || cleaned == "/" || cleaned == "" {
		return ""
	}
	return cleaned
}

func isTestFilename(lowerBase string) bool {
	return strings.HasSuffix(lowerBase, "_test.go") ||
		strings.Contains(lowerBase, "_test.") ||
		strings.Contains(lowerBase, ".test.") ||
		strings.Contains(lowerBase, ".spec.")
}

func matchesSecurityPath(tokens []string) bool {
	for _, tok := range tokens {
		if _, ok := securityPathExactTokens[tok]; ok {
			return true
		}
		if strings.HasPrefix(tok, "auth") && !strings.HasPrefix(tok, "author") {
			return true
		}
		if hasAnyPrefix(tok, "security", "sandbox", "redact", "override", "crypto", "secret", "hook") {
			return true
		}
	}
	return false
}

func matchesReliabilityPath(tokens []string) bool {
	for _, tok := range tokens {
		if _, ok := reliabilityPathExactTokens[tok]; ok {
			return true
		}
		if hasAnyPrefix(tok, "session", "orchestrat", "recover", "concurren", "worker", "async", "lock", "deadlock", "persist") {
			return true
		}
	}
	return false
}

func matchesUXPath(tokens []string) bool {
	for _, tok := range tokens {
		if _, ok := uxPathExactTokens[tok]; ok {
			return true
		}
		if strings.HasPrefix(tok, "route") && !strings.HasPrefix(tok, "routine") {
			return true
		}
		if hasAnyPrefix(tok, "transport", "handler", "workflow", "endpoint") {
			return true
		}
	}
	return false
}

func matchesTestingPath(tokens []string) bool {
	for _, tok := range tokens {
		if _, ok := testingPathExactTokens[tok]; ok {
			return true
		}
		if hasAnyPrefix(tok, "bench", "fuzz", "eval", "fixture") {
			return true
		}
	}
	return false
}

func matchesPerformancePath(tokens []string) bool {
	for _, tok := range tokens {
		if _, ok := performancePathExactTokens[tok]; ok {
			return true
		}
		if strings.HasPrefix(tok, "perf") && !strings.HasPrefix(tok, "perfect") {
			return true
		}
		if hasAnyPrefix(tok, "bench", "cache", "buffer", "ringbuf", "alloc", "pprof") {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func applyObjectiveBoosts(scores map[types.ReviewerRoleID]int, objective string, boost int) {
	tokens := tokenize(objective)
	if len(tokens) == 0 {
		return
	}
	tokSet := make(map[string]struct{}, len(tokens))
	for _, tok := range tokens {
		tokSet[tok] = struct{}{}
	}
	padded := " " + strings.Join(tokens, " ") + " "

	for _, spec := range canonicalRoles {
		matcher, ok := objectiveMatchers[spec.ID]
		if !ok {
			continue
		}
		if matchesObjective(tokSet, padded, matcher) {
			scores[spec.ID] += boost
		}
	}
}

func matchesObjective(tokSet map[string]struct{}, padded string, matcher roleObjectiveMatcher) bool {
	for tok := range tokSet {
		if _, ok := matcher.tokens[tok]; ok {
			return true
		}
	}
	for _, phrase := range matcher.phrases {
		if strings.Contains(padded, " "+phrase+" ") {
			return true
		}
	}
	return false
}

func tokenSet(words ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(words))
	for _, w := range words {
		set[w] = struct{}{}
	}
	return set
}

// tokenize splits s into lowercase alphanumeric identifier tokens, splitting on punctuation
// as well as camelCase and acronym boundaries (e.g., "MCPHandler" -> ["mcp", "handler"]).
func tokenize(s string) []string {
	runes := []rune(s)
	var tokens []string
	start := -1

	flush := func(end int) {
		if start < 0 || start >= end {
			start = -1
			return
		}
		tokens = append(tokens, strings.ToLower(string(runes[start:end])))
		start = -1
	}

	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := runes[i-1]
		isBoundary := false
		if (unicode.IsLower(prev) || unicode.IsDigit(prev)) && unicode.IsUpper(r) {
			isBoundary = true
		} else if unicode.IsUpper(prev) && unicode.IsUpper(r) && i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
			isBoundary = true
		}
		if isBoundary {
			flush(i)
			start = i
		}
	}
	flush(len(runes))
	return tokens
}
