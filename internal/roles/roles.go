package roles

import (
	"fmt"
	"slices"
	"strings"

	"crossverify/internal/types"
)

// Logical reviewer role identifiers decoupled from physical model aliases.
const (
	RoleArchitecture           types.ReviewerRoleID = "architecture_reviewer"
	RoleSecurity               types.ReviewerRoleID = "security_reviewer"
	RoleCorrectness            types.ReviewerRoleID = "correctness_reviewer"
	RoleFunctionalCompleteness types.ReviewerRoleID = "functional_completeness_reviewer"
	RoleReliability            types.ReviewerRoleID = "reliability_reviewer"
	RolePerformance            types.ReviewerRoleID = "performance_reviewer"
	RoleTesting                types.ReviewerRoleID = "testing_reviewer"
	RoleUXWorkflow             types.ReviewerRoleID = "ux_workflow_reviewer"
	RoleMaintainability        types.ReviewerRoleID = "maintainability_reviewer"
	RoleAdversarialChallenger  types.ReviewerRoleID = "adversarial_challenger"
)

// canonicalRoles defines the 10 logical reviewer specializations in deterministic canonical order.
var canonicalRoles = []types.ReviewerRoleSpec{
	{
		ID:        RoleArchitecture,
		Name:      "Architecture Reviewer",
		Objective: "Verify that system boundaries, dependency directions, module ownership, cross-module impact, and structural extensibility remain clean, acyclic, and aligned with repository architecture invariants, while surfacing concrete simplification opportunities.",
		FocusAreas: []string{
			"System and package boundary integrity, layer separation, and avoidance of leaky abstractions",
			"Dependency direction, acyclicity, and system-level cross-module impact across internal packages and external interfaces",
			"Modularity, cohesion, coupling regressions, clear component ownership, and concrete structural simplification opportunities",
			"Scalability, extensibility, and clean evolution seams for multi-module changes",
		},
		InputBounds: []string{
			"Prioritize package layout, import graphs, interface definitions, architectural docs, and cross-package diffs",
			"Inspect callers and boundary tests (such as AST or import-boundary tests) to evaluate system-level cross-module impact rather than isolated line-level nitpicks",
			"Separate confirmed structural violations in inspected code from inferred coupling hypotheses or speculative evolution risks",
		},
		OutputContract: []string{
			"Emit findings in the standard CrossVerify JSON schema with verified file:line or inline:<section> citations",
			"Identify the exact boundary, dependency edge, or ownership invariant violated, its cross-module impact, and whether the concern is confirmed evidence or an inferred/speculative evolution risk",
			"Propose minimal, targeted boundary-preserving fixes or simplification opportunities, and flag concrete conflicts with other perspectives (e.g., performance, ergonomics, or delivery speed) transparently instead of glossing over disagreements",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) on confirmed forbidden dependency directions, circular dependencies, broken architectural contracts, or cross-layer leaks",
			"Report (MEDIUM/LOW) on inferred coupling debt, speculative evolution risks, or simplification/modularity improvements that do not break stated boundaries",
			"Pass only after verifying changed interfaces and import boundaries directly against repository files",
		},
		DefaultWeight: 0.90,
	},
	{
		ID:        RoleSecurity,
		Name:      "Security Reviewer",
		Objective: "Red-team trust boundaries, authentication/authorization flows, input handling, and data egress against the repository's threat model to prevent exploitable security regressions.",
		FocusAreas: []string{
			"Threat model invariants and explicit trust-boundary enforcement (including THREAT_MODEL.md if present)",
			"Authentication, authorization, override/approval gates, and privilege-boundary bypasses",
			"Command, path, prompt, template, or query injection and unsafe validation/deserialization",
			"Secret handling, redaction completeness, token leakage, and unintended external egress",
		},
		InputBounds: []string{
			"Prioritize security-sensitive paths (auth, hooks, sandboxes, redaction, crypto, override/policy code) and threat-model docs",
			"Trace untrusted inputs from entrypoints through validation, execution, persistence, and logging/egress sinks",
			"Calibrate severity strictly to the repository's stated threat model rather than out-of-scope attacker assumptions",
		},
		OutputContract: []string{
			"Emit findings in the standard CrossVerify JSON schema citing exact file:line locations and trust-boundary paths",
			"Provide a concrete exploit path, bypass sequence, or secret/egress leak vector in counterexample_or_impact",
			"Recommend minimal fail-closed fixes that preserve existing security guarantees without unnecessary defensive bloat",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) on verifiable auth/authz bypasses, secret or egress leaks, injection vectors, or broken threat-model invariants",
			"Report (MEDIUM/LOW) on defense-in-depth hardening suggestions or out-of-scope attacker scenarios",
			"Never approve security-critical changes without direct inspection of enforcement paths and negative security tests",
		},
		DefaultWeight: 0.95,
	},
	{
		ID:        RoleCorrectness,
		Name:      "Correctness Reviewer",
		Objective: "Verify functional logic, edge-case handling, domain invariants, state transitions, error propagation, and data consistency across valid and invalid inputs.",
		FocusAreas: []string{
			"Core control-flow logic, boundary conditions, off-by-one defects, and empty/nil/zero-value edge cases",
			"Domain invariants and finite state-machine transition validity across lifecycle steps",
			"Error handling completeness, silent failure masking, and sentinel/typed error preservation",
			"Data consistency, normalization/canonicalization fidelity, and schema round-trip integrity",
		},
		InputBounds: []string{
			"Prioritize modified production logic, type definitions, callers, state-transition handlers, and persistence boundaries",
			"Cross-check assumptions against existing callers and domain tests across the workspace",
			"Focus on concrete behavioral defects rather than subjective stylistic preferences",
		},
		OutputContract: []string{
			"Emit findings in the standard CrossVerify JSON schema with direct code evidence and exact file:line citations",
			"Provide a concrete triggering input or state sequence demonstrating the incorrect behavior",
			"Keep minimal_fix tightly scoped to restoring the violated invariant or edge case",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) on deterministic logic bugs, invalid state transitions, panics, silent data corruption, or swallowed critical errors",
			"Report (MEDIUM/LOW) on minor defensive edge improvements with low real-world impact",
			"Pass only after verifying core happy paths, error paths, and caller contracts directly in source files",
		},
		DefaultWeight: 1.00,
	},
	{
		ID:        RoleFunctionalCompleteness,
		Name:      "Functional Completeness Reviewer",
		Objective: "Verify that every explicit and implied requirement, user flow, business rule, and acceptance criterion within declared scope is genuinely implemented and wired end-to-end across modules, while surfacing unconsidered requirements and workflow simplification opportunities.",
		FocusAreas: []string{
			"Explicit, implied, and unconsidered requirements from the plan, spec, objective, and referenced contracts",
			"End-to-end user flows, system-level cross-module wiring, and missing integration glue or unwired dead paths",
			"Business rule completeness, negative/rejection flows, boundary policy enforcement, and flow simplification opportunities",
			"Acceptance criteria coverage without silent scope cuts, stubbed handlers, or deferred TODOs",
		},
		InputBounds: []string{
			"Prioritize plan/spec artifacts, stated objective, entrypoints, cross-module wiring layers, and requirement-to-code traceability rather than isolated line-level nitpicks",
			"Respect declared incremental task scope and pre-commit git exemptions; do not flag unstarted future tasks",
			"Verify completeness claims against actual code and wiring rather than author prose, separating confirmed missing implementation evidence from inferred edge needs or speculative future scope",
		},
		OutputContract: []string{
			"Populate stage1_plan_checks accurately with verified evidence for every scoped requirement",
			"Cite exact missing or partial requirement references alongside inspected code paths showing cross-module impact, clearly distinguishing confirmed implementation gaps from inferred or speculative enhancements",
			"Propose minimal end-to-end fixes or workflow simplifications, and flag concrete conflicts with other perspectives (e.g., strict minimalism, backward compatibility, or security constraints) transparently instead of glossing over disagreements",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) on confirmed missing or partially stubbed scoped requirements, unwired user flows, or violated business rules",
			"Report (MEDIUM/LOW) on inferred edge requirements, speculative evolution enhancements, or workflow simplification opportunities outside explicit acceptance criteria",
			"Pass only when every scoped requirement maps to verified working code or an explicitly exempted post-review step",
		},
		DefaultWeight: 0.90,
	},
	{
		ID:        RoleReliability,
		Name:      "Reliability Reviewer",
		Objective: "Audit concurrency safety, crash recovery, atomic persistence, retry/timeout bounds, and cross-module resource lifecycle management to prevent hangs, data corruption, and non-deterministic failures while favoring simpler fault-tolerant designs.",
		FocusAreas: []string{
			"Concurrency correctness, data races, lock ordering, deadlock hazards, and cross-module worker/goroutine lifecycles",
			"Crash recovery, partial-write tolerance, atomic persistence, and idempotency across replays",
			"Retry bounds, backoff behavior, context cancellation propagation, timeout enforcement, and system-level failure propagation",
			"File handle, lock, timer, channel, and resource leak prevention plus lifecycle simplification opportunities that eliminate brittle state",
		},
		InputBounds: []string{
			"Prioritize concurrency primitives, session/store/persistence layers, orchestrators, background workers, and cross-module cancellation paths rather than isolated line-level nitpicks",
			"Inspect cleanup/defer paths, error branches, and race-detector test coverage alongside happy paths",
			"Separate confirmed races, leaks, or crash-recovery defects in inspected code from inferred failure hypotheses or speculative extreme OS corner cases",
		},
		OutputContract: []string{
			"Emit findings in the standard CrossVerify JSON schema with exact file:line references for shared state or lifecycle sites",
			"Provide a concrete interleaving, crash point, timeout path, or leak scenario demonstrating cross-module failure impact, labeling confirmed implementation evidence separately from inferred or speculative risks",
			"Recommend minimal synchronization, context-bound, atomic-write, or lifecycle-simplification fixes, and flag concrete conflicts with other perspectives (e.g., latency/throughput or API ergonomics) transparently instead of glossing over disagreements",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) on confirmed data races, deadlocks, hangs, unrecoverable state corruption, unbounded retries, or serious resource leaks",
			"Report (MEDIUM/LOW) on inferred resilience hypotheses, speculative low-probability OS corner cases, or failure-hardening and simplification polish",
			"Pass only when concurrency boundaries, cancellation paths, and persistence transitions are verified sound",
		},
		DefaultWeight: 0.85,
	},
	{
		ID:        RolePerformance,
		Name:      "Performance Reviewer",
		Objective: "Identify algorithmic regressions, hot-path allocations, I/O amplification, lock contention, and context/token inefficiency that degrade latency, throughput, or operating cost.",
		FocusAreas: []string{
			"Algorithmic time and space complexity, avoiding accidental quadratic loops or unbounded scans",
			"Hot-path allocations, redundant copying, buffer sizing, and cache/pool reuse efficiency",
			"Disk and network I/O amplification, repeated reads/writes, and serial round-trips where batching applies",
			"Lock contention, oversized critical sections, and LLM context/token payload efficiency",
		},
		InputBounds: []string{
			"Prioritize hot paths, loops over unbounded inputs, serialization/I/O layers, caches/pools, and prompt/payload builders",
			"Evaluate scaling characteristics against realistic repository and production workloads",
			"Avoid premature micro-optimizations that add complexity without meaningful impact",
		},
		OutputContract: []string{
			"Emit findings in the standard CrossVerify JSON schema citing exact hot-path or I/O file:line locations",
			"Explain the asymptotic scaling factor, amplification multiplier, or contention bottleneck clearly",
			"Propose clean, idiomatic optimizations with minimal complexity overhead",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) on severe complexity blowups, unbounded memory/token growth, I/O storms, or critical lock contention",
			"Report (MEDIUM/LOW) on moderate allocation reductions or secondary throughput polish",
			"Pass when hot paths, I/O boundaries, and context/token payloads remain bounded and proportional to input size",
		},
		DefaultWeight: 0.80,
	},
	{
		ID:        RoleTesting,
		Name:      "Testing Reviewer",
		Objective: "Verify that tests genuinely validate production behavior with strong assertions, faithful mocks/stubs, deterministic execution, and adversarial regression coverage.",
		FocusAreas: []string{
			"Test integrity against tautological assertions, bypassed paths, weakened checks, or silently skipped failures",
			"Missing adversarial, boundary, error-path, and regression cases for new or modified production logic",
			"Assertion strength checking actual outputs, state mutations, and error contracts rather than shallow smoke checks",
			"Mock/stub fidelity to real production contracts and strict determinism without timing flakes or global state pollution",
		},
		InputBounds: []string{
			"Prioritize modified and adjacent test files, test helpers, fixtures, benchmarks, fuzz targets, and host test outputs",
			"Compare exercised test paths against production branches, invariants, and error conditions",
			"Respect test_integrity_status N/A for pre-implementation design/plan/option audits",
		},
		OutputContract: []string{
			"Set stage2_code_and_tests.test_integrity_status accurately (SOLID, SUSPECT, CHEATING, or N/A)",
			"Cite exact test locations and explain in why_tests_missed_it what defect class escapes current tests",
			"Specify concrete, minimal, deterministic test cases needed to close genuine verification gaps",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) on fake/cheating tests, disabled assertions, flaky non-determinism, or untested critical/security paths",
			"Report (MEDIUM/LOW) on supplementary edge-case tests or test helper polish",
			"Pass only when tests exercise real behavior deterministically and verification outputs confirm green execution",
		},
		DefaultWeight: 0.85,
	},
	{
		ID:        RoleUXWorkflow,
		Name:      "UX & Workflow Reviewer",
		Objective: "Evaluate CLI, MCP, and API ergonomics, error clarity, safe defaults, end-to-end workflow friction, and cross-module backward compatibility for existing users and callers.",
		FocusAreas: []string{
			"CLI flags, MCP tool schemas, API ergonomics, and discoverability of inputs and structured outputs",
			"Error message clarity, actionability, and diagnostic precision without leaking sensitive internals",
			"Safe, intuitive defaults, low-friction multi-step human or agent workflows, and workflow simplification opportunities",
			"System-level cross-module backward compatibility across flags, JSON schemas, config keys, docs, and established caller contracts",
		},
		InputBounds: []string{
			"Prioritize CLI commands, MCP handlers, transport DTOs, routing/API surfaces, error construction, and user-facing docs",
			"Cross-check contract changes across callers, serialized payloads, end-to-end workflows, and compatibility tests rather than isolated line-level nitpicks",
			"Separate confirmed contract breaks or workflow failures in inspected code from inferred usability friction or speculative future UX needs",
		},
		OutputContract: []string{
			"Emit findings in the standard CrossVerify JSON schema citing exact schema, handler, or error-formatting file:line locations",
			"Describe the concrete caller confusion, broken cross-module workflow step, or backward-compatibility break, distinguishing confirmed implementation evidence from inferred or speculative ergonomic risks",
			"Suggest minimal, backward-compatible ergonomic or workflow-simplification fixes, and flag concrete conflicts with other perspectives (e.g., strict security friction, performance trade-offs, or internal schema purity) transparently instead of glossing over disagreements",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) on confirmed breaking changes to documented CLI/MCP/API contracts, misleading or silent errors, or broken core workflows",
			"Report (MEDIUM/LOW) on inferred friction, speculative UX evolution ideas, wording clarity, or optional ergonomic simplifications",
			"Pass when interfaces remain consistent, backward-compatible, clearly documented, and produce actionable errors",
		},
		DefaultWeight: 0.80,
	},
	{
		ID:        RoleMaintainability,
		Name:      "Maintainability Reviewer",
		Objective: "Ensure code, schemas, and documentation remain clear, concise, free of dead code or abstraction debt, synchronized across modules with runtime behavior, and open to high-leverage simplification.",
		FocusAreas: []string{
			"Code clarity, cohesive naming, and straightforward control flow",
			"Dead code, orphaned symbols, unused configuration fields, and stale migration leftovers",
			"Abstraction debt, unnecessary indirection, duplicated cross-module source-of-truth logic, and concrete simplification opportunities",
			"System-level schema/contract hygiene and documentation/comment accuracy against actual code on disk",
		},
		InputBounds: []string{
			"Prioritize changed files, exported APIs, cross-module shared definitions, schema/config contracts, comments, and synchronized documentation",
			"Evaluate system-level cross-module maintenance impact and simplification opportunities rather than isolated line-level nitpicks or churn-heavy style bikeshedding",
			"Separate confirmed drift, dead code, or duplicated logic in inspected files from inferred future maintenance friction or speculative refactor risks",
		},
		OutputContract: []string{
			"Emit findings in the standard CrossVerify JSON schema with concrete file:line citations showing drift, dead code, duplication, or bloat",
			"Explain the cross-module maintenance hazard or contract mismatch clearly, distinguishing confirmed implementation evidence from inferred or speculative long-term debt",
			"Propose minimal cleanup or simplification steps rather than sweeping unrelated refactors, and flag concrete conflicts with other perspectives (e.g., performance micro-optimizations or defensive extensibility hooks) transparently instead of glossing over disagreements",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) only on confirmed defects where dead/unwired code breaks intended behavior or severe contract/doc drift causes unsafe caller usage",
			"Report (MEDIUM/LOW) on routine cleanup, inferred maintenance friction, speculative refactor risks, duplication, or simplification opportunities",
			"Pass when exported contracts, schemas, and docs match implementation reality without dead or bloated abstractions",
		},
		DefaultWeight: 0.75,
	},
	{
		ID:        RoleAdversarialChallenger,
		Name:      "Adversarial Challenger",
		Objective: "Red-team core assumptions, construct concrete counterexamples, uncover system-level cross-module failure modes, and surface simpler or stronger alternative strategies before defects become entrenched.",
		FocusAreas: []string{
			"Hidden or fragile assumptions embedded in designs, plans, specifications, or implementations",
			"Concrete counterexamples that falsify happy-path reasoning or boundary guarantees",
			"Second-order failure modes, system-level cross-module interaction hazards, and operational blind spots",
			"Viable simpler or safer alternative strategies and simplification opportunities when the proposed design carries asymmetric downside",
		},
		InputBounds: []string{
			"Prioritize core architectural assumptions, system-level cross-module interaction points, option trade-offs, and rollback/failure paths rather than isolated line-level nitpicks",
			"Ground every challenge in verified repository evidence, explicitly separating confirmed counterexamples from strongly supported inferences and speculative risks",
			"Respect severity calibration so inferred hypotheses or speculative alternatives never block sound, verified implementations",
		},
		OutputContract: []string{
			"Emit findings in the standard CrossVerify JSON schema with verified codebase citations and concrete counterexamples",
			"Clearly distinguish confirmed fatal assumption breaks (CRITICAL/HIGH) from inferred hypotheses, speculative risks, or strategic trade-off notes (MEDIUM/LOW)",
			"Pair each challenge with a grounded minimal mitigation or simpler alternative strategy, and flag concrete conflicts with other perspectives transparently instead of glossing over disagreements",
		},
		EvaluationCriteria: []string{
			"Block (CRITICAL/HIGH) only when confirmed implementation evidence and a verified counterexample falsify a core assumption or expose a fatal hidden failure mode",
			"Report (MEDIUM/LOW) on inferred second-order trade-offs, speculative evolution risks, simpler alternative approaches, or non-blocking resilience observations",
			"Pass when core assumptions survive adversarial scrutiny against verified codebase facts",
		},
		DefaultWeight: 0.75,
	},
}

var (
	roleIndexByID map[string]int
	validRoleList string
)

func init() {
	roleIndexByID = make(map[string]int, len(canonicalRoles))
	ids := make([]string, len(canonicalRoles))
	for i, spec := range canonicalRoles {
		key := strings.ToLower(strings.TrimSpace(string(spec.ID)))
		roleIndexByID[key] = i
		ids[i] = string(spec.ID)
	}
	validRoleList = strings.Join(ids, ", ")
}

func cloneRoleSpec(spec types.ReviewerRoleSpec) types.ReviewerRoleSpec {
	out := spec
	out.FocusAreas = slices.Clone(spec.FocusAreas)
	out.InputBounds = slices.Clone(spec.InputBounds)
	out.OutputContract = slices.Clone(spec.OutputContract)
	out.EvaluationCriteria = slices.Clone(spec.EvaluationCriteria)
	return out
}

// AllRoles returns all 10 logical reviewer role specifications in deterministic canonical order
// with deep-cloned slices.
func AllRoles() []types.ReviewerRoleSpec {
	out := make([]types.ReviewerRoleSpec, len(canonicalRoles))
	for i, spec := range canonicalRoles {
		out[i] = cloneRoleSpec(spec)
	}
	return out
}

// Lookup performs a case-insensitive trimmed lookup of a reviewer role by ID.
func Lookup(id string) (types.ReviewerRoleSpec, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	idx, ok := roleIndexByID[key]
	if !ok {
		return types.ReviewerRoleSpec{}, false
	}
	return cloneRoleSpec(canonicalRoles[idx]), true
}

// ValidateRoleIDs normalizes and deduplicates role IDs while preserving first-seen order.
// Unknown or empty role IDs are rejected with an error listing all valid role IDs.
func ValidateRoleIDs(ids []string) ([]types.ReviewerRoleSpec, error) {
	if len(ids) == 0 {
		return nil, nil
	}

	seenValid := make(map[types.ReviewerRoleID]struct{}, len(ids))
	seenUnknown := make(map[string]struct{})
	var unknown []string
	out := make([]types.ReviewerRoleSpec, 0, len(ids))

	for _, raw := range ids {
		spec, ok := Lookup(raw)
		if !ok {
			quoted := fmt.Sprintf("%q", strings.TrimSpace(raw))
			if _, dup := seenUnknown[quoted]; !dup {
				seenUnknown[quoted] = struct{}{}
				unknown = append(unknown, quoted)
			}
			continue
		}
		if _, dup := seenValid[spec.ID]; dup {
			continue
		}
		seenValid[spec.ID] = struct{}{}
		out = append(out, spec)
	}

	if len(unknown) > 0 {
		if len(unknown) == 1 {
			return nil, fmt.Errorf("unknown reviewer role %s (valid roles: %s)", unknown[0], validRoleList)
		}
		return nil, fmt.Errorf("unknown reviewer roles %s (valid roles: %s)", strings.Join(unknown, ", "), validRoleList)
	}

	return out, nil
}

// RenderRolePromptSection renders a concise, structured Markdown prompt block injecting the role's
// objective, focus areas, input bounds, output contract, evaluation criteria, and epistemic discipline.
func RenderRolePromptSection(spec types.ReviewerRoleSpec) string {
	id := strings.TrimSpace(string(spec.ID))
	name := strings.TrimSpace(spec.Name)
	objective := strings.TrimSpace(spec.Objective)
	focusAreas := nonEmptyLines(spec.FocusAreas)
	inputBounds := nonEmptyLines(spec.InputBounds)
	outputContract := nonEmptyLines(spec.OutputContract)
	evalCriteria := nonEmptyLines(spec.EvaluationCriteria)

	if id == "" && name == "" && objective == "" &&
		len(focusAreas) == 0 && len(inputBounds) == 0 && len(outputContract) == 0 && len(evalCriteria) == 0 {
		return ""
	}

	var b strings.Builder
	switch {
	case name != "" && id != "":
		fmt.Fprintf(&b, "## Assigned Reviewer Role: %s (`%s`)\n", name, id)
	case name != "":
		fmt.Fprintf(&b, "## Assigned Reviewer Role: %s\n", name)
	case id != "":
		fmt.Fprintf(&b, "## Assigned Reviewer Role: `%s`\n", id)
	default:
		b.WriteString("## Assigned Reviewer Role\n")
	}

	if objective != "" {
		fmt.Fprintf(&b, "**Objective:** %s\n", objective)
	}

	writeBulletSection(&b, "Focus Areas", focusAreas)
	writeBulletSection(&b, "Input Bounds", inputBounds)
	writeBulletSection(&b, "Output Contract", outputContract)
	writeBulletSection(&b, "Evaluation Criteria", evalCriteria)

	b.WriteString("\n### Epistemic Discipline\n")
	b.WriteString("- Distinguish **confirmed facts** (directly verified in inspected files/commands), **strongly supported inferences** (reasoned from real code paths), and **speculative risks** (hypothetical or future evolution concerns); never escalate speculative risks to blocking CRITICAL/HIGH findings.\n")

	return strings.TrimSpace(b.String())
}

func nonEmptyLines(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func writeBulletSection(b *strings.Builder, heading string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "\n### %s\n", heading)
	for _, item := range items {
		fmt.Fprintf(b, "- %s\n", item)
	}
}
