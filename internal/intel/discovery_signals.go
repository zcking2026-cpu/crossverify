package intel

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	discMaxSourceScanFiles   = 120
	discMaxSourceScanBytes   = 256 * 1024
	discHighParamThreshold   = 7
	discDeepNestingThreshold = 5
	discMaxSignalsPerKind    = 4
)

var (
	discEmptyCatchRe      = regexp.MustCompile(`(?m)\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}`)
	discPythonBareExcept  = regexp.MustCompile(`(?m)^[ \t]*except(?:\s+Exception)?\s*:\s*(?:#[^\n]*)?\r?\n[ \t]+pass\b`)
	discTodoMarkerRe      = regexp.MustCompile(`(?i)\b(TODO|FIXME|TBD|NOT IMPLEMENTED|UNIMPLEMENTED)\b`)
	discCodeTodoCommentRe = regexp.MustCompile(`(?i)\b(TODO|FIXME|TBD)\s*(?:\([^)]*\))?\s*:\s*(.{6,})`)
	discJSStubRe           = regexp.MustCompile(`(?i)\bthrow\s+new\s+\w*Error\s*\(\s*['"\x60][^'"\x60]*(?:not implemented|unimplemented|todo)[^'"\x60]*['"\x60]`)
	discPythonStubRe       = regexp.MustCompile(`(?m)\braise\s+NotImplementedError\b`)
	discPyClassRe          = regexp.MustCompile(`^[ \t]*class[ \t]+[A-Za-z_]\w*(?:[ \t]*\([^)]*\))?[ \t]*:`)
	discPyDefRe            = regexp.MustCompile(`^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(`)
	discPyResourceRe       = regexp.MustCompile(`\b(?:open|create_connection|connect|Client|Session|Pool|cursor|Channel|Connection)\s*\(|\b(?:socket|sqlite3|psycopg|redis|kafka|pika|amqp|aiohttp|httpx|urllib)\b|\brequests\.Session\b`)
	discJSClassHeadRe      = regexp.MustCompile(`^(?:export[ \t]+(?:default[ \t]+)?)?(?:abstract[ \t]+)?class[ \t]+[A-Za-z_$][\w$]*`)
	discJSFuncDeclHeadRe   = regexp.MustCompile(`^(?:export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+)?function[ \t]+(connect|close|disconnect|shutdown|teardown|dispose)[ \t]*\(`)
	discJSMethodDeclHeadRe = regexp.MustCompile(`^(?:(?:public|private|protected|static|override)[ \t]+)*(?:async[ \t]+)?(connect|close|disconnect|shutdown|teardown|dispose)[ \t]*\(`)
	discJSResourceRe       = regexp.MustCompile(`\b(?:new[ \t]+(?:WebSocket|EventSource)|createConnection|createPool|dgram\.createSocket|(?:net|tls)\.connect|(?:fs\.)?open|connect|Client|Pool)\s*\(`)
	discPyTeardownNames    = map[string]bool{
		"close": true, "disconnect": true, "shutdown": true, "teardown": true, "dispose": true, "__exit__": true, "__aexit__": true,
	}
	discUncheckedErrFuncs = map[string]bool{
		"Decode":      true,
		"Unmarshal":   true,
		"WriteFile":   true,
		"MkdirAll":    true,
		"Rename":      true,
		"Save":        true,
		"Commit":      true,
		"Exec":        true,
		"ExecContext": true,
		"Flush":       true,
		"Sync":        true,
		"Encode":      true,
	}
	discInnerLayerTokens = map[string]bool{
		"types": true, "domain": true, "model": true, "models": true, "core": true, "entity": true, "entities": true,
	}
	discOuterLayerTokens = map[string]bool{
		"cli": true, "cmd": true, "mcp": true, "http": true, "server": true, "ui": true, "web": true,
		"handler": true, "handlers": true, "transport": true, "api": true, "routes": true, "router": true,
		"controller": true, "controllers": true, "gateway": true,
	}
)

// ClassifyDiscoveryOpportunity derives the canonical 5-bucket DiscoveryClassification
// from an opportunity's epistemic tier, perspective, evolution category, and source kind.
// Model-generated items can NEVER receive confirmed_defect (preserving epistemic honesty).
func ClassifyDiscoveryOpportunity(opp types.DiscoveryOpportunity) types.DiscoveryClassification {
	if opp.EvolutionCategory != "" || opp.EpistemicTier == types.EpistemicSpeculative {
		return types.DiscoverySpeculativeFutureIdea
	}
	isModel := strings.EqualFold(strings.TrimSpace(opp.SourceKind), "model_inference")

	// Preserve valid explicit classification when consistent with epistemic bounds.
	if opp.Classification.IsValid() {
		if isModel && opp.Classification == types.DiscoveryConfirmedDefect {
			return types.DiscoveryInferredOpportunity
		}
		if opp.Classification == types.DiscoveryConfirmedDefect &&
			opp.EpistemicTier != types.EpistemicConfirmed &&
			opp.EpistemicTier != types.EpistemicStronglySupported {
			return types.DiscoveryInferredOpportunity
		}
		return opp.Classification
	}

	if opp.Perspective == types.PerspectiveFunctionalCompleteness &&
		(strings.Contains(strings.ToLower(opp.ID), "unmatched") ||
			strings.Contains(strings.ToLower(opp.ID), "functional_completeness:") ||
			strings.Contains(strings.ToLower(opp.ID), "incomplete_req") ||
			strings.Contains(strings.ToLower(opp.ID), "stub")) {
		return types.DiscoveryRequiredOmission
	}

	lowID := strings.ToLower(opp.ID)
	if !isModel && (strings.Contains(lowID, "parse_error") ||
		strings.Contains(lowID, "ignored_err") ||
		strings.Contains(lowID, "empty_catch") ||
		strings.Contains(lowID, "raw_500") ||
		strings.Contains(lowID, "empty_slice_index") ||
		strings.Contains(lowID, "unbounded_body")) {
		return types.DiscoveryConfirmedDefect
	}

	if !isModel && (opp.EpistemicTier == types.EpistemicConfirmed || opp.EpistemicTier == types.EpistemicStronglySupported) {
		return types.DiscoveryStronglySupportedOpportunity
	}
	return types.DiscoveryInferredOpportunity
}

// discDeepCodeSignals performs bounded, read-only, deny-filtered Go AST and multi-language
// source inspections to surface concrete error-handling omissions, edge-case hazards,
// incomplete stubs, poor UX feedback, simplification targets, and architectural constraints.
func discDeepCodeSignals(
	sb *sandbox.Sandbox,
	idx *discWorkspaceIndex,
	g *types.ProjectKnowledgeGraph,
	perspSet map[types.DiscoveryPerspective]bool,
	structuralTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	if sb == nil || idx == nil || g == nil || len(idx.inScopeFiles) == 0 {
		return nil
	}
	allow := func(p types.DiscoveryPerspective) bool {
		return len(perspSet) == 0 || perspSet[p]
	}

	var out []types.DiscoveryOpportunity
	counts := map[string]int{}
	canEmit := func(kind string) bool {
		return counts[kind] < discMaxSignalsPerKind
	}
	emit := func(kind string, opp types.DiscoveryOpportunity) {
		if !canEmit(kind) {
			return
		}
		counts[kind]++
		out = append(out, opp)
	}

	// 1. Architectural constraints: inward-layer imports & internal module import cycles.
	if allow(types.PerspectiveArchitecture) {
		for _, opp := range discDetectArchitecturalConstraints(idx, structuralTier) {
			emit("arch_constraint", opp)
		}
	}

	// 2. Missing user workflows: lifecycle asymmetry (Create/Start/Save without Delete/Cancel/Close)
	//    and incomplete TODO/TBD requirement statements in indexed markdown specs.
	if allow(types.PerspectiveFunctionalCompleteness) {
		for _, opp := range discDetectWorkflowAndReqOmissions(idx) {
			emit("workflow_omission", opp)
		}
	}

	// 3. Per-file bounded AST / source inspection for Go, JS/TS, and Python.
	needSourceScan := allow(types.PerspectiveReliability) ||
		allow(types.PerspectiveCodeQuality) ||
		allow(types.PerspectiveFunctionalCompleteness) ||
		allow(types.PerspectiveUserExperience) ||
		allow(types.PerspectiveMaintainability) ||
		allow(types.PerspectiveArchitecture)
	if !needSourceScan {
		return out
	}

	scanned := 0
	for _, fp := range idx.inScopeFiles {
		if scanned >= discMaxSourceScanFiles {
			break
		}
		if sb.IsSensitivePath(fp) || isTestFocusPath(fp) {
			continue
		}
		fs, ok := g.Files[fp]
		if !ok || fs.Size <= 0 || fs.Size > discMaxSourceScanBytes {
			continue
		}
		ext := strings.ToLower(path.Ext(fp))
		isGo := ext == ".go"
		isScript := ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".py"
		if !isGo && !isScript {
			continue
		}

		raw, _, _, _, rerr := sb.ReadWorkspaceBytes(fp)
		if rerr != nil || len(raw) == 0 {
			continue
		}
		scanned++

		if isGo {
			for _, item := range discScanGoSourceAST(fp, raw, allow, structuralTier) {
				emit(item.kind, item.opp)
			}
		} else {
			for _, item := range discScanScriptSource(fp, ext, string(raw), allow) {
				emit(item.kind, item.opp)
			}
		}
	}

	return out
}

type discTaggedSignal struct {
	kind string
	opp  types.DiscoveryOpportunity
}

func discDetectArchitecturalConstraints(
	idx *discWorkspaceIndex,
	structuralTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity

	// Detect inner-layer -> outer-layer dependency leaks.
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.InternalImports) == 0 {
			continue
		}
		if !discModuleHasLayerToken(modName, discInnerLayerTokens) {
			continue
		}
		for _, imp := range m.InternalImports {
			if !discModuleHasLayerToken(imp, discOuterLayerTokens) {
				continue
			}
			refs := discModulePrimaryRefs(m, 2)
			if im, ok := idx.modules[imp]; ok && len(im.SourceFiles) > 0 {
				refs = append(refs, im.SourceFiles[0])
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:architecture:layer_leak:%s->%s", modName, imp),
				Title:                   fmt.Sprintf("Architectural boundary violation: core module %s imports outer layer %s", modName, imp),
				Perspective:             types.PerspectiveArchitecture,
				Classification:          types.DiscoveryStronglySupportedOpportunity,
				Bucket:                  types.BucketValuableImprovement,
				SourceKind:              "static_analysis",
				EpistemicTier:           structuralTier,
				WhatIsMissing:           fmt.Sprintf("Core/domain module %s directly imports outer delivery/transport layer %s, inverting clean dependency direction.", modName, imp),
				Problem:                 fmt.Sprintf("Core module %s directly imports outer layer %s, inverting architectural dependency direction.", modName, imp),
				WhyItMatters:            "When domain or type packages depend on CLI, HTTP, MCP, or transport layers, core logic cannot be reused or tested independently and circular dependencies emerge.",
				ImpactScope:             fmt.Sprintf("Modules: %s, %s | Workflow: Cross-layer refactoring, testing, and reuse.", modName, imp),
				WhyWorthHandling:        "Prevents transport/UI changes from forcing breaking domain edits or dependency cycles.",
				AffectedWorkflow:        fmt.Sprintf("Cross-layer refactoring, testing, and reuse of %s.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Outer transport/UI changes force breaking changes in core domain types and block modular decomposition.",
				RecommendedSolution:     fmt.Sprintf("Invert the dependency by defining an interface in %s and implementing it inside %s.", modName, imp),
				Alternatives: []string{
					fmt.Sprintf("Define a narrow domain interface inside %s implemented by %s via dependency injection", modName, imp),
					fmt.Sprintf("Move shared transport-neutral DTOs/helpers out of %s into a standalone utility package", imp),
				},
				EstimatedCost:           "Medium (0.5-1.5 days to extract an interface and reverse the import).",
				ExpectedBenefit:         "Restores clean architectural layering and decouples core models from transport details.",
				PotentialSideEffects: []string{
					fmt.Sprintf("Requires updating initialization wiring where %s dependencies are injected into %s", imp, modName),
				},
				VerificationMethod:      fmt.Sprintf("Verify compilation, absence of %s -> %s import edges, and pass `go test -race ./...`", modName, imp),
				UserValue:               2,
				EngineeringImpact:       5,
				ImplementationCost:      2,
				TechnicalRisk:           2,
				Confidence:              0.88,
			})
		}
	}

	// Detect 2-hop and 3-hop internal import cycles (including read-time resolved JS/TS and Python imports).
	out = append(out, detectModuleCycles(idx, structuralTier)...)
	return out
}

func canonicalizeModuleCycle(cycle []string) []string {
	if len(cycle) <= 1 {
		return append([]string(nil), cycle...)
	}
	minIdx := 0
	for i := 1; i < len(cycle); i++ {
		if cycle[i] < cycle[minIdx] {
			minIdx = i
		}
	}
	out := make([]string, len(cycle))
	for i := range cycle {
		out[i] = cycle[(minIdx+i)%len(cycle)]
	}
	return out
}

func detectModuleCycles(
	idx *discWorkspaceIndex,
	structuralTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	seenCycles := map[string]bool{}
	for _, a := range idx.moduleOrder {
		ma := idx.modules[a]
		if ma == nil || len(ma.SourceFiles) == 0 {
			continue
		}
		for _, b := range ma.InternalImports {
			if b == a {
				continue
			}
			mb, ok := idx.modules[b]
			if !ok || mb == nil || len(mb.SourceFiles) == 0 {
				continue
			}

			// 2-hop mutual cycle: a -> b -> a.
			if discSliceContains(mb.InternalImports, a) && (ma.InScope || mb.InScope) {
				canon := canonicalizeModuleCycle([]string{a, b})
				key := strings.Join(canon, "->")
				if !seenCycles[key] {
					seenCycles[key] = true
					m0, m1 := idx.modules[canon[0]], idx.modules[canon[1]]
					refs := discModulePrimaryRefs(m0, 1)
					refs = append(refs, discModulePrimaryRefs(m1, 1)...)
					out = append(out, types.DiscoveryOpportunity{
						ID:                      fmt.Sprintf("disc:architecture:cycle:%s:%s", canon[0], canon[1]),
						Title:                   fmt.Sprintf("Circular module dependency between %s and %s", canon[0], canon[1]),
						Perspective:             types.PerspectiveArchitecture,
						Classification:          types.DiscoveryStronglySupportedOpportunity,
						Bucket:                  types.BucketValuableImprovement,
						SourceKind:              "static_analysis",
						EpistemicTier:           structuralTier,
						WhatIsMissing:           fmt.Sprintf("Modules %s and %s mutually import each other, creating an architectural dependency cycle.", canon[0], canon[1]),
						Problem:                 fmt.Sprintf("Mutual import cycle exists between %s and %s.", canon[0], canon[1]),
						WhyItMatters:            "Mutual module cycles complicate initialization order, break modular builds/bundlers, and prevent isolated reasoning or testing.",
						ImpactScope:             fmt.Sprintf("Modules: %s, %s | Workflow: Building, bundling, and modifying these modules.", canon[0], canon[1]),
						WhyWorthHandling:        "Eliminates circular init fragility and restores isolated package testing.",
						AffectedWorkflow:        fmt.Sprintf("Building, bundling, and modifying %s and %s.", canon[0], canon[1]),
						EvidenceRefs:            refs,
						ConsequenceIfUnresolved: "Changes in either module risk runtime initialization bugs and cascading regressions across both packages.",
						RecommendedSolution:     fmt.Sprintf("Extract shared contracts or helper primitives into a lower-level module imported by both %s and %s.", canon[0], canon[1]),
						Alternatives: []string{
							fmt.Sprintf("Extract shared interfaces/types into a neutral base module depended upon by %s and %s", canon[0], canon[1]),
							fmt.Sprintf("Merge tightly coupled sub-components into one cohesive module owning the boundary"),
						},
						EstimatedCost:           "Medium (1-2 days to extract shared interfaces/types).",
						ExpectedBenefit:         "Eliminates circular initialization fragility and simplifies module boundaries.",
						PotentialSideEffects: []string{
							"Breaking the cycle updates import statements across both modules and callers",
						},
						VerificationMethod:      fmt.Sprintf("Re-run build/bundler and verify cycle disappears between %s and %s", canon[0], canon[1]),
						UserValue:               2,
						EngineeringImpact:       5,
						ImplementationCost:      3,
						TechnicalRisk:           2,
						Confidence:              0.92,
					})
				}
			}

			// 3-hop cycle: a -> b -> c -> a.
			for _, c := range mb.InternalImports {
				if c == a || c == b {
					continue
				}
				mc, okC := idx.modules[c]
				if !okC || mc == nil || len(mc.SourceFiles) == 0 {
					continue
				}
				if !discSliceContains(mc.InternalImports, a) {
					continue
				}
				if !ma.InScope && !mb.InScope && !mc.InScope {
					continue
				}
				canon := canonicalizeModuleCycle([]string{a, b, c})
				key := strings.Join(canon, "->")
				if seenCycles[key] {
					continue
				}
				seenCycles[key] = true
				m0, m1, m2 := idx.modules[canon[0]], idx.modules[canon[1]], idx.modules[canon[2]]
				refs := discModulePrimaryRefs(m0, 1)
				refs = append(refs, discModulePrimaryRefs(m1, 1)...)
				refs = append(refs, discModulePrimaryRefs(m2, 1)...)
				out = append(out, types.DiscoveryOpportunity{
					ID:                      fmt.Sprintf("disc:architecture:cycle:%s:%s:%s", canon[0], canon[1], canon[2]),
					Title:                   fmt.Sprintf("Circular module dependency cycle: %s -> %s -> %s -> %s", canon[0], canon[1], canon[2], canon[0]),
					Perspective:             types.PerspectiveArchitecture,
					Classification:          types.DiscoveryStronglySupportedOpportunity,
					Bucket:                  types.BucketValuableImprovement,
					SourceKind:              "static_analysis",
					EpistemicTier:           structuralTier,
					WhatIsMissing:           fmt.Sprintf("Modules %s, %s, and %s form a 3-hop circular import cycle (%s -> %s -> %s -> %s).", canon[0], canon[1], canon[2], canon[0], canon[1], canon[2], canon[0]),
					Problem:                 fmt.Sprintf("3-hop circular import cycle connects %s -> %s -> %s -> %s.", canon[0], canon[1], canon[2], canon[0]),
					WhyItMatters:            "Circular module dependency chains complicate initialization order, break modular builds/bundlers, and prevent isolated reasoning or testing.",
					ImpactScope:             fmt.Sprintf("Modules: %s, %s, %s | Workflow: Building, bundling, and modifying.", canon[0], canon[1], canon[2]),
					WhyWorthHandling:        "Breaks 3-way circular initialization hazards and enables isolated testing.",
					AffectedWorkflow:        fmt.Sprintf("Building, bundling, and modifying %s, %s, and %s.", canon[0], canon[1], canon[2]),
					EvidenceRefs:            refs,
					ConsequenceIfUnresolved: "Changes in any module in the cycle risk runtime initialization bugs and cascading regressions across all three packages.",
					RecommendedSolution:     fmt.Sprintf("Extract shared contracts or helper primitives into a lower-level module to break the %s -> %s -> %s -> %s cycle.", canon[0], canon[1], canon[2], canon[0]),
					Alternatives: []string{
						fmt.Sprintf("Invert the weakest import edge along %s -> %s -> %s via an interface callback", canon[0], canon[1], canon[2]),
						fmt.Sprintf("Extract shared contracts into a shared lower-level module imported by %s, %s, and %s", canon[0], canon[1], canon[2]),
					},
					EstimatedCost:           "Medium (1-2 days to extract shared interfaces/types).",
					ExpectedBenefit:         "Eliminates circular initialization fragility and simplifies module boundaries.",
					PotentialSideEffects: []string{
						"Reversing the cycle edge requires updating imports across the three participating modules",
					},
					VerificationMethod:      fmt.Sprintf("Run build/test checks and confirm the %s/%s/%s import cycle is acyclic", canon[0], canon[1], canon[2]),
					UserValue:               2,
					EngineeringImpact:       5,
					ImplementationCost:      3,
					TechnicalRisk:           2,
					Confidence:              0.90,
				})
			}
		}
	}
	return out
}

func discModuleHasLayerToken(modName string, tokens map[string]bool) bool {
	for _, seg := range strings.Split(strings.ToLower(normalizeSlashPath(modName)), "/") {
		if tokens[seg] {
			return true
		}
	}
	return false
}

func discSliceContains(items []string, needle string) bool {
	for _, it := range items {
		if it == needle {
			return true
		}
	}
	return false
}

func discDetectWorkflowAndReqOmissions(idx *discWorkspaceIndex) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity

	// A. Incomplete requirement markers (TODO / TBD / FIXME) inside documented requirements.
	for _, req := range idx.requirements {
		text := strings.TrimSpace(req.Summary)
		if text == "" {
			text = strings.TrimSpace(req.Name)
		}
		if !discTodoMarkerRe.MatchString(text) {
			continue
		}
		ref := discFormatCitation(req.Path, req.Line)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:functional_completeness:incomplete_req:%s", types.SHA256Hex([]byte(req.ID))[:10]),
			Title:                   fmt.Sprintf("Incomplete requirement specification at %s", ref),
			Perspective:             types.PerspectiveFunctionalCompleteness,
			Classification:          types.DiscoveryRequiredOmission,
			Bucket:                  types.BucketMandatoryCorrection,
			SourceKind:              "static_analysis",
			EpistemicTier:           types.EpistemicStronglySupported,
			WhatIsMissing:           fmt.Sprintf("Requirement statement at %s contains an unresolved placeholder marker (TODO/TBD/FIXME): %q.", ref, sanitizeText(text, 180)),
			Problem:                 fmt.Sprintf("Spec at %s contains unresolved TODO/TBD/FIXME placeholder criteria.", ref),
			WhyItMatters:            "Unresolved requirement placeholders lead to ambiguous implementations, missing edge-case behavior, and divergent assumptions between engineers.",
			ImpactScope:             fmt.Sprintf("Spec: %s | Workflow: Feature specification and acceptance verification.", req.Path),
			WhyWorthHandling:        "Prevents silent behavioral omissions caused by ambiguous specification placeholders.",
			AffectedWorkflow:        fmt.Sprintf("Feature specification and acceptance verification defined in %s.", req.Path),
			EvidenceRefs:            []string{ref},
			ConsequenceIfUnresolved: "Implementers either omit the behavior or guess conflicting semantics that fail user expectations.",
			RecommendedSolution:     fmt.Sprintf("Clarify the concrete acceptance criteria and failure behavior at %s before finalizing implementation.", ref),
			Alternatives: []string{
				fmt.Sprintf("Resolve the open spec placeholder at %s with explicit schema and error rules", ref),
				fmt.Sprintf("Explicitly move the placeholder out of %s into a tracked post-release backlog milestone", req.Path),
			},
			EstimatedCost:           "Low (<0.5 day to finalize specification and acceptance tests).",
			ExpectedBenefit:         "Eliminates requirement ambiguity and prevents functional omissions.",
			PotentialSideEffects: []string{
				"Finalizing concrete acceptance criteria may require updating existing parser/handler behavior",
			},
			VerificationMethod:      fmt.Sprintf("Confirm placeholder marker is removed from %s and mapped to automated acceptance tests", ref),
			UserValue:               4,
			EngineeringImpact:       4,
			ImplementationCost:      1,
			TechnicalRisk:           1,
			Confidence:              0.90,
		})
	}

	// B. Lifecycle workflow asymmetry: module exposes create/start/save + read APIs/methods
	//    without any cancel/delete/revoke/close/rollback workflow counterpart.
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 {
			continue
		}
		var hasCreate, hasRead, hasTeardown bool
		var createRef string
		for _, fn := range m.ExportedFuncs {
			low := strings.ToLower(fn.Name)
			if strings.HasPrefix(low, "create") || strings.HasPrefix(low, "start") || strings.HasPrefix(low, "register") || strings.HasPrefix(low, "add") {
				hasCreate = true
				if createRef == "" {
					createRef = discFormatCitation(fn.Path, fn.Line)
				}
			}
			if strings.HasPrefix(low, "get") || strings.HasPrefix(low, "list") || strings.HasPrefix(low, "load") || strings.HasPrefix(low, "find") {
				hasRead = true
			}
			if strings.HasPrefix(low, "delete") || strings.HasPrefix(low, "remove") || strings.HasPrefix(low, "cancel") ||
				strings.HasPrefix(low, "revoke") || strings.HasPrefix(low, "close") || strings.HasPrefix(low, "stop") ||
				strings.HasPrefix(low, "rollback") || strings.HasPrefix(low, "archive") || strings.HasPrefix(low, "purge") ||
				strings.HasPrefix(low, "invalidate") || strings.HasPrefix(low, "clear") || strings.HasPrefix(low, "reset") {
				hasTeardown = true
			}
		}
		for _, api := range m.APIs {
			low := strings.ToLower(api.Name)
			if strings.Contains(low, "post ") || strings.Contains(low, "create") || strings.Contains(low, "start") {
				hasCreate = true
				if createRef == "" {
					createRef = discFormatCitation(api.Path, api.Line)
				}
			}
			if strings.Contains(low, "get ") || strings.Contains(low, "list") {
				hasRead = true
			}
			if strings.Contains(low, "delete ") || strings.Contains(low, "cancel") || strings.Contains(low, "revoke") || strings.Contains(low, "remove") {
				hasTeardown = true
			}
		}
		if hasCreate && hasRead && !hasTeardown && (len(m.APIs) > 0 || len(m.MutatingFuncs) >= 2) {
			refs := discModulePrimaryRefs(m, 2)
			if createRef != "" {
				refs = append([]string{createRef}, refs...)
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:functional_completeness:missing_teardown:%s", modName),
				Title:                   fmt.Sprintf("Lifecycle workflow gap in %s: creation/read paths lack delete/cancel/cleanup operation", modName),
				Perspective:             types.PerspectiveFunctionalCompleteness,
				Classification:          types.DiscoveryInferredOpportunity,
				Bucket:                  types.BucketValuableImprovement,
				SourceKind:              "static_analysis",
				EpistemicTier:           types.EpistemicInferred,
				WhatIsMissing:           fmt.Sprintf("Module %s implements creation and read operations without a corresponding delete, cancel, revoke, or cleanup lifecycle path.", modName),
				Problem:                 fmt.Sprintf("Module %s supports create/read lifecycle paths without a symmetric cancel/delete/cleanup operation.", modName),
				WhyItMatters:            "Users and operators who can create or start resources need an explicit, safe way to cancel, delete, or recover from mistaken or stale entries.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: End-to-end resource lifecycle management.", modName),
				WhyWorthHandling:        "Prevents orphaned/stale entities from accumulating without safe self-service teardown.",
				AffectedWorkflow:        fmt.Sprintf("End-to-end resource lifecycle management in %s.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Stale or erroneous records accumulate without self-service cancellation or cleanup, forcing manual intervention.",
				RecommendedSolution:     fmt.Sprintf("Evaluate adding a corresponding delete/cancel/cleanup operation in %s with idempotent semantics and tests.", modName),
				Alternatives: []string{
					fmt.Sprintf("Add an explicit idempotent cancel/delete operation alongside creation APIs in %s", modName),
					fmt.Sprintf("Add bounded TTL expiration or background garbage collection if explicit deletion is not user-driven"),
				},
				EstimatedCost:           "Low-Medium (0.5-1 day to add teardown workflow and tests).",
				ExpectedBenefit:         "Completes the user lifecycle workflow and reduces operational cleanup burden.",
				PotentialSideEffects: []string{
					"Teardown paths require authorization checks and idempotency handling for in-flight state",
				},
				VerificationMethod:      fmt.Sprintf("Add create-then-cancel/delete round-trip and idempotent teardown tests in %s", modName),
				UserValue:               4,
				EngineeringImpact:       3,
				ImplementationCost:      2,
				TechnicalRisk:           1,
				Confidence:              0.68,
			})
		}
	}
	return out
}

func discScanGoSourceAST(
	fp string,
	raw []byte,
	allow func(types.DiscoveryPerspective) bool,
	structuralTier types.EpistemicTier,
) []discTaggedSignal {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fp, raw, parser.ParseComments)
	if err != nil {
		return nil
	}

	var out []discTaggedSignal
	isEntryCLI := strings.HasPrefix(fp, "cmd/") && file.Name != nil && file.Name.Name == "main"
	hasUsageOrHelp := strings.Contains(strings.ToLower(string(raw)), "usage") ||
		strings.Contains(strings.ToLower(string(raw)), "help")

	// 0. Source-comment TODO/FIXME/TBD requirement omission markers.
	if allow(types.PerspectiveFunctionalCompleteness) {
		for _, cg := range file.Comments {
			if cg == nil {
				continue
			}
			emittedInGroup := false
			for _, c := range cg.List {
				if emittedInGroup || c == nil {
					continue
				}
				m := discCodeTodoCommentRe.FindStringSubmatch(c.Text)
				if len(m) < 3 {
					continue
				}
				marker := strings.ToUpper(strings.TrimSpace(m[1]))
				detail := sanitizeText(strings.TrimSpace(strings.TrimSuffix(m[2], "*/")), 160)
				line := fset.Position(c.Pos()).Line
				ref := discFormatCitation(fp, line)
				out = append(out, discTaggedSignal{
					kind: "incomplete_req_code",
					opp: types.DiscoveryOpportunity{
						ID:                      fmt.Sprintf("disc:functional_completeness:incomplete_req:%s:%d", fp, line),
						Title:                   fmt.Sprintf("Unfinished requirement (%s) in %s", marker, ref),
						Perspective:             types.PerspectiveFunctionalCompleteness,
						Classification:          types.DiscoveryRequiredOmission,
						Bucket:                  types.BucketMandatoryCorrection,
						SourceKind:              "static_analysis",
						EpistemicTier:           types.EpistemicStronglySupported,
						WhatIsMissing:           fmt.Sprintf("Source comment at %s records unfinished requirement work (%s: %s).", ref, marker, detail),
						Problem:                 fmt.Sprintf("Code comment at %s documents unfinished %s work: %s.", ref, marker, detail),
						WhyItMatters:            "Unresolved TODO/FIXME/TBD markers in production code frequently indicate omitted business rules, missing validation, or incomplete user workflows.",
						ImpactScope:             fmt.Sprintf("File: %s | Workflow: Feature behavior in this path.", fp),
						WhyWorthHandling:        "Prevents shipping incomplete business rules or silent edge-case omissions.",
						AffectedWorkflow:        fmt.Sprintf("Feature behavior implemented in %s.", fp),
						EvidenceRefs:            []string{ref},
						ConsequenceIfUnresolved: "Shipped behavior remains incomplete relative to stated requirements or edge cases.",
						RecommendedSolution:     fmt.Sprintf("Implement the missing requirement noted at %s (%s) with unit tests, or explicitly track and scope it as deferred.", ref, detail),
						Alternatives: []string{
							fmt.Sprintf("Implement the pending behavior at %s alongside focused unit tests", ref),
							fmt.Sprintf("Convert %s into an explicit tracked work item or return a clear unsupported error if intentionally deferred", ref),
						},
						EstimatedCost:           "Low-Medium (0.5-1 day depending on scope).",
						ExpectedBenefit:         "Closes tracked requirement omissions before release.",
						PotentialSideEffects: []string{
							"Completing the missing rule may change edge-case outputs for callers currently relying on no-op behavior",
						},
						VerificationMethod:      fmt.Sprintf("Remove the %s placeholder at %s and run `go test -race` covering the completed case", marker, ref),
						UserValue:               4,
						EngineeringImpact:       4,
						ImplementationCost:      2,
						TechnicalRisk:           1,
						Confidence:              0.88,
					},
				})
				emittedInGroup = true
			}
		}
	}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnName := fn.Name.Name
		fnLine := fset.Position(fn.Pos()).Line
		fnRef := discFormatCitation(fp, fnLine)

		// 1. Unimplemented stub detection (panic("not implemented") / errors.New("not implemented")).
		if allow(types.PerspectiveFunctionalCompleteness) {
			if stubLine := discFindGoStubLine(fset, fn.Body); stubLine > 0 {
				stubRef := discFormatCitation(fp, stubLine)
				out = append(out, discTaggedSignal{
					kind: "stub_impl",
					opp: types.DiscoveryOpportunity{
						ID:                      fmt.Sprintf("disc:functional_completeness:stub_impl:%s:%s", fp, fnName),
						Title:                   fmt.Sprintf("Unimplemented stub in %s (%s)", fnName, stubRef),
						Perspective:             types.PerspectiveFunctionalCompleteness,
						Classification:          types.DiscoveryRequiredOmission,
						Bucket:                  types.BucketMandatoryCorrection,
						SourceKind:              "static_analysis",
						EpistemicTier:           types.EpistemicConfirmed,
						WhatIsMissing:           fmt.Sprintf("Function %s at %s contains a 'not implemented' stub or panic placeholder.", fnName, stubRef),
						Problem:                 fmt.Sprintf("Function %s contains an active runtime panic/unimplemented stub at %s.", fnName, stubRef),
						WhyItMatters:            "Stubbed handlers or methods crash or fail at runtime when users exercise that workflow path.",
						ImpactScope:             fmt.Sprintf("File: %s (%s) | Workflow: Execution path invoking %s.", fp, fnName, fnName),
						WhyWorthHandling:        "Eliminates guaranteed runtime crashes or NotImplemented errors on reachable workflows.",
						AffectedWorkflow:        fmt.Sprintf("Execution path invoking %s in %s.", fnName, fp),
						EvidenceRefs:            []string{stubRef},
						ConsequenceIfUnresolved: "Callers hit runtime panics or unimplemented errors in production workflows.",
						RecommendedSolution:     fmt.Sprintf("Complete the implementation of %s at %s with edge-case tests, or explicitly gate/remove the unfinished entrypoint.", fnName, stubRef),
						Alternatives: []string{
							fmt.Sprintf("Implement the production behavior inside %s at %s with unit/integration tests", fnName, stubRef),
							fmt.Sprintf("Remove or feature-gate %s if the workflow is not ready for public exposure", fnName),
						},
						EstimatedCost:           "Medium (0.5-2 days depending on workflow scope).",
						ExpectedBenefit:         "Eliminates runtime failures on unfinished user paths.",
						PotentialSideEffects: []string{
							"Enabling real execution in a previously stubbed path activates downstream state/IO dependencies",
						},
						VerificationMethod:      fmt.Sprintf("Add nominal and error-path tests invoking %s and run `go test -race ./...` without panics", fnName),
						UserValue:               5,
						EngineeringImpact:       5,
						ImplementationCost:      2,
						TechnicalRisk:           2,
						Confidence:              0.96,
					},
				})
			}
		}

		// 2. Ignored error return on critical mutating/parse/IO calls outside defer cleanup.
		if allow(types.PerspectiveReliability) {
			if callName, errLine := discFindIgnoredErrorCall(fset, fn.Body); errLine > 0 {
				errRef := discFormatCitation(fp, errLine)
				out = append(out, discTaggedSignal{
					kind: "ignored_err",
					opp: types.DiscoveryOpportunity{
						ID:                      fmt.Sprintf("disc:reliability:ignored_err:%s:%d", fp, errLine),
						Title:                   fmt.Sprintf("Ignored error return from %s in %s (%s)", callName, fnName, errRef),
						Perspective:             types.PerspectiveReliability,
						Classification:          types.DiscoveryConfirmedDefect,
						Bucket:                  types.BucketMandatoryCorrection,
						SourceKind:              "static_analysis",
						EpistemicTier:           types.EpistemicConfirmed,
						WhatIsMissing:           fmt.Sprintf("Function %s discards the error return of %s via blank identifier `_` at %s without checking or propagating failure.", fnName, callName, errRef),
						Problem:                 fmt.Sprintf("Ignored error return from %s via `_` inside %s at %s.", callName, fnName, errRef),
						WhyItMatters:            "Silently discarding errors from persistence, decoding, or I/O calls causes silent data corruption, partial writes, or misleading success responses.",
						ImpactScope:             fmt.Sprintf("File: %s (%s) | Workflow: Error handling and failure recovery.", fp, fnName),
						WhyWorthHandling:        "Prevents silent data corruption and misleading success responses on decode/write failures.",
						AffectedWorkflow:        fmt.Sprintf("Error handling and failure recovery inside %s (%s).", fnName, fp),
						EvidenceRefs:            []string{errRef},
						ConsequenceIfUnresolved: "Failed writes, invalid payloads, or I/O errors go unnoticed and corrupt downstream state.",
						RecommendedSolution:     fmt.Sprintf("Check and handle or propagate the error returned by %s at %s with a targeted failure-path unit test.", callName, errRef),
						Alternatives: []string{
							fmt.Sprintf("Return the wrapped error from %s at %s to the caller", fnName, errRef),
							fmt.Sprintf("Handle the error locally in %s (HTTP error status or rollback/retry) if signature must stay unchanged", fnName),
						},
						EstimatedCost:           "Low (<2 hours to propagate error and add regression test).",
						ExpectedBenefit:         "Prevents silent failures and improves fault visibility.",
						PotentialSideEffects: []string{
							fmt.Sprintf("Callers of %s will begin seeing explicit failures when %s receives malformed input or I/O errors", fnName, callName),
						},
						VerificationMethod:      fmt.Sprintf("Add a failure-injection/malformed-input test for %s at %s and run `go test -race`", fnName, errRef),
						UserValue:               4,
						EngineeringImpact:       5,
						ImplementationCost:      1,
						TechnicalRisk:           1,
						Confidence:              0.92,
					},
				})
			}

			// 3. Unbounded HTTP request body read edge case (io.ReadAll(r.Body) / Decode(r.Body) without MaxBytesReader/LimitReader).
			if isHTTPHandlerSignature(fn) {
				if bodyLine := discFindUnboundedHTTPBodyRead(fset, fn.Body); bodyLine > 0 {
					bodyRef := discFormatCitation(fp, bodyLine)
					out = append(out, discTaggedSignal{
						kind: "unbounded_http_body",
						opp: types.DiscoveryOpportunity{
							ID:                      fmt.Sprintf("disc:reliability:unbounded_body:%s:%d", fp, bodyLine),
							Title:                   fmt.Sprintf("HTTP handler %s reads request body without size limit (%s)", fnName, bodyRef),
							Perspective:             types.PerspectiveReliability,
							Classification:          types.DiscoveryStronglySupportedOpportunity,
							Bucket:                  types.BucketValuableImprovement,
							SourceKind:              "static_analysis",
							EpistemicTier:           types.EpistemicStronglySupported,
							WhatIsMissing:           fmt.Sprintf("HTTP handler %s reads/decodes r.Body at %s without bounding payload size via http.MaxBytesReader or io.LimitReader.", fnName, bodyRef),
							Problem:                 fmt.Sprintf("HTTP handler %s reads unbounded r.Body at %s.", fnName, bodyRef),
							WhyItMatters:            "Oversized or malformed request bodies can exhaust server memory and degrade availability for all concurrent callers.",
							ImpactScope:             fmt.Sprintf("HTTP handler %s (%s) | Workflow: Request body ingestion.", fnName, fp),
							WhyWorthHandling:        "Protects server memory stability against oversized HTTP payloads.",
							AffectedWorkflow:        fmt.Sprintf("HTTP request ingestion through %s in %s.", fnName, fp),
							EvidenceRefs:            []string{bodyRef},
							ConsequenceIfUnresolved: "Large payloads trigger unbounded allocations, OOM kills, or slow request timeouts.",
							RecommendedSolution:     fmt.Sprintf("Wrap r.Body with http.MaxBytesReader(w, r.Body, maxBytes) before decoding in %s and return HTTP 413 on oversized requests.", fnName),
							Alternatives: []string{
								fmt.Sprintf("Wrap r.Body locally with http.MaxBytesReader inside %s", fnName),
								"Enforce a central HTTP body-size middleware across all JSON/form ingress routes",
							},
							EstimatedCost:           "Low (<1 hour to wrap body reader and add an oversized-payload test).",
							ExpectedBenefit:         "Protects service stability against oversized request payloads.",
							PotentialSideEffects: []string{
								"Legitimate payloads larger than the chosen maxBytes threshold will receive HTTP 413 until tuned",
							},
							VerificationMethod:      fmt.Sprintf("Add an oversized-body HTTP handler test on %s verifying HTTP 413 response under `go test -race`", fnName),
							UserValue:               4,
							EngineeringImpact:       4,
							ImplementationCost:      1,
							TechnicalRisk:           1,
							Confidence:              0.88,
						},
					})
				}

				// 4. Poor interaction design: leaking raw internal error strings on HTTP 500 responses.
				if allow(types.PerspectiveUserExperience) {
					if rawErrLine := discFindRawHTTP500Error(fset, fn.Body); rawErrLine > 0 {
						uxRef := discFormatCitation(fp, rawErrLine)
						out = append(out, discTaggedSignal{
							kind: "raw_http_error",
							opp: types.DiscoveryOpportunity{
								ID:                      fmt.Sprintf("disc:user_experience:raw_500:%s:%d", fp, rawErrLine),
								Title:                   fmt.Sprintf("HTTP handler %s returns raw internal error text to clients (%s)", fnName, uxRef),
								Perspective:             types.PerspectiveUserExperience,
								Classification:          types.DiscoveryInferredOpportunity,
								Bucket:                  types.BucketProductOpportunity,
								SourceKind:              "static_analysis",
								EpistemicTier:           types.EpistemicStronglySupported,
								WhatIsMissing:           fmt.Sprintf("Handler %s passes raw err.Error() directly into an HTTP 5xx error response at %s without structured error formatting or sanitization.", fnName, uxRef),
								Problem:                 fmt.Sprintf("HTTP handler %s exposes raw internal err.Error() directly in 5xx response at %s.", fnName, uxRef),
								WhyItMatters:            "Raw internal errors confuse API consumers, break structured error parsing, and risk exposing internal paths or implementation details.",
								ImpactScope:             fmt.Sprintf("HTTP handler %s (%s) | Workflow: Client 5xx error responses.", fnName, fp),
								WhyWorthHandling:        "Improves client error handling ergonomics and prevents exposing internal error internals.",
								AffectedWorkflow:        fmt.Sprintf("Client error handling when calling %s.", fnName),
								EvidenceRefs:            []string{uxRef},
								ConsequenceIfUnresolved: "Clients receive inconsistent plain-text internal errors instead of stable, actionable error codes and messages.",
								RecommendedSolution:     fmt.Sprintf("Log full error details server-side and return a structured, actionable client error response at %s.", uxRef),
								Alternatives: []string{
									fmt.Sprintf("Return a generic sanitized error message at %s and log detailed err server-side", uxRef),
									fmt.Sprintf("Adopt a shared structured JSON error helper (code, message, request_id) across handlers in %s", fp),
								},
								EstimatedCost:           "Low (<2 hours to standardize handler error responses).",
								ExpectedBenefit:         "Improves API ergonomics and prevents leaking internal error strings.",
								PotentialSideEffects: []string{
									"Callers scraping unstructured plain-text 500 strings need to inspect structured error codes/messages",
								},
								VerificationMethod:      fmt.Sprintf("Add HTTP test on %s confirming internal error text is redacted while structured error JSON returns", fnName),
								UserValue:               4,
								EngineeringImpact:       3,
								ImplementationCost:      1,
								TechnicalRisk:           1,
								Confidence:              0.84,
							},
						})
					}
				}
			}

			// 5. Unchecked first-element indexing on slice parameter (edge-case empty-slice panic).
			if sliceParam, idxLine := discFindUncheckedSliceZeroIndex(fset, fn); idxLine > 0 {
				idxRef := discFormatCitation(fp, idxLine)
				out = append(out, discTaggedSignal{
					kind: "unchecked_slice_index",
					opp: types.DiscoveryOpportunity{
						ID:                      fmt.Sprintf("disc:reliability:empty_slice_index:%s:%d", fp, idxLine),
						Title:                   fmt.Sprintf("Potential empty-slice index panic on %q in %s (%s)", sliceParam, fnName, idxRef),
						Perspective:             types.PerspectiveReliability,
						Classification:          types.DiscoveryStronglySupportedOpportunity,
						Bucket:                  types.BucketValuableImprovement,
						SourceKind:              "static_analysis",
						EpistemicTier:           types.EpistemicStronglySupported,
						WhatIsMissing:           fmt.Sprintf("Function %s indexes slice parameter %q at index 0 (%s) without an explicit len(%s) guard in the function body.", fnName, sliceParam, idxRef, sliceParam),
						Problem:                 fmt.Sprintf("Unchecked %s[0] indexing in %s at %s risks runtime panic on empty/nil slices.", sliceParam, fnName, idxRef),
						WhyItMatters:            "Passing an empty or nil slice triggers an unrecovered runtime index-out-of-range panic.",
						ImpactScope:             fmt.Sprintf("File: %s (%s) | Workflow: Empty/boundary input handling.", fp, fnName),
						WhyWorthHandling:        "Eliminates an avoidable out-of-range runtime crash on empty or nil slice inputs.",
						AffectedWorkflow:        fmt.Sprintf("Boundary/empty-input handling in %s (%s).", fnName, fp),
						EvidenceRefs:            []string{idxRef},
						ConsequenceIfUnresolved: "Unexpected empty inputs crash the process instead of returning a graceful error or empty result.",
						RecommendedSolution:     fmt.Sprintf("Add an explicit `if len(%s) == 0` guard before indexing at %s and add an empty-slice unit test.", sliceParam, idxRef),
						Alternatives: []string{
							fmt.Sprintf("Return a typed error/zero value when `len(%s) == 0` inside %s", sliceParam, fnName),
							fmt.Sprintf("Enforce non-empty invariant upstream at validated API boundary before calling %s", fnName),
						},
						EstimatedCost:           "Low (<1 hour to guard and test empty input).",
						ExpectedBenefit:         "Eliminates an avoidable runtime panic edge case.",
						PotentialSideEffects: []string{
							"Callers passing empty slices will receive a zero value or explicit error instead of crashing",
						},
						VerificationMethod:      fmt.Sprintf("Add empty/nil slice unit test for %s and run `go test -race`", fnName),
						UserValue:               4,
						EngineeringImpact:       4,
						ImplementationCost:      1,
						TechnicalRisk:           1,
						Confidence:              0.86,
					},
				})
			}
		}

		// 6. Simplification opportunities: excessive parameters or deep control-flow nesting.
		if allow(types.PerspectiveCodeQuality) || allow(types.PerspectiveMaintainability) {
			paramCount := countFuncParams(fn)
			maxNest := maxBlockNestingDepth(fn.Body, 0)
			if paramCount >= discHighParamThreshold || maxNest >= discDeepNestingThreshold {
				reason := fmt.Sprintf("accepts %d parameters", paramCount)
				if maxNest >= discDeepNestingThreshold && paramCount >= discHighParamThreshold {
					reason = fmt.Sprintf("accepts %d parameters and reaches control-flow nesting depth %d", paramCount, maxNest)
				} else if maxNest >= discDeepNestingThreshold {
					reason = fmt.Sprintf("reaches control-flow nesting depth %d", maxNest)
				}
				out = append(out, discTaggedSignal{
					kind: "simplify_func",
					opp: types.DiscoveryOpportunity{
						ID:                      fmt.Sprintf("disc:code_quality:simplify:%s:%s", fp, fnName),
						Title:                   fmt.Sprintf("Simplification opportunity in %s (%s)", fnName, fnRef),
						Perspective:             types.PerspectiveCodeQuality,
						Classification:          types.DiscoveryStronglySupportedOpportunity,
						Bucket:                  types.BucketValuableImprovement,
						SourceKind:              "static_analysis",
						EpistemicTier:           structuralTier,
						WhatIsMissing:           fmt.Sprintf("Function %s at %s %s, increasing branching complexity and call-site fragility.", fnName, fnRef, reason),
						Problem:                 fmt.Sprintf("High parameter count or nesting depth in %s (%s: %s).", fnName, fnRef, reason),
						WhyItMatters:            "Long positional parameter lists and deeply nested control flow hide edge cases, complicate code reviews, and make future edits error-prone.",
						ImpactScope:             fmt.Sprintf("File: %s (%s) | Workflow: Maintenance, code review, and extension.", fp, fnName),
						WhyWorthHandling:        "Simplifies control flow and argument passing so edge cases stay obvious during review.",
						AffectedWorkflow:        fmt.Sprintf("Maintenance, code review, and extension of %s in %s.", fnName, fp),
						EvidenceRefs:            []string{fnRef},
						ConsequenceIfUnresolved: "Further feature additions compound branching complexity and increase defect risk.",
						RecommendedSolution:     fmt.Sprintf("Simplify %s by grouping related arguments into a typed options struct and flattening deep branches with early returns or extracted helpers.", fnName),
						Alternatives: []string{
							fmt.Sprintf("Flatten nesting inside %s with early returns first without changing function signature", fnName),
							fmt.Sprintf("Refactor %s parameters into an explicit options struct and extract cohesive helper functions", fnName),
						},
						EstimatedCost:           "Low-Medium (0.5 day refactor with existing test suite).",
						ExpectedBenefit:         "Improves readability, reduces bug surface, and simplifies future changes.",
						PotentialSideEffects: []string{
							fmt.Sprintf("Changing %s signature to an options struct updates existing callers", fnName),
						},
						VerificationMethod:      fmt.Sprintf("Verify zero behavior regression via existing and edge-case `go test -race` suites around %s", fnName),
						UserValue:               2,
						EngineeringImpact:       4,
						ImplementationCost:      2,
						TechnicalRisk:           1,
						Confidence:              0.88,
					},
				})
			}
		}
	}

	// 7. CLI UX check: cmd/*/main.go referencing os.Args without usage/help guidance.
	if isEntryCLI && allow(types.PerspectiveUserExperience) && strings.Contains(string(raw), "os.Args") && !hasUsageOrHelp {
		out = append(out, discTaggedSignal{
			kind: "cli_usage_ux",
			opp: types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:user_experience:cli_help:%s", fp),
				Title:                   fmt.Sprintf("CLI entrypoint %s lacks help/usage guidance", fp),
				Perspective:             types.PerspectiveUserExperience,
				Classification:          types.DiscoveryInferredOpportunity,
				Bucket:                  types.BucketProductOpportunity,
				SourceKind:              "static_analysis",
				EpistemicTier:           types.EpistemicInferred,
				WhatIsMissing:           fmt.Sprintf("CLI entrypoint %s parses os.Args without defining usage/help output for invalid or missing flags.", fp),
				Problem:                 fmt.Sprintf("CLI entrypoint %s lacks `--help`/usage output for flags and arguments.", fp),
				WhyItMatters:            "Users invoking a CLI tool without explicit usage help struggle to discover commands, flags, and recovery steps.",
				ImpactScope:             fmt.Sprintf("CLI: %s | Workflow: Interactive developer CLI invocation.", fp),
				WhyWorthHandling:        "Makes CLI flags self-documenting and lowers operator confusion.",
				AffectedWorkflow:        fmt.Sprintf("Interactive developer usage of CLI entrypoint %s.", fp),
				EvidenceRefs:            []string{fp},
				ConsequenceIfUnresolved: "Operators must inspect source code to learn required arguments or diagnose exit failures.",
				RecommendedSolution:     fmt.Sprintf("Add a clear `--help` / usage summary and actionable argument error messages in %s.", fp),
				Alternatives: []string{
					fmt.Sprintf("Set `flag.Usage` on existing CLI parsing in %s with usage examples", fp),
					fmt.Sprintf("Adopt structured subcommand dispatch with per-command help banners in %s", fp),
				},
				EstimatedCost:           "Low (<2 hours).",
				ExpectedBenefit:         "Makes CLI invocation self-documenting and reduces user error.",
				PotentialSideEffects: []string{
					"Help banner text needs updating when new flags or subcommands are added",
				},
				VerificationMethod:      fmt.Sprintf("Run CLI binary with `--help` and invalid args covering %s to verify usage text and exit codes", fp),
				UserValue:               4,
				EngineeringImpact:       2,
				ImplementationCost:      1,
				TechnicalRisk:           1,
				Confidence:              0.78,
			},
		})
	}

	return out
}

func extractScriptCommentSegment(rawLine, ext string) string {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" {
		return ""
	}
	if ext == ".py" {
		if strings.HasPrefix(trimmed, "#") {
			return trimmed
		}
		var quote byte
		escaped := false
		for i := 0; i < len(rawLine); i++ {
			c := rawLine[i]
			if escaped {
				escaped = false
				continue
			}
			if quote != 0 {
				if c == '\\' {
					escaped = true
				} else if c == quote {
					quote = 0
				}
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
				continue
			}
			if c == '#' {
				return strings.TrimSpace(rawLine[i:])
			}
		}
		return ""
	}
	if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
		return trimmed
	}
	var quote byte
	escaped := false
	for i := 0; i < len(rawLine)-1; i++ {
		c := rawLine[i]
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 {
			if c == '\\' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			continue
		}
		if c == '/' && (rawLine[i+1] == '/' || rawLine[i+1] == '*') {
			return strings.TrimSpace(rawLine[i:])
		}
	}
	return ""
}

func discScanScriptSource(
	fp, ext, src string,
	allow func(types.DiscoveryPerspective) bool,
) []discTaggedSignal {
	var out []discTaggedSignal

	// 1. Source-comment TODO/FIXME/TBD requirement omissions & unimplemented stubs.
	if allow(types.PerspectiveFunctionalCompleteness) {
		lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
		for idx, rawLine := range lines {
			commentSeg := extractScriptCommentSegment(rawLine, ext)
			if commentSeg == "" {
				continue
			}
			m := discCodeTodoCommentRe.FindStringSubmatch(commentSeg)
			if len(m) < 3 {
				continue
			}
			line := idx + 1
			ref := discFormatCitation(fp, line)
			marker := strings.ToUpper(strings.TrimSpace(m[1]))
			detail := sanitizeText(strings.TrimSpace(strings.TrimSuffix(m[2], "*/")), 160)
			out = append(out, discTaggedSignal{
				kind: "incomplete_req_code",
				opp: types.DiscoveryOpportunity{
					ID:                      fmt.Sprintf("disc:functional_completeness:incomplete_req:%s:%d", fp, line),
					Title:                   fmt.Sprintf("Unfinished requirement (%s) in %s", marker, ref),
					Perspective:             types.PerspectiveFunctionalCompleteness,
					Classification:          types.DiscoveryRequiredOmission,
					Bucket:                  types.BucketMandatoryCorrection,
					SourceKind:              "static_analysis",
					EpistemicTier:           types.EpistemicStronglySupported,
					WhatIsMissing:           fmt.Sprintf("Source comment at %s records unfinished requirement work (%s: %s).", ref, marker, detail),
					Problem:                 fmt.Sprintf("Code comment at %s marks unfinished %s requirement: %s.", ref, marker, detail),
					WhyItMatters:            "Unresolved TODO/FIXME/TBD markers in production code indicate omitted business rules, missing validation, or incomplete user workflows.",
					ImpactScope:             fmt.Sprintf("File: %s | Workflow: Feature behavior implemented here.", fp),
					WhyWorthHandling:        "Prevents shipping incomplete business rules before release.",
					AffectedWorkflow:        fmt.Sprintf("Feature behavior implemented in %s.", fp),
					EvidenceRefs:            []string{ref},
					ConsequenceIfUnresolved: "Shipped behavior remains incomplete relative to stated requirements.",
					RecommendedSolution:     fmt.Sprintf("Complete the omitted requirement noted at %s (%s) with regression tests, or explicitly defer it.", ref, detail),
					Alternatives: []string{
						fmt.Sprintf("Implement the pending requirement noted at %s with unit/integration tests", ref),
						fmt.Sprintf("Return an explicit unsupported-feature error at %s and track the item if deferred", ref),
					},
					EstimatedCost:           "Low-Medium (0.5-1 day).",
					ExpectedBenefit:         "Closes tracked requirement omissions before release.",
					PotentialSideEffects: []string{
						"Completing the requirement may change edge-case outputs for callers relying on partial behavior",
					},
					VerificationMethod:      fmt.Sprintf("Remove the %s marker at %s and run targeted language unit/integration tests", marker, ref),
					UserValue:               4,
					EngineeringImpact:       4,
					ImplementationCost:      2,
					TechnicalRisk:           1,
					Confidence:              0.88,
				},
			})
			break
		}

		var stubLoc []int
		if ext == ".py" {
			stubLoc = discPythonStubRe.FindStringIndex(src)
		} else {
			stubLoc = discJSStubRe.FindStringIndex(src)
		}
		if stubLoc != nil {
			line := 1 + strings.Count(src[:stubLoc[0]], "\n")
			ref := discFormatCitation(fp, line)
			out = append(out, discTaggedSignal{
				kind: "stub_impl",
				opp: types.DiscoveryOpportunity{
					ID:                      fmt.Sprintf("disc:functional_completeness:stub_impl:%s:%d", fp, line),
					Title:                   fmt.Sprintf("Unimplemented stub placeholder at %s", ref),
					Perspective:             types.PerspectiveFunctionalCompleteness,
					Classification:          types.DiscoveryRequiredOmission,
					Bucket:                  types.BucketMandatoryCorrection,
					SourceKind:              "static_analysis",
					EpistemicTier:           types.EpistemicConfirmed,
					WhatIsMissing:           fmt.Sprintf("Source file %s throws an unimplemented / NotImplementedError placeholder at %s.", fp, ref),
					Problem:                 fmt.Sprintf("Active unimplemented / NotImplementedError placeholder exists at %s.", ref),
					WhyItMatters:            "Stubbed functions fail at runtime when users exercise the advertised feature or endpoint.",
					ImpactScope:             fmt.Sprintf("File: %s | Workflow: User workflow handled here.", fp),
					WhyWorthHandling:        "Eliminates runtime crashes on reachable user workflows.",
					AffectedWorkflow:        fmt.Sprintf("User workflow handled by %s.", fp),
					EvidenceRefs:            []string{ref},
					ConsequenceIfUnresolved: "Callers hit runtime NotImplementedError or unimplemented errors in production.",
					RecommendedSolution:     fmt.Sprintf("Implement the stubbed workflow at %s with edge-case tests, or explicitly gate the unfinished entrypoint.", ref),
					Alternatives: []string{
						fmt.Sprintf("Implement the stubbed logic at %s with error-path and nominal tests", ref),
						fmt.Sprintf("Remove or feature-flag the incomplete entrypoint referencing %s", ref),
					},
					EstimatedCost:           "Medium (0.5-2 days).",
					ExpectedBenefit:         "Eliminates runtime failures on unfinished feature paths.",
					PotentialSideEffects: []string{
						"Replacing the stub activates real execution paths and downstream resource/IO dependencies",
					},
					VerificationMethod:      fmt.Sprintf("Add unit/integration tests exercising the previously stubbed flow at %s", ref),
					UserValue:               5,
					EngineeringImpact:       5,
					ImplementationCost:      2,
					TechnicalRisk:           2,
					Confidence:              0.96,
				},
			})
		}
	}

	// 2. Resource/connection lifecycle asymmetry: connect() acquiring a real resource without
	//    a corresponding teardown method/function in the same class or module scope.
	if allow(types.PerspectiveArchitecture) {
		if line, ok := detectScriptConnectionLifecycleAsymmetry(fp, ext, src); ok {
			ref := discFormatCitation(fp, line)
			out = append(out, discTaggedSignal{
				kind: "lifecycle_teardown",
				opp: types.DiscoveryOpportunity{
					ID:                      fmt.Sprintf("disc:architecture:lifecycle_teardown:%s:%d", fp, line),
					Title:                   fmt.Sprintf("Connection lifecycle asymmetry: connect() lacks close/teardown hook at %s", ref),
					Perspective:             types.PerspectiveArchitecture,
					Classification:          types.DiscoveryStronglySupportedOpportunity,
					Bucket:                  types.BucketValuableImprovement,
					SourceKind:              "static_analysis",
					EpistemicTier:           types.EpistemicStronglySupported,
					WhatIsMissing:           fmt.Sprintf("Source file %s defines a connect() lifecycle entrypoint at %s without any corresponding close(), disconnect(), shutdown(), or context-manager teardown method.", fp, ref),
					Problem:                 fmt.Sprintf("Resource-acquiring connect() at %s lacks a corresponding close/disconnect/teardown hook.", ref),
					WhyItMatters:            "Components that open external connections without an explicit teardown lifecycle leak sockets, file handles, or broker sessions during shutdown and retries.",
					ImpactScope:             fmt.Sprintf("File: %s | Workflow: Connection management and graceful shutdown.", fp),
					WhyWorthHandling:        "Prevents leaked sockets, handles, or broker sessions across restarts and retries.",
					AffectedWorkflow:        fmt.Sprintf("Connection management and graceful shutdown in %s.", fp),
					EvidenceRefs:            []string{ref},
					ConsequenceIfUnresolved: "Long-running workers accumulate leaked connections and cannot shut down cleanly.",
					RecommendedSolution:     fmt.Sprintf("Add an explicit close()/disconnect() teardown method (or context-manager __exit__ hook in Python) paired with connect() in %s.", fp),
					Alternatives: []string{
						fmt.Sprintf("Add a dedicated idempotent close()/disconnect() method paired with connect() in %s", fp),
						fmt.Sprintf("Support context-manager/disposable resource scoping around the connection returned at %s", ref),
					},
					EstimatedCost:           "Low (<2 hours to add teardown hook and lifecycle test).",
					ExpectedBenefit:         "Prevents resource leaks and enables deterministic graceful shutdown.",
					PotentialSideEffects: []string{
						"Callers managing connection lifetimes must invoke teardown cleanly during error/shutdown paths",
					},
					VerificationMethod:      fmt.Sprintf("Add connect-and-close lifecycle tests verifying resource cleanup and idempotent close in %s", fp),
					UserValue:               3,
					EngineeringImpact:       4,
					ImplementationCost:      1,
					TechnicalRisk:           1,
					Confidence:              0.88,
				},
			})
		}
	}

	if !allow(types.PerspectiveReliability) {
		return out
	}
	if ext != ".py" {
		if loc := discEmptyCatchRe.FindStringIndex(src); loc != nil {
			line := 1 + strings.Count(src[:loc[0]], "\n")
			ref := discFormatCitation(fp, line)
			out = append(out, discTaggedSignal{
				kind: "empty_catch",
				opp: types.DiscoveryOpportunity{
					ID:                      fmt.Sprintf("disc:reliability:empty_catch:%s:%d", fp, line),
					Title:                   fmt.Sprintf("Empty catch block swallows errors at %s", ref),
					Perspective:             types.PerspectiveReliability,
					Classification:          types.DiscoveryConfirmedDefect,
					Bucket:                  types.BucketMandatoryCorrection,
					SourceKind:              "static_analysis",
					EpistemicTier:           types.EpistemicConfirmed,
					WhatIsMissing:           fmt.Sprintf("Source file %s contains an empty catch block that silently swallows thrown exceptions.", ref),
					Problem:                 fmt.Sprintf("Empty catch block silently discards exceptions at %s.", ref),
					WhyItMatters:            "Swallowed exceptions hide runtime failures, leave UI or backend state inconsistent, and make production debugging nearly impossible.",
					ImpactScope:             fmt.Sprintf("File: %s | Workflow: Error handling and diagnostics.", fp),
					WhyWorthHandling:        "Restores exception visibility and prevents silent partial-failure state drift.",
					AffectedWorkflow:        fmt.Sprintf("Error handling and diagnostics in %s.", fp),
					EvidenceRefs:            []string{ref},
					ConsequenceIfUnresolved: "Failures go completely silent, presenting stale or broken behavior to users.",
					RecommendedSolution:     fmt.Sprintf("Log, surface, or explicitly handle the caught exception at %s with a failure-path test.", ref),
					Alternatives: []string{
						fmt.Sprintf("Log the caught exception with structured context and rethrow/propagate cleanly at %s", ref),
						fmt.Sprintf("Surface a recoverable fallback state or user-visible error banner in %s", fp),
					},
					EstimatedCost:           "Low (<1 hour).",
					ExpectedBenefit:         "Restores error visibility and prevents silent workflow failures.",
					PotentialSideEffects: []string{
						"Propagating previously swallowed errors exposes latent rejections to upstream callers/UI handlers",
					},
					VerificationMethod:      fmt.Sprintf("Add a rejected-promise/exception test hitting %s and assert explicit error handling", ref),
					UserValue:               4,
					EngineeringImpact:       5,
					ImplementationCost:      1,
					TechnicalRisk:           1,
					Confidence:              0.94,
				},
			})
		}
	} else {
		if loc := discPythonBareExcept.FindStringIndex(src); loc != nil {
			line := 1 + strings.Count(src[:loc[0]], "\n")
			ref := discFormatCitation(fp, line)
			out = append(out, discTaggedSignal{
				kind: "empty_catch",
				opp: types.DiscoveryOpportunity{
					ID:                      fmt.Sprintf("disc:reliability:empty_catch:%s:%d", fp, line),
					Title:                   fmt.Sprintf("Broad except-pass block swallows errors at %s", ref),
					Perspective:             types.PerspectiveReliability,
					Classification:          types.DiscoveryConfirmedDefect,
					Bucket:                  types.BucketMandatoryCorrection,
					SourceKind:              "static_analysis",
					EpistemicTier:           types.EpistemicConfirmed,
					WhatIsMissing:           fmt.Sprintf("Python file %s uses `except: pass` / `except Exception: pass`, silently ignoring failures.", ref),
					Problem:                 fmt.Sprintf("Broad `except`/`pass` block silently suppresses exceptions at %s.", ref),
					WhyItMatters:            "Silently passing on broad exceptions masks data errors, I/O failures, and programming bugs.",
					ImpactScope:             fmt.Sprintf("File: %s | Workflow: Failure handling and observability.", fp),
					WhyWorthHandling:        "Stops programming and I/O failures from silently corrupting outputs.",
					AffectedWorkflow:        fmt.Sprintf("Failure handling and observability in %s.", fp),
					EvidenceRefs:            []string{ref},
					ConsequenceIfUnresolved: "Runtime failures silently corrupt outputs or return incomplete results without diagnostics.",
					RecommendedSolution:     fmt.Sprintf("Catch specific exception types and log or propagate errors at %s.", ref),
					Alternatives: []string{
						fmt.Sprintf("Narrow the except clause at %s to expected exception types and log/re-raise failures", ref),
						fmt.Sprintf("Replace `pass` at %s with explicit failure propagation and caller retry/fallback", ref),
					},
					EstimatedCost:           "Low (<1 hour).",
					ExpectedBenefit:         "Prevents silent failures and improves debuggability.",
					PotentialSideEffects: []string{
						"Narrowing exception suppression will raise failures on unexpected runtime bugs during tests",
					},
					VerificationMethod:      fmt.Sprintf("Run pytest failure-mode test triggering an exception at %s and verify logging/propagation", ref),
					UserValue:               4,
					EngineeringImpact:       5,
					ImplementationCost:      1,
					TechnicalRisk:           1,
					Confidence:              0.94,
				},
			})
		}
	}
	return out
}

func detectScriptConnectionLifecycleAsymmetry(fp, ext, src string) (int, bool) {
	_ = fp
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	if strings.EqualFold(ext, ".py") {
		return detectPythonConnectionLifecycleAsymmetry(norm)
	}
	return detectJSConnectionLifecycleAsymmetry(norm)
}

func pythonLeadingIndent(line string) int {
	ind := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			ind++
		case '\t':
			ind += 4
		default:
			return ind
		}
	}
	return ind
}

func stripPythonCommentsAndStrings(line, activeTriple string) (string, string) {
	var b strings.Builder
	b.Grow(len(line))
	i := 0
	for i < len(line) {
		if activeTriple != "" {
			if strings.HasPrefix(line[i:], activeTriple) {
				b.WriteString(activeTriple)
				activeTriple = ""
				i += 3
				continue
			}
			b.WriteByte(' ')
			i++
			continue
		}
		ch := line[i]
		if ch == '#' {
			break
		}
		if strings.HasPrefix(line[i:], `"""`) || strings.HasPrefix(line[i:], `'''`) {
			triple := line[i : i+3]
			b.WriteString(triple)
			activeTriple = triple
			i += 3
			continue
		}
		if ch == '"' || ch == '\'' {
			quote := ch
			b.WriteByte(quote)
			i++
			for i < len(line) {
				if line[i] == '\\' && i+1 < len(line) {
					b.WriteString("  ")
					i += 2
					continue
				}
				if line[i] == quote {
					b.WriteByte(quote)
					i++
					break
				}
				b.WriteByte(' ')
				i++
			}
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return b.String(), activeTriple
}

func consumePythonDefSignatureTail(line string, startIdx int, parenDepth int) (sigDone bool, nextDepth int, tail string) {
	for i := startIdx; i < len(line); i++ {
		switch line[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case ':':
			if parenDepth == 0 {
				return true, 0, line[i+1:]
			}
		}
	}
	return false, parenDepth, ""
}

func detectPythonConnectionLifecycleAsymmetry(src string) (int, bool) {
	type pyBlock struct {
		kind   string
		indent int
		id     int
	}
	type pyConnectCand struct {
		scope      string
		line       int
		indent     int
		sigDone    bool
		parenDepth int
		body       strings.Builder
	}

	lines := strings.Split(src, "\n")
	var stack []pyBlock
	var cands []*pyConnectCand
	var active *pyConnectCand
	hasTeardown := map[string]bool{}
	nextID := 0
	activeTriple := ""

	for idx, rawLine := range lines {
		var clean string
		clean, activeTriple = stripPythonCommentsAndStrings(rawLine, activeTriple)
		if strings.TrimSpace(clean) == "" {
			continue
		}
		ind := pythonLeadingIndent(clean)
		for len(stack) > 0 && stack[len(stack)-1].indent >= ind {
			stack = stack[:len(stack)-1]
		}
		if active != nil && ind <= active.indent {
			cands = append(cands, active)
			active = nil
		}

		if discPyClassRe.MatchString(clean) {
			nextID++
			stack = append(stack, pyBlock{kind: "class", indent: ind, id: nextID})
			continue
		}

		if m := discPyDefRe.FindStringSubmatchIndex(clean); m != nil {
			defName := clean[m[2]:m[3]]
			scope := "module"
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				if top.kind == "class" {
					scope = fmt.Sprintf("class:%d", top.id)
				} else {
					scope = fmt.Sprintf("nested:%d", top.id)
				}
			}
			nextID++
			stack = append(stack, pyBlock{kind: "def", indent: ind, id: nextID})

			if discPyTeardownNames[defName] && (scope == "module" || strings.HasPrefix(scope, "class:")) {
				hasTeardown[scope] = true
			}
			if defName == "connect" {
				sigDone, pDepth, tail := consumePythonDefSignatureTail(clean, m[1]-1, 0)
				cand := &pyConnectCand{
					scope:      scope,
					line:       idx + 1,
					indent:     ind,
					sigDone:    sigDone,
					parenDepth: pDepth,
				}
				if sigDone && strings.TrimSpace(tail) != "" {
					cand.body.WriteString(tail)
					cand.body.WriteByte('\n')
				}
				active = cand
			}
			continue
		}

		if active != nil {
			if !active.sigDone {
				sigDone, pDepth, tail := consumePythonDefSignatureTail(clean, 0, active.parenDepth)
				active.sigDone = sigDone
				active.parenDepth = pDepth
				if sigDone && strings.TrimSpace(tail) != "" {
					active.body.WriteString(tail)
					active.body.WriteByte('\n')
				}
			} else {
				active.body.WriteString(clean)
				active.body.WriteByte('\n')
			}
		}
	}
	if active != nil {
		cands = append(cands, active)
	}

	for _, cand := range cands {
		if hasTeardown[cand.scope] {
			continue
		}
		if discPyResourceRe.MatchString(cand.body.String()) {
			return cand.line, true
		}
	}
	return 0, false
}

func maskJSTSCommentsAndStrings(src string) string {
	out := make([]byte, len(src))
	for i := range out {
		if src[i] == '\n' {
			out[i] = '\n'
		} else {
			out[i] = ' '
		}
	}
	type tmplState struct {
		braceDepth int
	}
	var tmplStack []tmplState
	inTemplate := false
	inBlockComment := false
	inLineComment := false
	inQuote := byte(0)
	inRegex := false
	inRegexClass := false
	canStartRegex := true

	isRegexPrefix := func(b byte) bool {
		switch b {
		case '(', '[', '{', ',', ';', ':', '=', '!', '?', '&', '|', '~', '^', '+', '-', '*', '%', '<', '>':
			return true
		default:
			return false
		}
	}

	for i := 0; i < len(src); i++ {
		ch := src[i]
		if ch == '\n' {
			out[i] = '\n'
			inLineComment = false
			if inQuote == '\'' || inQuote == '"' {
				inQuote = 0
			}
			if inRegex {
				inRegex = false
				inRegexClass = false
			}
			continue
		}
		if inLineComment {
			continue
		}
		if inBlockComment {
			if ch == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == inQuote {
				out[i] = ch
				inQuote = 0
				canStartRegex = false
			}
			continue
		}
		if inTemplate {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == '`' {
				out[i] = '`'
				inTemplate = false
				canStartRegex = false
				continue
			}
			if ch == '$' && i+1 < len(src) && src[i+1] == '{' {
				out[i] = '$'
				out[i+1] = '{'
				tmplStack = append(tmplStack, tmplState{braceDepth: 1})
				inTemplate = false
				canStartRegex = true
				i++
				continue
			}
			continue
		}
		if inRegex {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == '[' {
				inRegexClass = true
			} else if ch == ']' {
				inRegexClass = false
			} else if ch == '/' && !inRegexClass {
				out[i] = '/'
				inRegex = false
				canStartRegex = false
			}
			continue
		}

		if ch == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				inLineComment = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
			if canStartRegex {
				out[i] = '/'
				inRegex = true
				inRegexClass = false
				continue
			}
		}

		if ch == '\'' || ch == '"' {
			out[i] = ch
			inQuote = ch
			continue
		}
		if ch == '`' {
			out[i] = '`'
			inTemplate = true
			continue
		}

		out[i] = ch
		if len(tmplStack) > 0 {
			top := &tmplStack[len(tmplStack)-1]
			if ch == '{' {
				top.braceDepth++
			} else if ch == '}' {
				top.braceDepth--
				if top.braceDepth == 0 {
					tmplStack = tmplStack[:len(tmplStack)-1]
					inTemplate = true
					continue
				}
			}
		}
		if ch != ' ' && ch != '\t' && ch != '\r' {
			canStartRegex = isRegexPrefix(ch)
		}
	}
	return string(out)
}

func findMatchingDelim(s string, openIdx int, openCh, closeCh byte) (int, bool) {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != openCh {
		return -1, false
	}
	depth := 0
	for i := openIdx; i < len(s); i++ {
		switch s[i] {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return -1, false
}

func findJSTSFuncBodyOpenBrace(masked string, closeParenIdx int) (int, bool) {
	i := closeParenIdx + 1
	angleDepth := 0
	parenDepth := 0
	seenColon := false
	for i < len(masked) {
		ch := masked[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		if ch == ':' && angleDepth == 0 && parenDepth == 0 && !seenColon {
			seenColon = true
			i++
			continue
		}
		if ch == '<' {
			angleDepth++
			i++
			continue
		}
		if ch == '>' {
			if i > 0 && masked[i-1] == '=' && angleDepth == 0 && parenDepth == 0 {
				return -1, false
			}
			if angleDepth > 0 {
				angleDepth--
			}
			i++
			continue
		}
		if ch == '(' {
			parenDepth++
			i++
			continue
		}
		if ch == ')' && parenDepth > 0 {
			parenDepth--
			i++
			continue
		}
		if ch == '{' && angleDepth == 0 && parenDepth == 0 {
			if seenColon {
				if closeBrace, ok := findMatchingDelim(masked, i, '{', '}'); ok {
					j := closeBrace + 1
					for j < len(masked) && (masked[j] == ' ' || masked[j] == '\t' || masked[j] == '\r' || masked[j] == '\n') {
						j++
					}
					if j < len(masked) && masked[j] == '{' {
						return j, true
					}
				}
			}
			return i, true
		}
		if (ch == ';' || ch == '=') && angleDepth == 0 && parenDepth == 0 {
			if ch == '=' && i+1 < len(masked) && masked[i+1] == '>' {
				return -1, false
			}
			if !seenColon {
				return -1, false
			}
		}
		if !seenColon {
			return -1, false
		}
		i++
	}
	return -1, false
}

func detectJSConnectionLifecycleAsymmetry(src string) (int, bool) {
	type jsClassScope struct {
		id        int
		bodyDepth int
	}
	type jsConnectCand struct {
		scope string
		line  int
		body  string
	}

	masked := maskJSTSCommentsAndStrings(src)
	braceDepth := 0
	var classStack []jsClassScope
	pendingClassOpen := map[int]int{}
	hasTeardown := map[string]bool{}
	var cands []jsConnectCand
	nextClassID := 0

	isBoundary := true
	for i := 0; i < len(masked); i++ {
		ch := masked[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if ch == '\n' {
				isBoundary = true
			}
			continue
		}

		if isBoundary {
			tail := masked[i:]
			if len(classStack) == 0 && braceDepth == 0 {
				if loc := discJSClassHeadRe.FindStringIndex(tail); loc != nil {
					j := i + loc[1]
					for j < len(masked) && masked[j] != '{' && masked[j] != ';' {
						j++
					}
					if j < len(masked) && masked[j] == '{' {
						nextClassID++
						pendingClassOpen[j] = nextClassID
					}
				} else if m := discJSFuncDeclHeadRe.FindStringSubmatchIndex(tail); m != nil {
					name := tail[m[2]:m[3]]
					openParen := i + m[1] - 1
					if closeParen, ok := findMatchingDelim(masked, openParen, '(', ')'); ok {
						if bodyOpen, okB := findJSTSFuncBodyOpenBrace(masked, closeParen); okB {
							if bodyClose, okC := findMatchingDelim(masked, bodyOpen, '{', '}'); okC {
								if name == "connect" {
									line := 1 + strings.Count(masked[:i], "\n")
									cands = append(cands, jsConnectCand{
										scope: "module",
										line:  line,
										body:  masked[bodyOpen+1 : bodyClose],
									})
								} else {
									hasTeardown["module"] = true
								}
							}
						}
					}
				}
			} else if len(classStack) > 0 && braceDepth == classStack[len(classStack)-1].bodyDepth {
				scope := fmt.Sprintf("class:%d", classStack[len(classStack)-1].id)
				if m := discJSMethodDeclHeadRe.FindStringSubmatchIndex(tail); m != nil {
					name := tail[m[2]:m[3]]
					openParen := i + m[1] - 1
					if closeParen, ok := findMatchingDelim(masked, openParen, '(', ')'); ok {
						if bodyOpen, okB := findJSTSFuncBodyOpenBrace(masked, closeParen); okB {
							if bodyClose, okC := findMatchingDelim(masked, bodyOpen, '{', '}'); okC {
								if name == "connect" {
									line := 1 + strings.Count(masked[:i], "\n")
									cands = append(cands, jsConnectCand{
										scope: scope,
										line:  line,
										body:  masked[bodyOpen+1 : bodyClose],
									})
								} else {
									hasTeardown[scope] = true
								}
							}
						}
					}
				}
			}
		}

		switch ch {
		case '{':
			braceDepth++
			if cid, ok := pendingClassOpen[i]; ok {
				classStack = append(classStack, jsClassScope{id: cid, bodyDepth: braceDepth})
			}
			isBoundary = true
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
			for len(classStack) > 0 && braceDepth < classStack[len(classStack)-1].bodyDepth {
				classStack = classStack[:len(classStack)-1]
			}
			isBoundary = true
		case ';':
			isBoundary = true
		default:
			isBoundary = false
		}
	}

	for _, cand := range cands {
		if hasTeardown[cand.scope] {
			continue
		}
		if discJSResourceRe.MatchString(cand.body) {
			return cand.line, true
		}
	}
	return 0, false
}

func discFindGoStubLine(fset *token.FileSet, body *ast.BlockStmt) int {
	isStubMsg := func(expr ast.Expr) bool {
		lit, ok := expr.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return false
		}
		low := strings.ToLower(strings.Trim(lit.Value, "`\""))
		return strings.Contains(low, "not implemented") || strings.Contains(low, "unimplemented") || low == "todo"
	}
	isStubCall := func(call *ast.CallExpr) bool {
		if call == nil {
			return false
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if fn.Name == "panic" {
				for _, arg := range call.Args {
					if isStubMsg(arg) {
						return true
					}
				}
			}
		case *ast.SelectorExpr:
			selName := fn.Sel.Name
			if selName == "New" || selName == "Errorf" {
				if pkgID, ok := fn.X.(*ast.Ident); ok && (pkgID.Name == "errors" || pkgID.Name == "fmt") {
					for _, arg := range call.Args {
						if isStubMsg(arg) {
							return true
						}
					}
				}
			}
		}
		return false
	}
	found := 0
	ast.Inspect(body, func(n ast.Node) bool {
		if found > 0 {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if isStubCall(x) {
				found = fset.Position(x.Pos()).Line
				return false
			}
		case *ast.ReturnStmt:
			for _, res := range x.Results {
				if isStubMsg(res) {
					found = fset.Position(res.Pos()).Line
					return false
				}
				if c, ok := res.(*ast.CallExpr); ok && isStubCall(c) {
					found = fset.Position(c.Pos()).Line
					return false
				}
			}
		}
		return true
	})
	return found
}

func discFindIgnoredErrorCall(fset *token.FileSet, body *ast.BlockStmt) (string, int) {
	var callName string
	var line int
	var walk func(node ast.Node, inDefer bool)
	walk = func(node ast.Node, inDefer bool) {
		if node == nil || line > 0 {
			return
		}
		switch x := node.(type) {
		case *ast.DeferStmt:
			// Ignore best-effort cleanup inside defer statements.
			return
		case *ast.AssignStmt:
			if !inDefer && len(x.Rhs) == 1 && len(x.Lhs) >= 1 {
				lastIdent, ok := x.Lhs[len(x.Lhs)-1].(*ast.Ident)
				if ok && lastIdent.Name == "_" {
					if call, okC := x.Rhs[0].(*ast.CallExpr); okC {
						if name := discExtractCallName(call); discUncheckedErrFuncs[name] {
							callName = name
							line = fset.Position(x.Pos()).Line
							return
						}
					}
				}
			}
		}
		ast.Inspect(node, func(child ast.Node) bool {
			if child == node || line > 0 {
				return true
			}
			if _, isDefer := child.(*ast.DeferStmt); isDefer {
				return false
			}
			if as, ok := child.(*ast.AssignStmt); ok && len(as.Rhs) == 1 && len(as.Lhs) >= 1 {
				if lastIdent, okI := as.Lhs[len(as.Lhs)-1].(*ast.Ident); okI && lastIdent.Name == "_" {
					if call, okC := as.Rhs[0].(*ast.CallExpr); okC {
						if name := discExtractCallName(call); discUncheckedErrFuncs[name] {
							callName = name
							line = fset.Position(as.Pos()).Line
							return false
						}
					}
				}
			}
			return true
		})
	}
	walk(body, false)
	return callName, line
}

func discExtractCallName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	default:
		return ""
	}
}

func isHTTPHandlerSignature(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	hasWriter := false
	hasReq := false
	for _, f := range fn.Type.Params.List {
		tStr := exprTypeString(f.Type)
		if strings.Contains(tStr, "ResponseWriter") {
			hasWriter = true
		}
		if strings.Contains(tStr, "http.Request") {
			hasReq = true
		}
	}
	return hasWriter && hasReq
}

func exprTypeString(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprTypeString(x.X) + "." + x.Sel.Name
	case *ast.StarExpr:
		return "*" + exprTypeString(x.X)
	case *ast.ArrayType:
		return "[]" + exprTypeString(x.Elt)
	default:
		return ""
	}
}

func discFindUnboundedHTTPBodyRead(fset *token.FileSet, body *ast.BlockStmt) int {
	hasLimit := false
	bodyLine := 0
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := discExtractCallName(call)
		if name == "MaxBytesReader" || name == "LimitReader" {
			hasLimit = true
		}
		if bodyLine == 0 && (name == "ReadAll" || name == "NewDecoder") {
			for _, arg := range call.Args {
				if sel, okS := arg.(*ast.SelectorExpr); okS && sel.Sel.Name == "Body" {
					bodyLine = fset.Position(call.Pos()).Line
				}
			}
		}
		return true
	})
	if hasLimit {
		return 0
	}
	return bodyLine
}

func discFindRawHTTP500Error(fset *token.FileSet, body *ast.BlockStmt) int {
	found := 0
	ast.Inspect(body, func(n ast.Node) bool {
		if found > 0 {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || discExtractCallName(call) != "Error" || len(call.Args) != 3 {
			return true
		}
		msgCall, okM := call.Args[1].(*ast.CallExpr)
		if !okM || discExtractCallName(msgCall) != "Error" {
			return true
		}
		codeStr := exprTypeString(call.Args[2])
		if strings.Contains(codeStr, "StatusInternalServerError") {
			found = fset.Position(call.Pos()).Line
			return false
		}
		if lit, okL := call.Args[2].(*ast.BasicLit); okL && strings.HasPrefix(lit.Value, "5") {
			found = fset.Position(call.Pos()).Line
			return false
		}
		return true
	})
	return found
}

func discFindUncheckedSliceZeroIndex(fset *token.FileSet, fn *ast.FuncDecl) (string, int) {
	if fn == nil || fn.Type == nil || fn.Type.Params == nil || fn.Body == nil {
		return "", 0
	}
	sliceParams := map[string]bool{}
	for _, field := range fn.Type.Params.List {
		if _, isArr := field.Type.(*ast.ArrayType); !isArr {
			continue
		}
		for _, name := range field.Names {
			if name != nil && name.Name != "" && name.Name != "_" {
				sliceParams[name.Name] = true
			}
		}
	}
	if len(sliceParams) == 0 {
		return "", 0
	}
	lenChecked := map[string]bool{}
	indexedAt := map[string]int{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "len" && len(x.Args) == 1 {
				if argID, okA := x.Args[0].(*ast.Ident); okA && sliceParams[argID.Name] {
					lenChecked[argID.Name] = true
				}
			}
		case *ast.RangeStmt:
			if rngID, ok := x.X.(*ast.Ident); ok && sliceParams[rngID.Name] {
				lenChecked[rngID.Name] = true
			}
		case *ast.IndexExpr:
			if id, ok := x.X.(*ast.Ident); ok && sliceParams[id.Name] {
				if lit, okL := x.Index.(*ast.BasicLit); okL && lit.Kind == token.INT && lit.Value == "0" {
					if _, seen := indexedAt[id.Name]; !seen {
						indexedAt[id.Name] = fset.Position(x.Pos()).Line
					}
				}
			}
		}
		return true
	})
	names := make([]string, 0, len(indexedAt))
	for name := range indexedAt {
		if !lenChecked[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "", 0
	}
	return names[0], indexedAt[names[0]]
}

func countFuncParams(fn *ast.FuncDecl) int {
	if fn == nil || fn.Type == nil || fn.Type.Params == nil {
		return 0
	}
	total := 0
	for _, f := range fn.Type.Params.List {
		if len(f.Names) == 0 {
			total++
		} else {
			total += len(f.Names)
		}
	}
	return total
}

func maxBlockNestingDepth(stmt ast.Stmt, cur int) int {
	if stmt == nil {
		return cur
	}
	best := cur
	update := func(v int) {
		if v > best {
			best = v
		}
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		for _, child := range s.List {
			update(maxBlockNestingDepth(child, cur))
		}
	case *ast.IfStmt:
		update(maxBlockNestingDepth(s.Body, cur+1))
		if s.Else != nil {
			// Treat `else if` as the same logical chain depth rather than multiplying nesting.
			if elseIf, ok := s.Else.(*ast.IfStmt); ok {
				update(maxBlockNestingDepth(elseIf, cur))
			} else {
				update(maxBlockNestingDepth(s.Else, cur+1))
			}
		}
	case *ast.ForStmt:
		update(maxBlockNestingDepth(s.Body, cur+1))
	case *ast.RangeStmt:
		update(maxBlockNestingDepth(s.Body, cur+1))
	case *ast.SwitchStmt:
		update(maxBlockNestingDepth(s.Body, cur+1))
	case *ast.TypeSwitchStmt:
		update(maxBlockNestingDepth(s.Body, cur+1))
	case *ast.SelectStmt:
		update(maxBlockNestingDepth(s.Body, cur+1))
	case *ast.CaseClause:
		for _, child := range s.Body {
			update(maxBlockNestingDepth(child, cur))
		}
	case *ast.CommClause:
		for _, child := range s.Body {
			update(maxBlockNestingDepth(child, cur))
		}
	}
	return best
}

// BuildCompactWorkflowDiscoveryContext renders a concise, deny-filtered, token-budgeted
// advisory summary of top static discovery items for embedding in verify_start prompts.
func BuildCompactWorkflowDiscoveryContext(sb *sandbox.Sandbox, res DiscoverResult, maxChars int) string {
	if len(res.Opportunities) == 0 && len(res.EvolutionRisks) == 0 {
		return ""
	}
	if maxChars <= 0 {
		maxChars = 1600
	}
	var b strings.Builder
	b.WriteString("### Proactive Static Discovery Hints (Advisory — Never Auto-Implement)\n")
	b.WriteString("Distinguish required omissions and confirmed defects from strongly supported, inferred, and speculative opportunities:\n")

	appendItem := func(opp types.DiscoveryOpportunity) bool {
		if sb != nil {
			for _, ref := range opp.EvidenceRefs {
				if p := ParseCitationPath(ref); p != "" && sb.IsSensitivePath(p) {
					return true
				}
			}
		}
		cls := opp.Classification
		if cls == "" {
			cls = ClassifyDiscoveryOpportunity(opp)
		}
		line := fmt.Sprintf("- [%s | %s | priority=%.2f] %s (%s): %s\n",
			cls,
			opp.EpistemicTier,
			opp.PriorityScore,
			sanitizeText(opp.Title, 110),
			strings.Join(discCapRefs(opp.EvidenceRefs, 2), ", "),
			sanitizeText(opp.WhatIsMissing, 140),
		)
		if b.Len()+len(line) > maxChars {
			return false
		}
		b.WriteString(line)
		return true
	}

	written := 0
	for _, opp := range res.Opportunities {
		if written >= 6 {
			break
		}
		if !appendItem(opp) {
			break
		}
		written++
	}
	for _, risk := range res.EvolutionRisks {
		if written >= 8 {
			break
		}
		if !appendItem(risk) {
			break
		}
		written++
	}
	if written == 0 {
		return ""
	}
	return strings.TrimSpace(b.String())
}
