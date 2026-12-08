package intel

import (
	"fmt"
	"sort"
	"strings"

	"crossverify/internal/types"
)

// -----------------------------------------------------------------------------
// Static 10-Perspective Discovery Generators
// -----------------------------------------------------------------------------

// 1. functional_completeness
func discFunctionalCompleteness(idx *discWorkspaceIndex) []types.DiscoveryOpportunity {
	if len(idx.requirements) == 0 {
		return nil
	}
	var out []types.DiscoveryOpportunity
	for _, req := range idx.requirements {
		if len(out) >= discMaxReqsEmitted {
			break
		}
		kind := req.Metadata["kind"]
		if kind == "heading" {
			level := req.Metadata["level"]
			lowTitle := strings.ToLower(strings.TrimSpace(req.Name))
			if level == "1" || discGenericHeadings[lowTitle] || idx.bulletSecs[lowTitle] {
				continue
			}
		}

		text := req.Summary
		if text == "" {
			text = req.Name
		}
		sigTokens := discSignificantReqTokens(text)
		if len(sigTokens) == 0 {
			continue
		}

		matched := 0
		for _, tok := range sigTokens {
			if idx.codeTokens[tok] || idx.codeTokens[discSimpleStem(tok)] {
				matched++
			}
		}
		unmatched := matched == 0 || (len(sigTokens) >= 3 && float64(matched)/float64(len(sigTokens)) < 0.34)
		if !unmatched {
			continue
		}

		ref := discFormatCitation(req.Path, req.Line)
		shortTitle := sanitizeText(req.Name, 96)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:functional_completeness:%s", types.SHA256Hex([]byte(req.ID))[:10]),
			Title:                   fmt.Sprintf("Unmatched documented requirement: %s", shortTitle),
			Perspective:             types.PerspectiveFunctionalCompleteness,
			Bucket:                  types.BucketMandatoryCorrection,
			EpistemicTier:           types.EpistemicInferred,
			WhatIsMissing:           fmt.Sprintf("Documented requirement %q in %s has no matching indexed code module, function, API, or data model.", sanitizeText(text, 200), ref),
			Problem:                 fmt.Sprintf("Documented requirement %q in %s lacks a corresponding indexed implementation.", shortTitle, ref),
			WhyItMatters:            "When documented capabilities are absent from the codebase or named inconsistently, users and contributors encounter silent feature gaps or misleading documentation.",
			ImpactScope:             fmt.Sprintf("Docs: %s | Workflow: Feature delivery and user onboarding.", req.Path),
			WhyWorthHandling:        "Eliminates contract drift between documented product expectations and runtime capabilities.",
			AffectedWorkflow:        fmt.Sprintf("Feature delivery and user onboarding guided by %s.", req.Path),
			EvidenceRefs:            []string{ref},
			ConsequenceIfUnresolved: "Expected product functionality remains unimplemented or undiscoverable, creating contract drift between documentation and runtime behavior.",
			RecommendedSolution:     fmt.Sprintf("Implement the capability described at %s with unit/integration tests, or update %s if the requirement is deferred or renamed.", ref, req.Path),
			Alternatives: []string{
				fmt.Sprintf("Implement the documented capability referenced at %s with acceptance tests", ref),
				fmt.Sprintf("Update or mark the requirement in %s as deferred/deprecated if intentionally out of scope", req.Path),
			},
			EstimatedCost:           "Medium (1-3 days to implement and test, or <1 hour if documentation only needs alignment).",
			ExpectedBenefit:         "Closes the gap between documented requirements and verified implementation while keeping specs accurate.",
			PotentialSideEffects: []string{
				"Implementing new public capabilities adds ongoing test and API maintenance scope",
			},
			VerificationMethod:      fmt.Sprintf("Trace %s to implemented symbols/entrypoints and run targeted unit/integration tests", ref),
			UserValue:               4,
			EngineeringImpact:       3,
			ImplementationCost:      3,
			TechnicalRisk:           2,
			Confidence:              0.65,
		})
	}
	return out
}

// 2. user_experience
func discUserExperience(idx *discWorkspaceIndex) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || !m.IsEntrypoint {
			continue
		}

		var undocAPIs []string
		var refs []string
		for _, api := range m.APIs {
			needle := strings.ToLower(strings.TrimSpace(api.Name))
			found := false
			if needle != "" && strings.Contains(idx.docText, needle) {
				found = true
			} else {
				for _, tok := range discSignificantReqTokens(api.Name) {
					if idx.docTokens[tok] {
						found = true
						break
					}
				}
			}
			if !found {
				undocAPIs = append(undocAPIs, api.Name)
				if len(refs) < 3 {
					refs = append(refs, discFormatCitation(api.Path, api.Line))
				}
			}
		}

		if len(undocAPIs) > 0 {
			if len(idx.docFiles) > 0 {
				refs = append(refs, idx.docFiles[0])
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:user_experience:undoc:%s", modName),
				Title:                   fmt.Sprintf("Undocumented user-facing entrypoints in %s", modName),
				Perspective:             types.PerspectiveUserExperience,
				Bucket:                  types.BucketProductOpportunity,
				EpistemicTier:           types.EpistemicInferred,
				WhatIsMissing:           fmt.Sprintf("Entrypoint module %s exposes %d API/CLI surface(s) (%s) with no matching reference in indexed markdown documentation.", modName, len(undocAPIs), strings.Join(discCapStrings(undocAPIs, 4), ", ")),
				Problem:                 fmt.Sprintf("User-facing entrypoints in %s (%s) are missing from indexed markdown documentation.", modName, strings.Join(discCapStrings(undocAPIs, 3), ", ")),
				WhyItMatters:            "Undocumented CLI commands, HTTP endpoints, or MCP tools increase user friction, misconfiguration errors, and support burden.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: End-user invocation and operator integration.", modName),
				WhyWorthHandling:        "Reduces onboarding friction and operator misconfiguration without altering runtime behavior.",
				AffectedWorkflow:        fmt.Sprintf("End-user invocation and operator integration of %s endpoints/commands.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Callers rely on source inspection or trial-and-error to discover flags, routes, and expected error responses.",
				RecommendedSolution:     fmt.Sprintf("Document usage examples, parameters, and error guidance for %s in README/API docs and keep examples synced with tests.", strings.Join(discCapStrings(undocAPIs, 3), ", ")),
				Alternatives: []string{
					fmt.Sprintf("Add concise CLI/API reference examples in README for %s", modName),
					fmt.Sprintf("Generate API/CLI usage docs directly from handler/flag schemas in %s", modName),
				},
				EstimatedCost:           "Low (<0.5 day to document endpoints/commands and error messages).",
				ExpectedBenefit:         "Improves onboarding speed, discoverability, and self-service troubleshooting for callers.",
				PotentialSideEffects: []string{
					"Documentation examples must be kept updated whenever flags or endpoints evolve",
				},
				VerificationMethod:      fmt.Sprintf("Cross-check README/API docs against exported routes/flags in %s and run entrypoint tests", modName),
				UserValue:               4,
				EngineeringImpact:       2,
				ImplementationCost:      1,
				TechnicalRisk:           1,
				Confidence:              0.70,
			})
		} else if len(m.Tests) == 0 {
			refs = discModulePrimaryRefs(m, 3)
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:user_experience:untested_entry:%s", modName),
				Title:                   fmt.Sprintf("Entrypoint workflow in %s lacks error-feedback tests", modName),
				Perspective:             types.PerspectiveUserExperience,
				Bucket:                  types.BucketProductOpportunity,
				EpistemicTier:           types.EpistemicInferred,
				WhatIsMissing:           fmt.Sprintf("User-facing entrypoint module %s has no automated test files verifying command/request feedback and error handling paths.", modName),
				Problem:                 fmt.Sprintf("User-facing entrypoint module %s has zero automated tests validating UX feedback and errors.", modName),
				WhyItMatters:            "Without automated entrypoint tests, regressions in validation errors, exit codes, or response payloads reach users directly.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: CLI/API invocation and invalid-input error feedback.", modName),
				WhyWorthHandling:        "Prevents silent regressions in exit codes, status payloads, and actionable user errors.",
				AffectedWorkflow:        fmt.Sprintf("CLI/API invocation and invalid-input error feedback through %s.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Users encounter cryptic errors or silent failures when supplying malformed inputs or encountering runtime faults.",
				RecommendedSolution:     fmt.Sprintf("Add entrypoint tests in %s covering happy paths, invalid input messages, and actionable failure outputs.", modName),
				Alternatives: []string{
					fmt.Sprintf("Add targeted error-response table tests for key handlers/commands in %s", modName),
					fmt.Sprintf("Add full black-box CLI/HTTP golden tests covering valid and invalid workflows in %s", modName),
				},
				EstimatedCost:           "Low-Medium (0.5-1 day to add entrypoint workflow tests).",
				ExpectedBenefit:         "Guarantees clear, predictable user-facing responses and prevents UX regressions.",
				PotentialSideEffects: []string{
					"Strict error-message assertions require updating tests when UX phrasing is refined",
				},
				VerificationMethod:      fmt.Sprintf("Run `go test -race` entrypoint workflow tests in %s verifying happy and error outputs", modName),
				UserValue:               4,
				EngineeringImpact:       3,
				ImplementationCost:      2,
				TechnicalRisk:           1,
				Confidence:              0.75,
			})
		}
	}
	return out
}

// 3. product_opportunities
func discProductOpportunities(idx *discWorkspaceIndex) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || m.IsEntrypoint || len(m.SourceFiles) == 0 || len(m.APIs) > 0 {
			continue
		}
		richDomain := (len(m.DataModels) >= 1 && len(m.ExportedFuncs) >= 2) ||
			len(m.ExportedFuncs) >= 3 ||
			len(m.DataModels) >= 2
		if !richDomain {
			continue
		}
		refs := discModulePrimaryRefs(m, 3)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:product_opportunities:surface:%s", modName),
			Title:                   fmt.Sprintf("Expose internal capabilities in %s via a public CLI/API surface", modName),
			Perspective:             types.PerspectiveProductOpportunities,
			Bucket:                  types.BucketProductOpportunity,
			EpistemicTier:           types.EpistemicInferred,
			WhatIsMissing:           fmt.Sprintf("Module %s defines %d exported function(s) and %d data model(s) but exposes no direct HTTP/CLI/tool entrypoint.", modName, len(m.ExportedFuncs), len(m.DataModels)),
			Problem:                 fmt.Sprintf("Domain logic in %s (%d exported func(s), %d model(s)) lacks a user-facing CLI/API surface.", modName, len(m.ExportedFuncs), len(m.DataModels)),
			WhyItMatters:            "Valuable internal domain capabilities remain inaccessible to end users, automation pipelines, or external integrations until surfaced through a deliberate interface.",
			ImpactScope:             fmt.Sprintf("Module: %s | Workflow: External consumption and automation workflows.", modName),
			WhyWorthHandling:        "Unlocks direct end-user value from already-implemented domain models without duplicating core logic.",
			AffectedWorkflow:        fmt.Sprintf("External consumption and automation workflows targeting capabilities in %s.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Users cannot leverage existing domain logic directly, leading to duplicate tooling or missed product adoption.",
			RecommendedSolution:     fmt.Sprintf("Evaluate exposing key read/action operations from %s through a versioned API route, CLI subcommand, or MCP tool with explicit input validation.", modName),
			Alternatives: []string{
				fmt.Sprintf("Expose read-only status/query commands from %s before adding mutating endpoints", modName),
				fmt.Sprintf("Publish full CRUD/action endpoints with versioned DTOs wrapping %s", modName),
			},
			EstimatedCost:           "Medium (1-2 days to design and expose a thin adapter with documentation and tests).",
			ExpectedBenefit:         "Unlocks user-facing value from already-built internal domain models and functions.",
			PotentialSideEffects: []string{
				"Publicly exposed endpoints create backward-compatibility obligations and require input validation",
			},
			VerificationMethod:      fmt.Sprintf("Add handler/CLI contract tests plus request validation checks for the exposed %s surface", modName),
			UserValue:               3,
			EngineeringImpact:       3,
			ImplementationCost:      2,
			TechnicalRisk:           2,
			Confidence:              0.60,
		})
	}
	return out
}

// 4. architecture
func discArchitecture(idx *discWorkspaceIndex, structuralTier types.EpistemicTier) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 {
			continue
		}
		fanIn := len(m.InternalImporters)
		fanOut := len(m.InternalImports)
		if fanIn < discHighCouplingThreshold && fanOut < discHighCouplingThreshold {
			continue
		}

		refs := discModulePrimaryRefs(m, 2)
		related := m.InternalImporters
		if fanOut > fanIn {
			related = m.InternalImports
		}
		for _, peer := range related {
			if len(refs) >= 4 {
				break
			}
			if pm, ok := idx.modules[peer]; ok && len(pm.SourceFiles) > 0 {
				refs = append(refs, pm.SourceFiles[0])
			}
		}

		couplingDesc := fmt.Sprintf("fan-in=%d (%s), fan-out=%d (%s)",
			fanIn, discJoinOrNone(m.InternalImporters, 4),
			fanOut, discJoinOrNone(m.InternalImports, 4))

		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:architecture:coupling:%s", modName),
			Title:                   fmt.Sprintf("High module coupling hotspot at %s", modName),
			Perspective:             types.PerspectiveArchitecture,
			Bucket:                  types.BucketValuableImprovement,
			EpistemicTier:           structuralTier,
			WhatIsMissing:           fmt.Sprintf("Module %s lacks clear boundary decoupling (%s), concentrating cross-module dependencies in a single hub.", modName, couplingDesc),
			Problem:                 fmt.Sprintf("Module %s is a high-coupling hub (%s) amplifying cross-package blast radius.", modName, couplingDesc),
			WhyItMatters:            "High fan-in/fan-out hubs amplify blast radius on every change, slow build/test cycles, and hinder independent module evolution.",
			ImpactScope:             fmt.Sprintf("Module: %s and coupled peers | Workflow: Cross-module feature development and refactoring.", modName),
			WhyWorthHandling:        "Reduces regression blast radius across dependent packages and clarifies ownership boundaries.",
			AffectedWorkflow:        fmt.Sprintf("Cross-module feature development and refactoring touching %s and its dependent packages.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Small internal edits in the hotspot trigger cascading regressions across dependent modules and increase merge conflicts.",
			RecommendedSolution:     fmt.Sprintf("Split %s along cohesive responsibilities and introduce narrow consumer-owned interfaces to reduce direct import coupling.", modName),
			Alternatives: []string{
				fmt.Sprintf("Introduce consumer-owned interfaces around %s exports first without moving packages", modName),
				fmt.Sprintf("Split %s into smaller cohesive sub-packages and re-wire internal imports", modName),
			},
			EstimatedCost:           "Medium-High (2-4 days to extract focused sub-packages/interfaces without breaking callers).",
			ExpectedBenefit:         "Reduces change blast radius, clarifies ownership boundaries, and speeds up isolated testing.",
			PotentialSideEffects: []string{
				"Package extraction updates multiple import paths and temporarily increases merge-conflict risk",
			},
			VerificationMethod:      fmt.Sprintf("Verify compilation and run `go test -race ./...` across %s and all importing modules", modName),
			UserValue:               2,
			EngineeringImpact:       5,
			ImplementationCost:      3,
			TechnicalRisk:           3,
			Confidence:              0.85,
		})
	}
	return out
}

// 5. code_quality
func discCodeQuality(
	idx *discWorkspaceIndex,
	g *types.ProjectKnowledgeGraph,
	staleSet map[string]bool,
	structuralTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, fp := range idx.inScopeFiles {
		fs := g.Files[fp]
		if !discIsCodeFile(fs) || isTestFocusPath(fp) {
			continue
		}

		// Signal A: Go parse failure downgraded to metadata_only.
		if idx.fileParseErrs[fp] || (isGoFilePath(fp) && fs.ExtractorKind == ExtractorMetadataOnly) {
			tier := types.EpistemicStronglySupported
			if staleSet[fp] || fs.Stale {
				tier = types.EpistemicInferred
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:code_quality:parse_error:%s", fp),
				Title:                   fmt.Sprintf("Go AST parse failure in %s", fp),
				Perspective:             types.PerspectiveCodeQuality,
				Classification:          types.DiscoveryConfirmedDefect,
				Bucket:                  types.BucketMandatoryCorrection,
				EpistemicTier:           tier,
				WhatIsMissing:           fmt.Sprintf("Source file %s failed Go AST parsing and was downgraded to metadata_only extraction.", fp),
				Problem:                 fmt.Sprintf("Syntax/parse error prevents Go AST parsing and compilation of %s.", fp),
				WhyItMatters:            "Unparseable Go source breaks compilation, prevents static analysis, and blocks authoritative graph verification across the workspace.",
				ImpactScope:             fmt.Sprintf("File: %s | Workflow: Build, test execution, and automated verification.", fp),
				WhyWorthHandling:        "Restores package compilation and authoritative AST-level static analysis across the repo.",
				AffectedWorkflow:        fmt.Sprintf("Build, test execution, and automated code review for %s.", fp),
				EvidenceRefs:            []string{fp},
				ConsequenceIfUnresolved: "The package cannot compile cleanly and structural/impact analysis remains degraded across dependent modules.",
				RecommendedSolution:     fmt.Sprintf("Fix syntax errors in %s and verify with `go vet` and `go test`.", fp),
				Alternatives: []string{
					fmt.Sprintf("Repair the syntax error directly in %s and re-run package tests", fp),
					fmt.Sprintf("Isolate unfinished draft code in %s behind build tags or revert broken edits", fp),
				},
				EstimatedCost:           "Low (<0.5 day to repair syntax and verify compilation).",
				ExpectedBenefit:         "Restores buildability and authoritative AST-level static analysis.",
				PotentialSideEffects: []string{
					"Fixing incomplete draft declarations may require updating temporary stub call sites",
				},
				VerificationMethod:      fmt.Sprintf("Run `go vet ./%s/...` and `go test ./%s/...` after fixing syntax in %s", strings.TrimPrefix(moduleDirForPath(fp), "./"), strings.TrimPrefix(moduleDirForPath(fp), "./"), fp),
				UserValue:               3,
				EngineeringImpact:       5,
				ImplementationCost:      1,
				TechnicalRisk:           1,
				Confidence:              0.95,
			})
			continue
		}

		// Signal B: Oversized source file (> 25 KiB) or dense multi-responsibility file (>= 15 functions and >= 16 KiB).
		funcCount := len(idx.fileFuncs[fp])
		if fs.Size > discOversizedFileBytes || (funcCount >= discManyFuncsPerFile && fs.Size >= discPerfDenseBytes) {
			tier := structuralTier
			if staleSet[fp] || fs.Stale {
				tier = types.EpistemicInferred
			}
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:code_quality:oversized:%s", fp),
				Title:                   fmt.Sprintf("Oversized source file %s (%d KiB, %d functions)", fp, (fs.Size+1023)/1024, funcCount),
				Perspective:             types.PerspectiveCodeQuality,
				Bucket:                  types.BucketValuableImprovement,
				EpistemicTier:           tier,
				WhatIsMissing:           fmt.Sprintf("Source file %s concentrates %d bytes and %d functions in a single file without modular decomposition.", fp, fs.Size, funcCount),
				Problem:                 fmt.Sprintf("File %s (%d bytes, %d functions) exceeds healthy single-file complexity limits.", fp, fs.Size, funcCount),
				WhyItMatters:            "Large multi-responsibility files increase cognitive load, slow code reviews, and make targeted unit testing harder.",
				ImpactScope:             fmt.Sprintf("File: %s | Workflow: Code review, debugging, and incremental edits.", fp),
				WhyWorthHandling:        "Improves readability, review speed, and localized testability within the same package.",
				AffectedWorkflow:        fmt.Sprintf("Code review, debugging, and incremental edits in %s.", fp),
				EvidenceRefs:            []string{fp},
				ConsequenceIfUnresolved: "File complexity continues to accumulate, raising defect density and merge conflict frequency.",
				RecommendedSolution:     fmt.Sprintf("Decompose %s into smaller cohesive files grouped by responsibility with focused unit tests per unit.", fp),
				Alternatives: []string{
					fmt.Sprintf("Split %s into cohesive sibling files in the same package (zero external API break)", fp),
					fmt.Sprintf("Extract self-contained helpers from %s into dedicated sub-packages", fp),
				},
				EstimatedCost:           "Medium (1-2 days to split cleanly while preserving public symbols).",
				ExpectedBenefit:         "Improves readability, review speed, and localized testability.",
				PotentialSideEffects: []string{
					"Moving declarations across files increases short-term git blame/diff churn",
				},
				VerificationMethod:      fmt.Sprintf("Verify zero behavior change with `go test -race` on package owning %s", fp),
				UserValue:               2,
				EngineeringImpact:       4,
				ImplementationCost:      2,
				TechnicalRisk:           2,
				Confidence:              0.90,
			})
		}
	}
	return out
}

// 6. reliability
func discReliability(
	idx *discWorkspaceIndex,
	g *types.ProjectKnowledgeGraph,
	staleSet map[string]bool,
	exhaustiveTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.Tests) > 0 || len(m.TestFiles) > 0 {
			continue
		}
		if len(m.APIs) == 0 && len(m.MutatingFuncs) == 0 && len(m.ExportedFuncs) == 0 {
			continue
		}

		refs := discModulePrimaryRefs(m, 3)
		userVal := 3
		engImpact := 4
		detail := fmt.Sprintf("Module %s defines %d exported function(s) with zero unit tests.", modName, len(m.ExportedFuncs))
		if len(m.APIs) > 0 {
			userVal = 5
			engImpact = 5
			detail = fmt.Sprintf("Module %s exposes %d public API/CLI surface(s) and %d function(s) with zero automated tests.", modName, len(m.APIs), len(m.Functions))
		} else if len(m.MutatingFuncs) > 0 {
			userVal = 4
			engImpact = 5
			detail = fmt.Sprintf("Module %s implements %d state-mutating function(s) with zero automated tests.", modName, len(m.MutatingFuncs))
		}

		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:reliability:untested:%s", modName),
			Title:                   fmt.Sprintf("Untested module %s lacks reliability regression coverage", modName),
			Perspective:             types.PerspectiveReliability,
			Bucket:                  types.BucketValuableImprovement,
			EpistemicTier:           exhaustiveTier,
			WhatIsMissing:           detail,
			Problem:                 detail,
			WhyItMatters:            "Without automated unit and failure-mode tests on API and state-mutating paths, runtime defects and regressions pass undetected into releases.",
			ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Runtime execution and CI verification.", modName),
			WhyWorthHandling:        "Prevents silent functional and concurrency regressions in public/mutating paths before release.",
			AffectedWorkflow:        fmt.Sprintf("Runtime execution and CI verification of %s.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Edge-case panics, partial state corruption, or API regressions reach production without automated detection.",
			RecommendedSolution:     fmt.Sprintf("Add deterministic unit tests in %s covering nominal behavior, error paths, boundary inputs, and `-race` safety.", modName),
			Alternatives: []string{
				fmt.Sprintf("Start with high-priority error-path and boundary tests for exported APIs in %s", modName),
				fmt.Sprintf("Build comprehensive unit + race test suite across all public and mutating funcs in %s", modName),
			},
			EstimatedCost:           "Low-Medium (0.5-1.5 days to establish baseline unit test coverage).",
			ExpectedBenefit:         "Catches functional and concurrency regressions early during local development and CI.",
			PotentialSideEffects: []string{
				"Adding deterministic tests may require introducing lightweight interfaces for time/IO mocking",
			},
			VerificationMethod:      fmt.Sprintf("Run `go test -race -count=1 ./%s/...` and verify nominal plus error-path cases pass", strings.TrimPrefix(modName, "./")),
			UserValue:               userVal,
			EngineeringImpact:       engImpact,
			ImplementationCost:      2,
			TechnicalRisk:           1,
			Confidence:              0.90,
		})
	}

	// Signal B: Stale or incomplete graph sections (grounded strictly in existing g.Files).
	if !g.Complete || g.HintOnly || len(staleSet) > 0 {
		var indexedStale []string
		for sp := range staleSet {
			if _, ok := g.Files[sp]; ok {
				indexedStale = append(indexedStale, sp)
			}
		}
		sort.Strings(indexedStale)
		refs := discCapRefs(indexedStale, 3)
		if len(refs) == 0 && len(idx.inScopeFiles) > 0 {
			refs = discCapRefs(idx.inScopeFiles, 2)
		}
		if len(refs) > 0 {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      "disc:reliability:graph_freshness",
				Title:                   "Incomplete or drifted knowledge graph reduces verification certainty",
				Perspective:             types.PerspectiveReliability,
				Bucket:                  types.BucketValuableImprovement,
				EpistemicTier:           types.EpistemicInferred,
				WhatIsMissing:           fmt.Sprintf("Knowledge graph state is incomplete or drifted (complete=%t, hint_only=%t, stale_files=%d).", g.Complete, g.HintOnly, len(staleSet)),
				Problem:                 fmt.Sprintf("Knowledge graph freshness/completeness is degraded (complete=%t, hint_only=%t, stale_files=%d).", g.Complete, g.HintOnly, len(staleSet)),
				WhyItMatters:            "Stale or hint-only structural indexes prevent exhaustive reliability and blast-radius verification from confirming negative claims.",
				ImpactScope:             fmt.Sprintf("Files: %s | Workflow: Pre-commit verification, impact analysis, and discovery.", strings.Join(refs, ", ")),
				WhyWorthHandling:        "Restores verified closure and CONFIRMED epistemic certainty for impact and discovery diagnostics.",
				AffectedWorkflow:        "Pre-commit verification, impact analysis, and automated discovery runs.",
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Uncovered modules or newly introduced dependencies can be missed during impact assessment.",
				RecommendedSolution:     "Run a full content-verified graph synchronization (VerifyContent=true) before finalizing high-risk changes.",
				Alternatives: []string{
					"Run incremental SyncGraph on changed files only when full walk latency matters",
					"Run full VerifyContent=true SyncGraph to re-establish authoritative closure",
				},
				EstimatedCost:           "Low (<5 minutes to re-sync verified workspace snapshot).",
				ExpectedBenefit:         "Restores verified closure and authoritative impact diagnostics.",
				PotentialSideEffects: []string{
					"Full content verification walks workspace files once, adding a brief read-only I/O pass",
				},
				VerificationMethod:      "Re-run `verify_project(action=\"sync\")` and confirm `complete=true` and zero stale files",
				UserValue:               2,
				EngineeringImpact:       3,
				ImplementationCost:      1,
				TechnicalRisk:           1,
				Confidence:              0.85,
			})
		}
	}

	return out
}

// 7. performance
func discPerformance(idx *discWorkspaceIndex, exhaustiveTier types.EpistemicTier) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.Benchmarks) > 0 {
			continue
		}
		dense := m.TotalBytes >= discPerfDenseBytes ||
			len(m.Functions) >= discPerfDenseFuncs ||
			len(m.SourceFiles) >= 3 ||
			len(m.InternalImports) >= 2 ||
			len(m.InternalImporters) >= 2
		if !dense {
			continue
		}

		refs := discModulePrimaryRefs(m, 3)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:performance:no_bench:%s", modName),
			Title:                   fmt.Sprintf("High-density or hotspot module %s lacks benchmark coverage", modName),
			Perspective:             types.PerspectivePerformance,
			Bucket:                  types.BucketValuableImprovement,
			EpistemicTier:           exhaustiveTier,
			WhatIsMissing:           fmt.Sprintf("Module %s (%d source file(s), %d function(s), %d KiB, fan-in=%d, fan-out=%d) defines zero Benchmark* tests.", modName, len(m.SourceFiles), len(m.Functions), (m.TotalBytes+1023)/1024, len(m.InternalImporters), len(m.InternalImports)),
			Problem:                 fmt.Sprintf("High-density module %s lacks automated Benchmark* regression baselines.", modName),
			WhyItMatters:            "Hot-path or high-fan-in modules drive end-to-end latency and memory allocations; without benchmarks, performance regressions slip in unnoticed.",
			ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Latency-sensitive and high-throughput code paths.", modName),
			WhyWorthHandling:        "Establishes repeatable ns/op and alloc/op baselines before latency regressions compound.",
			AffectedWorkflow:        fmt.Sprintf("Latency-sensitive and high-throughput code paths executing through %s.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Gradual algorithmic or allocation regressions accumulate until they cause production timeouts or excessive resource costs.",
			RecommendedSolution:     fmt.Sprintf("Add representative Benchmark* tests (with `b.ReportAllocs()`) for core operations in %s and track regression baselines.", modName),
			Alternatives: []string{
				fmt.Sprintf("Add one end-to-end hot-path Benchmark with `b.ReportAllocs()` in %s", modName),
				fmt.Sprintf("Add per-operation micro-benchmarks and automated `benchstat` CI tracking in %s", modName),
			},
			EstimatedCost:           "Low (0.5 day to add repeatable micro-benchmarks).",
			ExpectedBenefit:         "Establishes measurable latency and allocation baselines to catch performance regressions early.",
			PotentialSideEffects: []string{
				"Benchmark fixtures need maintenance if internal data structures change signature",
			},
			VerificationMethod:      fmt.Sprintf("Run `go test -run=^$ -bench=. -benchmem ./%s/...` and record baseline timings/allocations", strings.TrimPrefix(modName, "./")),
			UserValue:               3,
			EngineeringImpact:       4,
			ImplementationCost:      1,
			TechnicalRisk:           1,
			Confidence:              0.80,
		})
	}
	return out
}

// 8. extensibility
func discExtensibility(idx *discWorkspaceIndex, exhaustiveTier types.EpistemicTier) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.Interfaces) > 0 {
			continue
		}
		concreteHeavy := len(m.ExportedStructs) >= 2 ||
			(len(m.ExportedStructs) >= 1 && len(m.InternalImporters) >= 2) ||
			len(m.InternalImports) >= discHighCouplingThreshold
		if !concreteHeavy {
			continue
		}

		refs := discModulePrimaryRefs(m, 3)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:extensibility:no_interfaces:%s", modName),
			Title:                   fmt.Sprintf("Concrete-only boundary in %s lacks interface abstractions", modName),
			Perspective:             types.PerspectiveExtensibility,
			Bucket:                  types.BucketValuableImprovement,
			EpistemicTier:           exhaustiveTier,
			WhatIsMissing:           fmt.Sprintf("Module %s defines %d exported concrete struct(s) and %d internal import(s) with zero interface abstractions.", modName, len(m.ExportedStructs), len(m.InternalImports)),
			Problem:                 fmt.Sprintf("Callers couple directly to %d concrete exported struct(s) in %s with zero interfaces.", len(m.ExportedStructs), modName),
			WhyItMatters:            "Direct reliance on concrete types couples callers to one implementation, making alternative backends, plugins, and test doubles harder to introduce.",
			ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Extending %s with new adapters or unit-test mocks.", modName, modName),
			WhyWorthHandling:        "Decouples callers from concrete structs so plugins, alternative stores, and mocks stay low-friction.",
			AffectedWorkflow:        fmt.Sprintf("Extending %s with new providers, adapters, or isolated unit-test mocks.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Future integrations require invasive modifications across callers instead of clean plug-in implementations.",
			RecommendedSolution:     fmt.Sprintf("Introduce small, behavior-focused interfaces at the consumer boundary of %s to decouple callers from concrete structs.", modName),
			Alternatives: []string{
				fmt.Sprintf("Keep concrete structs inside %s and introduce narrow interfaces at consumer call sites", modName),
				fmt.Sprintf("Define exported behavior interfaces alongside concrete types inside %s", modName),
			},
			EstimatedCost:           "Low-Medium (0.5-1 day to define narrow interfaces and adapt constructors).",
			ExpectedBenefit:         "Improves pluggability, simplifies test mocking, and lowers future integration cost.",
			PotentialSideEffects: []string{
				"Adding interfaces adds minor indirection to direct struct method navigation",
			},
			VerificationMethod:      fmt.Sprintf("Add compile-time interface satisfaction checks and mock-adapter unit tests in %s", modName),
			UserValue:               2,
			EngineeringImpact:       4,
			ImplementationCost:      2,
			TechnicalRisk:           2,
			Confidence:              0.80,
		})
	}
	return out
}

// 9. maintainability
func discMaintainability(
	idx *discWorkspaceIndex,
	exhaustiveTier types.EpistemicTier,
	structuralTier types.EpistemicTier,
) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 {
			continue
		}
		refs := discModulePrimaryRefs(m, 3)

		untested := len(m.TestFiles) == 0 && len(m.Tests) == 0
		monolithic := len(m.SourceFiles) >= discMonolithicModuleFiles ||
			m.TotalBytes >= discMonolithicModuleBytes ||
			(len(m.Functions) >= discManyFuncsPerFile && m.TotalBytes >= discPerfDenseBytes)

		if untested {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:maintainability:no_tests:%s", modName),
				Title:                   fmt.Sprintf("Module %s has zero test files to safeguard refactoring", modName),
				Perspective:             types.PerspectiveMaintainability,
				Bucket:                  types.BucketValuableImprovement,
				EpistemicTier:           exhaustiveTier,
				WhatIsMissing:           fmt.Sprintf("Module %s contains %d source file(s) (%d function(s)) without any accompanying *_test files.", modName, len(m.SourceFiles), len(m.Functions)),
				Problem:                 fmt.Sprintf("Module %s (%d source file(s), %d function(s)) lacks automated *_test safeguards.", modName, len(m.SourceFiles), len(m.Functions)),
				WhyItMatters:            "Maintaining or refactoring untested modules slows engineering velocity because every modification requires manual verification.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Ongoing maintenance, dependency upgrades, and refactoring.", modName),
				WhyWorthHandling:        "Gives engineers safe refactoring guardrails so technical debt does not petrify.",
				AffectedWorkflow:        fmt.Sprintf("Ongoing maintenance, dependency upgrades, and refactoring of %s.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Engineers avoid cleaning up technical debt in the module due to high fear of regressions.",
				RecommendedSolution:     fmt.Sprintf("Add characterization and unit tests alongside %s source files before performing structural refactors.", modName),
				Alternatives: []string{
					fmt.Sprintf("Add characterization smoke tests covering primary entrypoints in %s", modName),
					fmt.Sprintf("Add thorough unit tests per file/component inside %s", modName),
				},
				EstimatedCost:           "Low-Medium (0.5-1 day to add baseline module tests).",
				ExpectedBenefit:         "Enables confident, fast refactoring and lowers long-term maintenance overhead.",
				PotentialSideEffects: []string{
					"Characterization tests written around current quirks may need refinement during cleanup",
				},
				VerificationMethod:      fmt.Sprintf("Run `go test -race ./%s/...` and verify automated tests execute and pass", strings.TrimPrefix(modName, "./")),
				UserValue:               2,
				EngineeringImpact:       4,
				ImplementationCost:      2,
				TechnicalRisk:           1,
				Confidence:              0.90,
			})
		} else if monolithic {
			out = append(out, types.DiscoveryOpportunity{
				ID:                      fmt.Sprintf("disc:maintainability:monolith:%s", modName),
				Title:                   fmt.Sprintf("Monolithic module %s concentrates high code volume", modName),
				Perspective:             types.PerspectiveMaintainability,
				Bucket:                  types.BucketValuableImprovement,
				EpistemicTier:           structuralTier,
				WhatIsMissing:           fmt.Sprintf("Module %s aggregates %d source file(s), %d function(s), and %d KiB within a single package boundary.", modName, len(m.SourceFiles), len(m.Functions), (m.TotalBytes+1023)/1024),
				Problem:                 fmt.Sprintf("Module %s concentrates %d files / %d KiB inside one package boundary.", modName, len(m.SourceFiles), (m.TotalBytes+1023)/1024),
				WhyItMatters:            "Oversized modules blur internal cohesion, lengthen onboarding, and complicate ownership boundaries.",
				ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Day-to-day feature edits and code reviews.", modName),
				WhyWorthHandling:        "Prevents unrelated helpers and domain workflows from becoming accidentally entangled.",
				AffectedWorkflow:        fmt.Sprintf("Day-to-day feature edits and code reviews inside %s.", modName),
				EvidenceRefs:            refs,
				ConsequenceIfUnresolved: "Module growth accelerates accidental coupling between unrelated helpers and domain logic.",
				RecommendedSolution:     fmt.Sprintf("Partition %s into smaller cohesive sub-packages with minimal exported surface area.", modName),
				Alternatives: []string{
					fmt.Sprintf("Organize internal helpers within %s using strict file-by-feature conventions first", modName),
					fmt.Sprintf("Split %s into focused sub-packages with explicit internal boundaries", modName),
				},
				EstimatedCost:           "Medium (1-3 days to split packages and update internal imports).",
				ExpectedBenefit:         "Reduces cognitive load and isolates maintenance changes.",
				PotentialSideEffects: []string{
					"Package partitioning updates caller imports across dependent packages",
				},
				VerificationMethod:      fmt.Sprintf("Verify full build and `go test -race ./...` pass after partitioning %s", modName),
				UserValue:               2,
				EngineeringImpact:       4,
				ImplementationCost:      3,
				TechnicalRisk:           2,
				Confidence:              0.85,
			})
		}
	}
	return out
}

// 10. compatibility
func discCompatibility(idx *discWorkspaceIndex, exhaustiveTier types.EpistemicTier) []types.DiscoveryOpportunity {
	var out []types.DiscoveryOpportunity
	for _, modName := range idx.moduleOrder {
		m := idx.modules[modName]
		if !m.InScope || len(m.SourceFiles) == 0 || len(m.CompatTestFiles) > 0 {
			continue
		}
		if len(m.APIs) == 0 && len(m.ExportedStructs) == 0 && len(m.Interfaces) == 0 {
			continue
		}

		refs := discModulePrimaryRefs(m, 3)
		out = append(out, types.DiscoveryOpportunity{
			ID:                      fmt.Sprintf("disc:compatibility:contract_tests:%s", modName),
			Title:                   fmt.Sprintf("Public surface in %s lacks dedicated compatibility/contract tests", modName),
			Perspective:             types.PerspectiveCompatibility,
			Bucket:                  types.BucketValuableImprovement,
			EpistemicTier:           exhaustiveTier,
			WhatIsMissing:           fmt.Sprintf("Module %s exposes %d API(s) and %d exported data model(s) with no dedicated compatibility, contract, or golden schema test file.", modName, len(m.APIs), len(m.ExportedStructs)+len(m.Interfaces)),
			Problem:                 fmt.Sprintf("Exported APIs/models in %s lack dedicated golden/compatibility contract tests.", modName),
			WhyItMatters:            "Accidental JSON tag renames, field removals, or route/CLI signature changes break downstream clients and persisted payloads.",
			ImpactScope:             fmt.Sprintf("Module: %s | Workflow: Release upgrades and cross-version contract stability.", modName),
			WhyWorthHandling:        "Catches unintentional wire/schema breaks before downstream consumers fail.",
			AffectedWorkflow:        fmt.Sprintf("Release upgrades and cross-version contract stability for %s.", modName),
			EvidenceRefs:            refs,
			ConsequenceIfUnresolved: "Breaking wire or schema changes ship unnoticed and fail existing integrations or stored state reads.",
			RecommendedSolution:     fmt.Sprintf("Add golden JSON/wire contract tests (e.g., compat_test.go) in %s asserting backward-compatible serialization and API signatures.", modName),
			Alternatives: []string{
				fmt.Sprintf("Add inline JSON round-trip and tag assertions inside existing unit tests in %s", modName),
				fmt.Sprintf("Create dedicated contract/compat_test.go golden fixtures protecting %s", modName),
			},
			EstimatedCost:           "Low (0.5 day to lock down golden contract fixtures).",
			ExpectedBenefit:         "Prevents accidental breaking changes across releases and protects downstream consumers.",
			PotentialSideEffects: []string{
				"Golden schema tests must be explicitly updated on intentional breaking major releases",
			},
			VerificationMethod:      fmt.Sprintf("Run `go test -race ./%s/...` verifying golden wire/JSON contract tests pass", strings.TrimPrefix(modName, "./")),
			UserValue:               4,
			EngineeringImpact:       4,
			ImplementationCost:      1,
			TechnicalRisk:           1,
			Confidence:              0.85,
		})
	}
	return out
}
