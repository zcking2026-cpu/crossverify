package intel

import (
	"fmt"
	"sort"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func (st *wfWorkspaceState) resolveCalleeKey(caller *wfFuncFact, raw string) (string, bool) {
	leaf := raw
	if dot := strings.LastIndexByte(raw, '.'); dot >= 0 {
		leaf = raw[dot+1:]
	}
	filterLang := func(list []*wfFuncFact) []*wfFuncFact {
		var filtered []*wfFuncFact
		for _, c := range list {
			if c.Key == caller.Key {
				continue
			}
			if caller.Lang != "" && c.Lang != "" && c.Lang != caller.Lang {
				continue
			}
			filtered = append(filtered, c)
		}
		return filtered
	}

	// Try exact module match first (filtered strictly by caller.Lang), then unique name match.
	cands := filterLang(st.funcsByModuleName[caller.Module+"::"+leaf])
	if len(cands) == 0 {
		cands = filterLang(st.funcsByName[leaf])
	}
	if len(cands) == 1 {
		return cands[0].Key, true
	}
	if len(cands) > 1 {
		var samePath []*wfFuncFact
		for _, c := range cands {
			if c.Path == caller.Path {
				samePath = append(samePath, c)
			}
		}
		if len(samePath) == 1 {
			return samePath[0].Key, true
		}
	}
	return "", false
}

func (st *wfWorkspaceState) resolveLocalCallees() {
	for _, ff := range st.funcsByKey {
		unresolvedSeen := map[string]bool{}
		if len(ff.LocalCalleeSites) > 0 {
			resolvedSites := make([]wfCalleeSite, 0, len(ff.LocalCalleeSites))
			for _, cs := range ff.LocalCalleeSites {
				if key, ok := st.resolveCalleeKey(ff, cs.RawName); ok {
					cs.ResolvedKey = key
					resolvedSites = append(resolvedSites, cs)
				} else {
					ff.HasUnresolvedCall = true
					siteTag := fmt.Sprintf("%s@%d:%d", cs.RawName, cs.Line, cs.Order)
					if !unresolvedSeen[siteTag] {
						unresolvedSeen[siteTag] = true
						st.unresolvedCallSiteCount++
					}
				}
			}
			ff.LocalCalleeSites = resolvedSites
		}
		if len(ff.LocalCallees) > 0 {
			resolved := make([]string, 0, len(ff.LocalCallees))
			seenSiteRaw := map[string]bool{}
			for _, cs := range ff.LocalCalleeSites {
				seenSiteRaw[cs.RawName] = true
			}
			for _, raw := range ff.LocalCallees {
				if key, ok := st.resolveCalleeKey(ff, raw); ok {
					resolved = append(resolved, key)
				} else {
					ff.HasUnresolvedCall = true
					if !seenSiteRaw[raw] && !unresolvedSeen["raw:"+raw] {
						unresolvedSeen["raw:"+raw] = true
						st.unresolvedCallSiteCount++
					}
				}
			}
			ff.LocalCallees = resolved
		}
	}
}

func (st *wfWorkspaceState) closureFacts(root *wfFuncFact) (visited []*wfFuncFact, hasUnresolved bool) {
	if root == nil {
		return nil, false
	}
	seen := map[string]bool{root.Key: true}
	type qItem struct {
		ff  *wfFuncFact
		hop int
	}
	q := []qItem{{ff: root, hop: 0}}
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		visited = append(visited, cur.ff)
		if cur.ff.HasUnresolvedCall || cur.ff.HasInterfaceCall || cur.ff.HasDynamicCall {
			hasUnresolved = true
		}
		if cur.hop >= maxWorkflowTraversalHops {
			if len(cur.ff.LocalCallees) > 0 {
				hasUnresolved = true
			}
			continue
		}
		for _, ck := range cur.ff.LocalCallees {
			if seen[ck] {
				continue
			}
			seen[ck] = true
			if next, ok := st.funcsByKey[ck]; ok {
				q = append(q, qItem{ff: next, hop: cur.hop + 1})
			} else {
				hasUnresolved = true
			}
		}
	}
	return visited, hasUnresolved
}

func closureHasAsyncOrDynamic(closure []*wfFuncFact) (hasAsync, hasDynamic, hasInterface, hasExternal bool) {
	for _, cf := range closure {
		if cf == nil {
			continue
		}
		if cf.HasAsyncBoundary {
			hasAsync = true
		}
		if cf.HasDynamicCall || cf.HasDynamicStateMutation {
			hasDynamic = true
		}
		if cf.HasInterfaceCall {
			hasInterface = true
		}
		if cf.HasExternalServiceCall || len(cf.OutboundHTTPCalls) > 0 {
			hasExternal = true
		}
	}
	return hasAsync, hasDynamic, hasInterface, hasExternal
}

type wfClosureRealWorldFlags struct {
	hasORMHook        bool
	hasORMHookFunc    bool
	hasDI             bool
	hasEventDriven    bool
	hasLifecycle      bool
	hasDynamicRouting bool
	hasCrossLangTx    bool
}

func (st *wfWorkspaceState) closureRealWorldFlags(closure []*wfFuncFact) wfClosureRealWorldFlags {
	var flags wfClosureRealWorldFlags
	for _, cf := range closure {
		if cf == nil {
			continue
		}
		if cf.HasORMHook {
			flags.hasORMHook = true
			flags.hasORMHookFunc = true
		}
		if st.moduleHasORMHook[cf.Module] {
			flags.hasORMHook = true
		}
		if cf.HasDIContainer || cf.ExtraBoundaries["dependency_injection"] || (cf.Lang == "go" && st.moduleHasDIContainer[cf.Module]) {
			flags.hasDI = true
		}
		if cf.HasEventDrivenBoundary {
			flags.hasEventDriven = true
		}
		if cf.HasFrameworkLifecycle || st.moduleHasFrameworkLifecycle[cf.Module] {
			flags.hasLifecycle = true
		}
		if cf.HasDynamicRouting || st.moduleHasDynamicRouting[cf.Module] {
			flags.hasDynamicRouting = true
		}
		if cf.HasCrossLangTransaction || st.moduleHasCrossLangTx[cf.Module] {
			flags.hasCrossLangTx = true
		}
	}
	return flags
}

func isD6TrackableExternalCall(cf *wfFuncFact, ec wfCallSite) bool {
	if cf == nil {
		return false
	}
	lowName := strings.ToLower(strings.TrimSpace(ec.Name))
	if lowName == "" {
		return false
	}
	// Exclude cache/local broker clients that are not outbound HTTP/RPC service boundaries.
	for _, skip := range []string{"redis.", "rdb.", "asynq.", "celery."} {
		if strings.HasPrefix(lowName, skip) {
			return false
		}
	}
	if cf.ExtraBoundaries["cross_service_rpc"] {
		return true
	}
	for _, pref := range []string{
		"grpc.", "stripe.", "stripeclient.", "sqs.", "sqsclient.",
		"sns.", "dynamodb.", "s3.", "aws.", "boto3.",
		"resty.", "fasthttp.", "aiohttp.", "got.", "undici.",
	} {
		if strings.HasPrefix(lowName, pref) {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// 7 Evidence-Grounded Business Workflow Gap Detectors + F-004 Abstention
// -----------------------------------------------------------------------------

func (st *wfWorkspaceState) detectWorkflowGaps(
	sb *sandbox.Sandbox,
	g *types.ProjectKnowledgeGraph,
	focusPaths []string,
	workflows []types.BusinessWorkflow,
) []types.BusinessWorkflowGap {
	st.populateCrossLanguageTransactionFlags(sb, g)
	wfByEntry := map[string]types.BusinessWorkflow{}
	wfByEntity := map[string]types.BusinessWorkflow{}
	wfByModule := map[string]types.BusinessWorkflow{}
	for _, wf := range workflows {
		if wf.Entrypoint != "" {
			wfByEntry[wf.Entrypoint] = wf
		}
		for _, ent := range wf.Entities {
			if ent != "" {
				if _, exists := wfByEntity[ent]; !exists {
					wfByEntity[ent] = wf
				}
			}
		}
		for _, mod := range wf.CrossModulePath {
			if mod != "" {
				if _, exists := wfByModule[mod]; !exists {
					wfByModule[mod] = wf
				}
			}
		}
	}
	resolveWorkflowID := func(funcKey, entity, module string) string {
		if funcKey != "" {
			if wf, ok := wfByEntry[funcKey]; ok {
				return wf.ID
			}
		}
		if entity != "" {
			if wf, ok := wfByEntity[entity]; ok {
				return wf.ID
			}
		}
		if module != "" {
			if wf, ok := wfByModule[module]; ok {
				return wf.ID
			}
		}
		return ""
	}
	collectBoundariesForClosure := func(root *wfFuncFact, closure []*wfFuncFact, truncated bool, extraBoundaries ...string) ([]string, []string) {
		bSet := map[string]bool{}
		uSet := map[string]bool{}
		for _, eb := range extraBoundaries {
			if strings.TrimSpace(eb) != "" {
				bSet[eb] = true
			}
		}
		if truncated {
			uSet[fmt.Sprintf("call chain truncated at max hop depth (%d)", maxWorkflowTraversalHops)] = true
		}
		if st.coverageIncomplete {
			uSet["workspace scan coverage incomplete"] = true
		}
		if st.hasUninspectedSchemaOrInfra {
			uSet["workspace includes uninspected schema/IDL/infra definitions"] = true
		}
		hasAsync, hasDyn, hasIface, hasExt := closureHasAsyncOrDynamic(closure)
		if hasAsync {
			bSet["async"] = true
			uSet["closure touches asynchronous boundaries"] = true
		}
		if hasDyn {
			bSet["dynamic_call"] = true
			uSet["closure contains dynamic dispatch"] = true
		}
		if hasIface {
			bSet["dynamic_interface"] = true
			uSet["closure invokes interface methods"] = true
		}
		if hasExt {
			bSet["external_service"] = true
		}
		rwFlags := st.closureRealWorldFlags(closure)
		if rwFlags.hasORMHook {
			bSet["orm_hook"] = true
		}
		if rwFlags.hasDI {
			bSet["dependency_injection"] = true
		}
		if rwFlags.hasEventDriven {
			bSet["event_driven"] = true
		}
		if rwFlags.hasLifecycle {
			bSet["framework_lifecycle"] = true
		}
		if rwFlags.hasDynamicRouting {
			bSet["dynamic_routing"] = true
		}
		if rwFlags.hasCrossLangTx {
			bSet["cross_language_transaction"] = true
		}
		for _, cf := range closure {
			for extraTag := range cf.ExtraBoundaries {
				bSet[extraTag] = true
			}
			if root != nil && cf.Module != root.Module {
				bSet["cross_module"] = true
			}
			if root != nil && cf.Lang != "" && root.Lang != "" && cf.Lang != root.Lang {
				bSet["cross_language"] = true
			}
			if !cf.FromGoAST {
				uSet["extracted via non-Go heuristic parser"] = true
			}
			if st.staleFiles[cf.Path] {
				uSet["includes stale files modified after graph sync"] = true
			}
		}
		return sortedKeysFromBoolMap(bSet), sortedKeysFromBoolMap(uSet)
	}

	var gaps []types.BusinessWorkflowGap
	seenGapID := map[string]bool{}
	addGap := func(gap types.BusinessWorkflowGap) {
		if len(gap.EvidenceRefs) == 0 {
			return
		}
		if seenGapID[gap.ID] {
			return
		}
		if len(gaps) >= maxWorkflowGaps {
			st.outputTruncated = true
			return
		}
		seenGapID[gap.ID] = true
		gaps = append(gaps, gap)
	}

	// Detector 1: missing_state_transition (absence-based -> F-001 unconditional ceiling below CONFIRMED).
	if st.coverageIncomplete {
		st.abstainReason(string(types.WorkflowGapMissingStateTransition), st.incompleteCoverageReason())
	} else {
		modHasDynMut := map[string]bool{}
		modHasAsync := map[string]bool{}
		for _, ff := range st.funcsByKey {
			if ff.HasDynamicStateMutation {
				modHasDynMut[ff.Module] = true
			}
			if ff.HasAsyncBoundary {
				modHasAsync[ff.Module] = true
			}
		}
		for _, ef := range st.enums {
			if !isFocusMatchingPath(ef.Path, focusPaths) || len(ef.States) < 3 {
				continue
			}
			if st.moduleHasORMHook[ef.Module] {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "orm_hook")
				continue
			}
			if st.moduleHasEventDriven[ef.Module] {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "event_driven")
				continue
			}
			if st.moduleHasDynamicRouting[ef.Module] {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "dynamic_routing")
				continue
			}
			if st.moduleHasCrossLangTx[ef.Module] {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "cross_language_transaction")
				continue
			}
			if ef.Lang == "go" && st.moduleHasDIContainer[ef.Module] {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "dependency_injection")
				continue
			}
			if modHasDynMut[ef.Module] {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "dynamic_state_mutation")
				continue
			}
			// Check whether any dynamic state assignment hits an entity in this module/enum.
			hasDynamicAssignment := false
			assignedCanonical := map[string]bool{}
			for _, tr := range st.transitions {
				if tr.Module != ef.Module && !strings.Contains(strings.ToLower(ef.Name), strings.ToLower(tr.Entity)) {
					continue
				}
				if tr.IsDynamicTo {
					hasDynamicAssignment = true
					break
				}
				if tr.ToState != "" {
					lowTo := strings.ToLower(tr.ToState)
					assignedCanonical[lowTo] = true
					if mapped, okA := ef.StateAliases[lowTo]; okA {
						assignedCanonical[strings.ToLower(mapped)] = true
					}
					if canon := canonicalStateToken(tr.ToState); canon != "" {
						assignedCanonical[canon] = true
					}
				}
			}
			if hasDynamicAssignment {
				st.abstainReason(string(types.WorkflowGapMissingStateTransition), "dynamic_state_mutation")
				continue
			}
			siblingAssigned := 0
			var missingRecovery []string
			for _, sName := range ef.States {
				lowS := strings.ToLower(sName)
				canon := canonicalStateToken(sName)
				aliasCanon := false
				if mapped, okA := ef.StateAliases[lowS]; okA && assignedCanonical[strings.ToLower(mapped)] {
					aliasCanon = true
				}
				if assignedCanonical[lowS] || aliasCanon || (canon != "" && assignedCanonical[canon]) {
					siblingAssigned++
				} else if isRecoveryStateName(sName) {
					missingRecovery = append(missingRecovery, sName)
				}
			}
			if siblingAssigned >= 2 && len(missingRecovery) > 0 {
				sort.Strings(missingRecovery)
				// F-001: absence-of-code MUST NEVER receive CONFIRMED.
				tier := types.EpistemicStronglySupported
				uncertainties := []string{
					"absence in scanned workspace files does not prove absence across external services, SQL/ORM triggers, or dynamic writers",
				}
				if !ef.FromGoAST || st.staleFiles[ef.Path] || modHasAsync[ef.Module] {
					tier = types.EpistemicInferred
					if !ef.FromGoAST {
						uncertainties = append(uncertainties, "enum/state assignments extracted via non-Go heuristic parser")
					}
					if st.staleFiles[ef.Path] {
						uncertainties = append(uncertainties, "file modified after graph sync (stale)")
					}
					if modHasAsync[ef.Module] {
						uncertainties = append(uncertainties, "module contains asynchronous execution boundaries")
					}
				}
				ref := discFormatCitation(ef.Path, ef.Line)
				gid := fmt.Sprintf("wf:gap:missing_state_transition:%s:%s", ef.Path, ef.Name)
				var boundaries []string
				if modHasAsync[ef.Module] {
					boundaries = append(boundaries, "async")
				}
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapMissingStateTransition,
					WorkflowID:        resolveWorkflowID("", ef.Name, ef.Module),
					Entity:            redactText(ef.Name),
					Title:             fmt.Sprintf("State enum %s declares recovery/terminal state(s) (%s) with zero transition assignments", ef.Name, strings.Join(missingRecovery, ", ")),
					Severity:          "medium",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Implement guarded state transition paths to %s or remove unused states from %s.", strings.Join(missingRecovery, ", "), ef.Name),
					Uncertainties:     uncertainties,
					BoundaryCrossings: boundaries,
				})
			}
		}
	}

	// Deterministic function iteration order.
	funcKeys := make([]string, 0, len(st.funcsByKey))
	for k := range st.funcsByKey {
		funcKeys = append(funcKeys, k)
	}
	sort.Strings(funcKeys)

	// Collect status mutators per entity for Detector 3 (inconsistent_business_rule).
	mutatorsByEntity := map[string][]*wfFuncFact{}
	for _, k := range funcKeys {
		ff := st.funcsByKey[k]
		if ff.IsConstructor || ff.IsGetter || len(ff.StatusMutations) == 0 {
			continue
		}
		seenEntForFunc := map[string]bool{}
		for _, sm := range ff.StatusMutations {
			if sm.Entity != "" && !seenEntForFunc[sm.Entity] {
				seenEntForFunc[sm.Entity] = true
				mutatorsByEntity[sm.Entity] = append(mutatorsByEntity[sm.Entity], ff)
			}
		}
	}

	// Detector 2: incomplete_failure_handling
	// (a) Directly observed positive defects (_ = save/write, empty catch {}, except: pass) obey F-002 precision.
	// (b) Absence of error propagation after state mutation abstains on incomplete coverage, unresolved delegation, or async/dynamic boundaries.
	for _, k := range funcKeys {
		ff := st.funcsByKey[k]
		if !isFocusMatchingPath(ff.Path, focusPaths) || ff.IsGetter {
			continue
		}
		wfID := resolveWorkflowID(ff.Key, ff.Receiver, ff.Module)
		for _, de := range ff.DiscardedErrors {
			ref := discFormatCitation(ff.Path, de.Line)
			tier := types.EpistemicInferred
			var unc []string
			if ff.FromGoAST {
				if !st.staleFiles[ff.Path] && de.VerifiedExactError {
					tier = types.EpistemicConfirmed
				} else if !st.staleFiles[ff.Path] {
					tier = types.EpistemicStronglySupported
					unc = append(unc, "callee signature, import alias, shadowing, or positional error slot could not be unambiguously resolved by Go AST")
				} else {
					unc = append(unc, "source file is stale since graph sync")
				}
			} else if !st.staleFiles[ff.Path] {
				tier = types.EpistemicStronglySupported
				unc = append(unc, "detected via non-Go heuristic parser (INV-13 ceiling below CONFIRMED)")
			} else {
				unc = append(unc, "stale non-Go source file")
			}
			var bnd []string
			if ff.HasExternalServiceCall || len(ff.OutboundHTTPCalls) > 0 {
				bnd = append(bnd, "external_service")
			}
			gid := fmt.Sprintf("wf:gap:incomplete_failure_handling:%s:%d", ff.Path, de.Line)
			addGap(types.BusinessWorkflowGap{
				ID:                gid,
				Kind:              types.WorkflowGapIncompleteFailureHandling,
				WorkflowID:        wfID,
				Entity:            redactText(ff.Receiver),
				Title:             fmt.Sprintf("Discarded error/exception on %s in workflow function %s (%s)", de.Call, ff.Name, ref),
				Severity:          "high",
				EpistemicTier:     tier,
				EvidenceRefs:      []string{ref},
				RecommendedFix:    fmt.Sprintf("Check, log, or propagate failures from %s in %s and roll back partial state changes.", de.Call, ff.Name),
				Uncertainties:     unc,
				BoundaryCrossings: bnd,
			})
		}
		if len(ff.UncheckedAfterState) > 0 && !ff.IsGetter {
			closure, hasUnresolved := st.closureFacts(ff)
			hasAsync, hasDyn, _, _ := closureHasAsyncOrDynamic(closure)
			rwFlags := st.closureRealWorldFlags(closure)
			switch {
			case st.coverageIncomplete:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), st.incompleteCoverageReason())
			case rwFlags.hasDynamicRouting:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "dynamic_routing")
			case rwFlags.hasDI:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "dependency_injection")
			case rwFlags.hasLifecycle:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "framework_lifecycle")
			case rwFlags.hasEventDriven:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "event_driven")
			case hasAsync || hasDyn:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "async_or_dynamic_boundary")
			case hasUnresolved:
				st.abstainReason(string(types.WorkflowGapIncompleteFailureHandling), "unresolved_or_interface_call")
			default:
				wc := ff.UncheckedAfterState[0]
				ref := discFormatCitation(ff.Path, wc.Line)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || st.staleFiles[ff.Path] || len(closure) > 1 {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(ff, closure, false)
				unc = append(unc, "absence of error check or rollback in scanned AST does not rule out outer middleware or external compensation")
				gid := fmt.Sprintf("wf:gap:incomplete_failure_handling:mut:%s:%d", ff.Path, wc.Line)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapIncompleteFailureHandling,
					WorkflowID:        wfID,
					Entity:            redactText(ff.Receiver),
					Title:             fmt.Sprintf("Workflow %s mutates state before fallible %s without error propagation or rollback (%s)", ff.Name, wc.Name, ref),
					Severity:          "high",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Propagate errors from %s in %s and revert prior state changes if it fails.", wc.Name, ff.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}
	}

	// Detector 3: inconsistent_business_rule (absence-based -> abstain on incomplete coverage or unresolved/async/dynamic delegation).
	if st.coverageIncomplete {
		st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), st.incompleteCoverageReason())
	} else {
		entNames := make([]string, 0, len(mutatorsByEntity))
		for e := range mutatorsByEntity {
			entNames = append(entNames, e)
		}
		sort.Strings(entNames)
		for _, ent := range entNames {
			muts := mutatorsByEntity[ent]
			if len(muts) < 2 {
				continue
			}
			var guardedFn *wfFuncFact
			for _, m := range muts {
				closure, _ := st.closureFacts(m)
				hasClosureGuard := false
				for _, cf := range closure {
					if cf.StatusGuardExpr != "" {
						hasClosureGuard = true
						break
					}
				}
				if hasClosureGuard {
					guardedFn = m
					break
				}
			}
			if guardedFn == nil {
				continue
			}
			for _, m := range muts {
				if !isFocusMatchingPath(m.Path, focusPaths) {
					continue
				}
				closure, hasUnresolved := st.closureFacts(m)
				hasClosureGuard := false
				for _, cf := range closure {
					if cf.StatusGuardExpr != "" {
						hasClosureGuard = true
						break
					}
				}
				if hasClosureGuard {
					continue
				}
				hasAsync, hasDyn, _, _ := closureHasAsyncOrDynamic(closure)
				rwFlags := st.closureRealWorldFlags(closure)
				if rwFlags.hasORMHook {
					st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "orm_hook")
					continue
				}
				if rwFlags.hasDynamicRouting {
					st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "dynamic_routing")
					continue
				}
				if rwFlags.hasDI {
					st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "dependency_injection")
					continue
				}
				if rwFlags.hasEventDriven {
					st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "event_driven")
					continue
				}
				if hasAsync || hasDyn {
					st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "async_or_dynamic_boundary")
					continue
				}
				if hasUnresolved {
					st.abstainReason(string(types.WorkflowGapInconsistentBusinessRule), "unresolved_or_interface_call")
					continue
				}
				mutLine := m.StatusMutations[0].Line
				ref := discFormatCitation(m.Path, mutLine)
				tier := types.EpistemicStronglySupported
				if !m.FromGoAST || st.staleFiles[m.Path] || len(closure) > 1 {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(m, closure, false)
				unc = append(unc, "absence of an inline status guard does not prove the invariant is absent in upstream callers or DB constraints")
				gid := fmt.Sprintf("wf:gap:inconsistent_business_rule:%s:%s:%s", ent, m.Path, m.Name)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapInconsistentBusinessRule,
					WorkflowID:        resolveWorkflowID(m.Key, ent, m.Module),
					Entity:            redactText(ent),
					Title:             fmt.Sprintf("Inconsistent state guard on %s: %s mutates status without precondition while %s checks status", ent, m.Name, guardedFn.Name),
					Severity:          "medium",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Enforce the same %s status precondition guard in %s as in %s.", ent, m.Name, guardedFn.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}
	}

	// Detectors 4, 5, 6, 7 across inspected functions.
	for _, k := range funcKeys {
		ff := st.funcsByKey[k]
		if !isFocusMatchingPath(ff.Path, focusPaths) || ff.IsGetter {
			continue
		}
		closure, hasUnresolved := st.closureFacts(ff)
		hasAsync, hasDyn, hasIface, hasExt := closureHasAsyncOrDynamic(closure)
		rwFlags := st.closureRealWorldFlags(closure)
		wfID := resolveWorkflowID(ff.Key, ff.Receiver, ff.Module)

		var writeSites []wfCallSite
		var httpSites []wfCallSite
		var extRPCSites []wfCallSite
		var rmwSites []wfRMWSite
		hasTx := false
		hasRollback := false
		hasIdemp := false
		hasLockCAS := false
		hasTimeout := false
		hasRetry := false
		for _, cf := range closure {
			writeSites = append(writeSites, cf.WriteCalls...)
			httpSites = append(httpSites, cf.OutboundHTTPCalls...)
			httpKeys := map[string]bool{}
			for _, hs := range cf.OutboundHTTPCalls {
				httpKeys[fmt.Sprintf("%s@%d", hs.Name, hs.Line)] = true
			}
			for _, ec := range cf.ExternalServiceCalls {
				if !httpKeys[fmt.Sprintf("%s@%d", ec.Name, ec.Line)] && isD6TrackableExternalCall(cf, ec) {
					extRPCSites = append(extRPCSites, ec)
				}
			}
			rmwSites = append(rmwSites, cf.RMWRaceMutations...)
			if cf.HasTxBoundary {
				hasTx = true
			}
			if cf.HasRollbackOrComp {
				hasRollback = true
			}
			if cf.HasIdempotencyGuard {
				hasIdemp = true
			}
			if cf.HasLockOrCAS {
				hasLockCAS = true
			}
			if cf.HasTimeout {
				hasTimeout = true
			}
			if cf.HasRetryOrRecovery {
				hasRetry = true
			}
		}

		// Detector 4: missing_idempotency
		isMutatingHTTPOrBiz := (ff.IsHTTPHandler && (ff.HTTPMethod == "" || ff.HTTPMethod == "POST" || ff.HTTPMethod == "PUT" || ff.HTTPMethod == "PATCH")) ||
			isBusinessWorkflowFuncName(ff.Name)
		if isMutatingHTTPOrBiz && (len(writeSites) > 0 || len(httpSites) > 0) && !hasIdemp {
			switch {
			case st.coverageIncomplete:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), st.incompleteCoverageReason())
			case rwFlags.hasDynamicRouting:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "dynamic_routing")
			case rwFlags.hasCrossLangTx:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "cross_language_transaction")
			case rwFlags.hasDI:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "dependency_injection")
			case rwFlags.hasLifecycle:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "framework_lifecycle")
			case rwFlags.hasEventDriven:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "event_driven")
			case hasAsync || hasDyn:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "async_or_dynamic_boundary")
			case hasUnresolved || hasIface:
				st.abstainReason(string(types.WorkflowGapMissingIdempotency), "unresolved_or_interface_call")
			case isCheckoutPaymentOrderEntry(ff):
				targetLine := ff.Line
				if len(writeSites) > 0 {
					targetLine = writeSites[0].Line
				} else if len(httpSites) > 0 {
					targetLine = httpSites[0].Line
				}
				ref := discFormatCitation(ff.Path, targetLine)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(ff, closure, false)
				unc = append(unc, "absence of explicit idempotency-key handling in scanned code does not rule out gateway middleware or DB unique constraints")
				gid := fmt.Sprintf("wf:gap:missing_idempotency:%s:%s", ff.Path, ff.Name)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapMissingIdempotency,
					WorkflowID:        wfID,
					Entity:            redactText(ff.Receiver),
					Title:             fmt.Sprintf("Mutating workflow entrypoint %s lacks idempotency or deduplication key guard (%s)", ff.Name, ref),
					Severity:          "high",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Accept and enforce an idempotency/request_id key (or unique constraint/upsert) before executing mutations in %s.", ff.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}

		// Detector 5: partial_transaction_failure
		// Require >=2 distinct write/outbound targets executable on ONE feasible execution path,
		// and abstain conservatively on async/dynamic boundaries or hop-depth truncation even if only 1 write appeared before the boundary.
		expandedWrites, expandedHTTPs, hasAmbiguousFlow, hopTruncated := st.collectExpandedWriteSites(ff)
		distinctWrites, totalRawSites, feasibleFirstLine, hasUnresolvedOrder := analyzeFeasibleWriteTargets(ff.Key, expandedWrites, expandedHTTPs)
		uncondWrites := filterUnconditionalCallSites(expandedWrites)
		uncondHTTPs := filterUnconditionalCallSites(expandedHTTPs)
		hasConditionalWrites := len(uncondWrites) < len(expandedWrites) || len(uncondHTTPs) < len(expandedHTTPs)
		uncondDistinctWrites := distinctWrites
		uncondFirstLine := feasibleFirstLine
		if hasConditionalWrites {
			uncondDistinctWrites, _, uncondFirstLine, _ = analyzeFeasibleWriteTargets(ff.Key, uncondWrites, uncondHTTPs)
		}
		if !hasTx && !hasRollback {
			abstainPartialReason := ""
			switch {
			case (totalRawSites >= 1 || hasExt) && hopTruncated:
				abstainPartialReason = "hop_depth_truncated"
			case (totalRawSites >= 1 || hasExt) && rwFlags.hasDynamicRouting:
				abstainPartialReason = "dynamic_routing"
			case (totalRawSites >= 1 || hasExt) && rwFlags.hasCrossLangTx:
				abstainPartialReason = "cross_language_transaction"
			case (totalRawSites >= 1 || hasExt) && rwFlags.hasORMHookFunc:
				abstainPartialReason = "orm_hook"
			case (totalRawSites >= 1 || hasExt) && rwFlags.hasDI:
				abstainPartialReason = "dependency_injection"
			case (totalRawSites >= 1 || hasExt) && rwFlags.hasLifecycle:
				abstainPartialReason = "framework_lifecycle"
			case (totalRawSites >= 1 || hasExt) && rwFlags.hasEventDriven:
				abstainPartialReason = "event_driven"
			case (totalRawSites >= 1 || hasExt) && (hasAsync || hasDyn):
				abstainPartialReason = "async_or_dynamic_boundary"
			case distinctWrites >= 2:
				switch {
				case st.coverageIncomplete:
					abstainPartialReason = st.incompleteCoverageReason()
				case hasUnresolved || hasIface:
					abstainPartialReason = "unresolved_or_interface_call"
				case hasAmbiguousFlow || hasUnresolvedOrder || (hasConditionalWrites && uncondDistinctWrites < 2):
					abstainPartialReason = "ambiguous_control_flow"
				}
			case totalRawSites >= 2 && (st.coverageIncomplete || hasUnresolved || hasIface || hasAmbiguousFlow || hasUnresolvedOrder || writeSitesShareLoopBranchAmbiguity(expandedWrites, expandedHTTPs)):
				if st.coverageIncomplete {
					abstainPartialReason = st.incompleteCoverageReason()
				} else if hasUnresolved || hasIface {
					abstainPartialReason = "unresolved_or_interface_call"
				} else {
					abstainPartialReason = "ambiguous_control_flow"
				}
			}

			if abstainPartialReason != "" {
				st.abstainReason(string(types.WorkflowGapPartialTransactionFailure), abstainPartialReason)
			} else if distinctWrites >= 2 {
				firstLine := ff.Line
				if uncondFirstLine > 0 {
					firstLine = uncondFirstLine
				} else if feasibleFirstLine > 0 {
					firstLine = feasibleFirstLine
				}
				ref := discFormatCitation(ff.Path, firstLine)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(ff, closure, false)
				unc = append(unc, "static call-path analysis cannot prove whether external callers or out-of-band queues compensate partial failures")
				gid := fmt.Sprintf("wf:gap:partial_transaction_failure:%s:%s", ff.Path, ff.Name)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapPartialTransactionFailure,
					WorkflowID:        wfID,
					Entity:            redactText(ff.Receiver),
					Title:             fmt.Sprintf("Workflow %s performs %d sequential writes/external calls without transaction or rollback (%s)", ff.Name, distinctWrites, ref),
					Severity:          "high",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Wrap multi-step writes in a transaction (BeginTx/WithTx) or register compensating rollback handlers on failure in %s.", ff.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}

		// Detector 6: retry_recovery_gap (covers outbound HTTP + external RPC/service SDK calls when unguarded).
		d6Sites := make([]wfCallSite, 0, len(httpSites)+len(extRPCSites))
		d6Sites = append(d6Sites, httpSites...)
		d6Sites = append(d6Sites, extRPCSites...)
		if len(d6Sites) > 0 && !hasTimeout && !hasRetry {
			switch {
			case st.coverageIncomplete:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), st.incompleteCoverageReason())
			case rwFlags.hasDynamicRouting:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "dynamic_routing")
			case rwFlags.hasDI:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "dependency_injection")
			case rwFlags.hasLifecycle:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "framework_lifecycle")
			case rwFlags.hasEventDriven:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "event_driven")
			case hasAsync || hasDyn:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "async_or_dynamic_boundary")
			case hasUnresolved || hasIface || hopTruncated:
				st.abstainReason(string(types.WorkflowGapRetryRecoveryGap), "unresolved_or_interface_call")
			default:
				ref := discFormatCitation(ff.Path, d6Sites[0].Line)
				tier := types.EpistemicStronglySupported
				if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
					tier = types.EpistemicInferred
				}
				bnd, unc := collectBoundariesForClosure(ff, closure, false, "external_service")
				unc = append(unc, "static inspection cannot rule out injected HTTP transport deadlines, service-mesh timeouts, or retry middleware")
				gid := fmt.Sprintf("wf:gap:retry_recovery_gap:%s:%d", ff.Path, d6Sites[0].Line)
				addGap(types.BusinessWorkflowGap{
					ID:                gid,
					Kind:              types.WorkflowGapRetryRecoveryGap,
					WorkflowID:        wfID,
					Entity:            redactText(ff.Receiver),
					Title:             fmt.Sprintf("Outbound external call %s in %s lacks request timeout and retry/recovery handling (%s)", d6Sites[0].Name, ff.Name, ref),
					Severity:          "medium",
					EpistemicTier:     tier,
					EvidenceRefs:      []string{ref},
					RecommendedFix:    fmt.Sprintf("Configure an explicit timeout/context deadline and bounded retry/circuit-breaker handling around %s in %s.", d6Sites[0].Name, ff.Name),
					Uncertainties:     unc,
					BoundaryCrossings: bnd,
				})
			}
		}

		// Detector 7: operation_race_condition
		if len(rmwSites) > 0 && !hasLockCAS && !hasTx {
			callerSync := st.hasSynchronizedCaller(ff)
			if !callerSync {
				switch {
				case st.coverageIncomplete:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), st.incompleteCoverageReason())
				case rwFlags.hasDynamicRouting:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "dynamic_routing")
				case rwFlags.hasDI:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "dependency_injection")
				case rwFlags.hasEventDriven:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "event_driven")
				case hasAsync || hasDyn:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "async_or_dynamic_boundary")
				case hasUnresolved || hasIface || hopTruncated:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "unresolved_or_interface_call")
				case !ff.IsExported && !ff.IsHTTPHandler:
					st.abstainReason(string(types.WorkflowGapOperationRaceCondition), "unexported_without_synchronized_caller")
				default:
					ref := discFormatCitation(ff.Path, rmwSites[0].Line)
					tier := types.EpistemicStronglySupported
					if !ff.FromGoAST || len(closure) > 1 || st.staleFiles[ff.Path] {
						tier = types.EpistemicInferred
					}
					bnd, unc := collectBoundariesForClosure(ff, closure, false)
					unc = append(unc, "static RMW detection cannot see runtime row/advisory locks or external distributed mutexes")
					gid := fmt.Sprintf("wf:gap:operation_race_condition:%s:%s:%s", ff.Path, ff.Name, rmwSites[0].Target)
					addGap(types.BusinessWorkflowGap{
						ID:                gid,
						Kind:              types.WorkflowGapOperationRaceCondition,
						WorkflowID:        wfID,
						Entity:            redactText(ff.Receiver),
						Title:             fmt.Sprintf("Unguarded read-modify-write on %s in %s lacks lock, CAS version check, or transaction (%s)", rmwSites[0].Target, ff.Name, ref),
						Severity:          "high",
						EpistemicTier:     tier,
						EvidenceRefs:      []string{ref},
						RecommendedFix:    fmt.Sprintf("Protect the read-modify-write cycle on %s in %s with a mutex, optimistic expected_version CAS check, or DB transaction (FOR UPDATE).", rmwSites[0].Target, ff.Name),
						Uncertainties:     unc,
						BoundaryCrossings: bnd,
					})
				}
			}
		}
	}

	_ = sb
	_ = g
	sort.Slice(gaps, func(i, j int) bool { return gaps[i].ID < gaps[j].ID })
	return gaps
}

func isCheckoutPaymentOrderEntry(ff *wfFuncFact) bool {
	if ff == nil {
		return false
	}
	low := strings.ToLower(ff.Name + " " + ff.RoutePath)
	for _, kw := range []string{
		"checkout", "payment", "pay", "charge", "order", "transfer",
		"refund", "subscribe", "booking", "invoice", "payout", "withdraw",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return ff.IsHTTPHandler && (ff.HTTPMethod == "POST" || ff.HTTPMethod == "PUT")
}

func (st *wfWorkspaceState) hasSynchronizedCaller(target *wfFuncFact) bool {
	for _, caller := range st.funcsByKey {
		if caller.Key == target.Key {
			continue
		}
		for _, ck := range caller.LocalCallees {
			if ck == target.Key && (caller.HasLockOrCAS || caller.HasTxBoundary) {
				return true
			}
		}
	}
	return false
}

func sortedKeysFromBoolMap(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		if strings.TrimSpace(k) != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}
