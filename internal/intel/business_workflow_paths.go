package intel

import (
	"fmt"
	"strings"
)

func composeBranchPathsWithInv(prefix, suffix []wfBranchFrame, invID int, ownerFuncKey string) []wfBranchFrame {
	if len(prefix) == 0 && len(suffix) == 0 {
		return nil
	}
	out := make([]wfBranchFrame, 0, len(prefix)+len(suffix))
	out = append(out, prefix...)
	for _, f := range suffix {
		if f.InvocationID == 0 {
			f.InvocationID = invID
		}
		if f.OwnerFuncKey == "" {
			f.OwnerFuncKey = ownerFuncKey
		}
		out = append(out, f)
	}
	return out
}

func hasConditionalBranchFrame(bp []wfBranchFrame) bool {
	for _, f := range bp {
		if f.Conditional {
			return true
		}
	}
	return false
}

func filterUnconditionalCallSites(sites []wfCallSite) []wfCallSite {
	if len(sites) == 0 {
		return nil
	}
	out := make([]wfCallSite, 0, len(sites))
	for _, s := range sites {
		if !hasConditionalBranchFrame(s.BranchPath) {
			out = append(out, s)
		}
	}
	return out
}

func branchPathSignature(bp []wfBranchFrame) string {
	if len(bp) == 0 {
		return ""
	}
	var b strings.Builder
	for i, f := range bp {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d:%d:%t:%t:%d", f.GroupID, f.Arm, f.ExitsEarly, f.Conditional, f.InvocationID)
	}
	return b.String()
}

func areCallSitesMutuallyExclusive(a, b wfCallSite) bool {
	excl, _ := classifyCallSiteExclusivity(a, b)
	return excl
}

func classifyCallSiteExclusivity(a, b wfCallSite) (exclusive bool, unresolved bool) {
	// (a) Shared GroupID (within the same invocation) with distinct Arm (e.g. if vs else, or distinct switch cases).
	for _, fa := range a.BranchPath {
		for _, fb := range b.BranchPath {
			if fa.GroupID == fb.GroupID && fa.InvocationID == fb.InvocationID && fa.Arm != fb.Arm {
				return true, false
			}
		}
	}
	hasFrame := func(bp []wfBranchFrame, target wfBranchFrame) bool {
		for _, f := range bp {
			if f.GroupID == target.GroupID && f.InvocationID == target.InvocationID && f.Arm == target.Arm {
				return true
			}
		}
		return false
	}
	orderInOwner := func(site wfCallSite, ownerFuncKey string, invID int) (order int, sameInvocation bool) {
		if len(site.OrderStack) > 0 {
			for _, step := range site.OrderStack {
				if step.InvocationID == invID && (ownerFuncKey == "" || step.FuncKey == "" || step.FuncKey == ownerFuncKey) {
					return step.Order, true
				}
			}
			return 0, false
		}
		if invID == 0 && (ownerFuncKey == "" || site.FuncKey == "" || site.FuncKey == ownerFuncKey) {
			return site.Order, true
		}
		return 0, false
	}

	// (b) One site is inside a block that always returns (ExitsEarly) and the other site
	// is a continuation in the same invocation AFTER that block exits.
	// Writes that precede the branch or occur in a caller after a callee returns cannot be
	// prevented by the return; unresolved order triggers conservative abstention.
	sawUnresolved := false
	checkEarlyExitAgainst := func(exitBranchPath []wfBranchFrame, other wfCallSite) bool {
		for _, f := range exitBranchPath {
			if !f.ExitsEarly || hasFrame(other.BranchPath, f) {
				continue
			}
			otherOrder, sameInv := orderInOwner(other, f.OwnerFuncKey, f.InvocationID)
			if !sameInv {
				continue
			}
			if f.StartOrder <= 0 || f.EndOrder <= 0 || otherOrder <= 0 {
				sawUnresolved = true
				continue
			}
			if otherOrder > f.EndOrder {
				return true
			}
			if otherOrder >= f.StartOrder && otherOrder <= f.EndOrder {
				sawUnresolved = true
			}
		}
		return false
	}
	if checkEarlyExitAgainst(a.BranchPath, b) || checkEarlyExitAgainst(b.BranchPath, a) {
		return true, false
	}
	return false, sawUnresolved
}

func (st *wfWorkspaceState) collectExpandedWriteSites(root *wfFuncFact) (writes []wfCallSite, https []wfCallSite, hasAmbiguousFlow bool, truncated bool) {
	if root == nil {
		return nil, nil, false, false
	}
	const maxExpandedVisits = 64
	visits := 0
	nextInvID := 0
	allocInvID := func() int {
		nextInvID++
		return nextInvID
	}
	onStack := map[string]bool{root.Key: true}
	var dfs func(cur *wfFuncFact, invID int, prefix []wfBranchFrame, orderPrefix []wfOrderStep, hop int)
	dfs = func(cur *wfFuncFact, invID int, prefix []wfBranchFrame, orderPrefix []wfOrderStep, hop int) {
		visits++
		if visits > maxExpandedVisits {
			hasAmbiguousFlow = true
			truncated = true
			return
		}
		if cur.HasAmbiguousControlFlow {
			hasAmbiguousFlow = true
		}
		for _, w := range cur.WriteCalls {
			fk := w.FuncKey
			if fk == "" {
				fk = cur.Key
			}
			ordStack := make([]wfOrderStep, 0, len(orderPrefix)+1)
			ordStack = append(ordStack, orderPrefix...)
			ordStack = append(ordStack, wfOrderStep{
				FuncKey:      cur.Key,
				InvocationID: invID,
				Order:        w.Order,
			})
			writes = append(writes, wfCallSite{
				FuncKey:    fk,
				Name:       w.Name,
				Line:       w.Line,
				Order:      w.Order,
				OrderStack: ordStack,
				BranchPath: composeBranchPathsWithInv(prefix, w.BranchPath, invID, cur.Key),
			})
		}
		for _, h := range cur.OutboundHTTPCalls {
			fk := h.FuncKey
			if fk == "" {
				fk = cur.Key
			}
			ordStack := make([]wfOrderStep, 0, len(orderPrefix)+1)
			ordStack = append(ordStack, orderPrefix...)
			ordStack = append(ordStack, wfOrderStep{
				FuncKey:      cur.Key,
				InvocationID: invID,
				Order:        h.Order,
			})
			https = append(https, wfCallSite{
				FuncKey:    fk,
				Name:       h.Name,
				Line:       h.Line,
				Order:      h.Order,
				OrderStack: ordStack,
				BranchPath: composeBranchPathsWithInv(prefix, h.BranchPath, invID, cur.Key),
			})
		}
		if hop >= maxWorkflowTraversalHops {
			if len(cur.LocalCalleeSites) > 0 || len(cur.LocalCallees) > 0 {
				hasAmbiguousFlow = true
				truncated = true
			}
			return
		}
		for _, cs := range cur.LocalCalleeSites {
			if cs.ResolvedKey == "" || onStack[cs.ResolvedKey] {
				continue
			}
			callee, ok := st.funcsByKey[cs.ResolvedKey]
			if !ok {
				continue
			}
			childInvID := allocInvID()
			nextOrderPrefix := make([]wfOrderStep, 0, len(orderPrefix)+1)
			nextOrderPrefix = append(nextOrderPrefix, orderPrefix...)
			nextOrderPrefix = append(nextOrderPrefix, wfOrderStep{
				FuncKey:      cur.Key,
				InvocationID: invID,
				Order:        cs.Order,
			})
			onStack[callee.Key] = true
			dfs(callee, childInvID, composeBranchPathsWithInv(prefix, cs.BranchPath, invID, cur.Key), nextOrderPrefix, hop+1)
			delete(onStack, callee.Key)
		}
	}
	dfs(root, allocInvID(), nil, nil, 0)
	return writes, https, hasAmbiguousFlow, truncated
}

func writeSitesShareLoopBranchAmbiguity(writes, https []wfCallSite) bool {
	all := make([]wfCallSite, 0, len(writes)+len(https))
	all = append(all, writes...)
	all = append(all, https...)
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if areCallSitesMutuallyExclusive(all[i], all[j]) {
				for _, fa := range all[i].BranchPath {
					if fa.InLoop {
						return true
					}
				}
				for _, fb := range all[j].BranchPath {
					if fb.InLoop {
						return true
					}
				}
			}
		}
	}
	return false
}

func countDistinctWriteTargets(writes, https []wfCallSite) int {
	maxFeasible, _, _, _ := analyzeFeasibleWriteTargets("", writes, https)
	return maxFeasible
}

func analyzeFeasibleWriteTargets(rootKey string, writes, https []wfCallSite) (maxFeasible int, totalDistinctRaw int, firstLine int, hasUnresolvedOrder bool) {
	dedup := make([]wfCallSite, 0, len(writes)+len(https))
	seenOccurrence := map[string]bool{}
	rawTargetSet := map[string]bool{}
	targetID := func(s wfCallSite) string {
		return fmt.Sprintf("%s|%s@%d", s.FuncKey, s.Name, s.Line)
	}
	addSite := func(s wfCallSite) {
		tid := targetID(s)
		rawTargetSet[tid] = true
		occKey := tid + "#" + branchPathSignature(s.BranchPath)
		if seenOccurrence[occKey] {
			return
		}
		seenOccurrence[occKey] = true
		dedup = append(dedup, s)
	}
	for _, w := range writes {
		addSite(w)
	}
	for _, h := range https {
		addSite(h)
	}

	totalDistinctRaw = len(rawTargetSet)
	if totalDistinctRaw < 2 {
		if len(dedup) > 0 && (rootKey == "" || dedup[0].FuncKey == rootKey) {
			firstLine = dedup[0].Line
		}
		return totalDistinctRaw, totalDistinctRaw, firstLine, false
	}

	n := len(dedup)
	compat := func(i, j int) bool {
		if targetID(dedup[i]) == targetID(dedup[j]) {
			return false
		}
		excl, unres := classifyCallSiteExclusivity(dedup[i], dedup[j])
		if unres {
			hasUnresolvedOrder = true
		}
		return !excl
	}

	var best []int
	if n <= 16 {
		var cur []int
		var search func(idx int)
		search = func(idx int) {
			if len(cur) > len(best) {
				best = append([]int(nil), cur...)
			}
			if len(cur)+(n-idx) <= len(best) {
				return
			}
			for k := idx; k < n; k++ {
				ok := true
				for _, chosen := range cur {
					if !compat(chosen, k) {
						ok = false
						break
					}
				}
				if ok {
					cur = append(cur, k)
					search(k + 1)
					cur = cur[:len(cur)-1]
				}
			}
		}
		search(0)
	} else {
		// Bounded check for large functions: find any compatible pair, then greedily extend.
		for i := 0; i < n && len(best) < 2; i++ {
			for j := i + 1; j < n; j++ {
				if compat(i, j) {
					best = []int{i, j}
					for k := j + 1; k < n; k++ {
						ok := true
						for _, chosen := range best {
							if !compat(chosen, k) {
								ok = false
								break
							}
						}
						if ok {
							best = append(best, k)
						}
					}
					break
				}
			}
		}
		if len(best) == 0 && n > 0 {
			best = []int{0}
		}
	}

	maxFeasible = len(best)
	for _, idx := range best {
		s := dedup[idx]
		if rootKey == "" || s.FuncKey == rootKey {
			if firstLine == 0 || (s.Line > 0 && s.Line < firstLine) {
				firstLine = s.Line
			}
		}
	}
	return maxFeasible, totalDistinctRaw, firstLine, hasUnresolvedOrder
}
