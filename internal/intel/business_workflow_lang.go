package intel

import "strings"

func langLineMutatesField(lowLine, fieldTok string) bool {
	needle := "." + fieldTok
	idx := strings.Index(lowLine, needle)
	if idx < 0 {
		return false
	}
	rest := strings.TrimLeft(lowLine[idx+len(needle):], " \t")
	if rest == "" {
		return false
	}
	if strings.HasPrefix(rest, "++") || strings.HasPrefix(rest, "--") ||
		strings.HasPrefix(rest, "+=") || strings.HasPrefix(rest, "-=") ||
		strings.HasPrefix(rest, "*=") || strings.HasPrefix(rest, "/=") {
		return true
	}
	if rest[0] == '=' {
		// Reject comparison/arrow operators (==, ===, =>).
		if len(rest) >= 2 && (rest[1] == '=' || rest[1] == '>') {
			return false
		}
		return true
	}
	return false
}

func inferEntityTokenFromAssign(line string) string {
	fields := strings.Fields(strings.TrimSpace(line))
	for _, f := range fields {
		if dot := strings.IndexByte(f, '.'); dot > 0 {
			obj := strings.Trim(f[:dot], "({ ")
			if obj != "" && obj != "this" && obj != "self" {
				return strings.Title(obj)
			}
		}
	}
	return ""
}

var wfLangKeywordCalls = map[string]bool{
	"if": true, "elif": true, "else": true, "for": true, "while": true,
	"switch": true, "catch": true, "with": true, "return": true, "throw": true,
	"assert": true, "raise": true, "except": true, "await": true, "typeof": true,
	"yield": true, "async": true, "function": true, "def": true,
}

type langBranchFrame struct {
	depth       int
	isBranch    bool
	isSwitch    bool
	groupID     int
	arm         int
	nextArm     int
	inLoop      bool
	conditional bool
	startOrder  int
}

type langBranchKey struct {
	groupID int
	arm     int
}

func recordLangBranchEnd(top langBranchFrame, endOrders map[langBranchKey]int, allocOrder func() int) {
	if !top.isBranch || endOrders == nil || allocOrder == nil {
		return
	}
	k := langBranchKey{groupID: top.groupID, arm: top.arm}
	if ord := allocOrder(); ord > endOrders[k] {
		endOrders[k] = ord
	}
}

func popLangFramesAbove(stack *[]langBranchFrame, depth int, lastClosed map[int]langBranchFrame, endOrders map[langBranchKey]int, allocOrder func() int) {
	for len(*stack) > 0 && (*stack)[len(*stack)-1].depth >= depth {
		top := (*stack)[len(*stack)-1]
		*stack = (*stack)[:len(*stack)-1]
		if top.isBranch {
			lastClosed[top.depth] = top
			recordLangBranchEnd(top, endOrders, allocOrder)
		}
		for d := range lastClosed {
			if d > top.depth {
				delete(lastClosed, d)
			}
		}
	}
}

func popLangFramesAtOrAboveIndent(stack *[]langBranchFrame, indent int, lastClosed map[int]langBranchFrame, endOrders map[langBranchKey]int, allocOrder func() int) {
	for len(*stack) > 0 && (*stack)[len(*stack)-1].depth >= indent {
		top := (*stack)[len(*stack)-1]
		*stack = (*stack)[:len(*stack)-1]
		if top.isBranch {
			lastClosed[top.depth] = top
			recordLangBranchEnd(top, endOrders, allocOrder)
		}
		for d := range lastClosed {
			if d > indent {
				delete(lastClosed, d)
			}
		}
	}
}

func popSwitchCaseFrame(stack *[]langBranchFrame, depth int, endOrders map[langBranchKey]int, allocOrder func() int) {
	if len(*stack) > 0 {
		top := (*stack)[len(*stack)-1]
		if top.isBranch && top.depth == depth {
			*stack = (*stack)[:len(*stack)-1]
			recordLangBranchEnd(top, endOrders, allocOrder)
		}
	}
}

func findSwitchFrame(stack []langBranchFrame, depth int) *langBranchFrame {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].isSwitch && stack[i].depth == depth {
			return &stack[i]
		}
	}
	return nil
}

func langStackInLoop(stack []langBranchFrame) bool {
	for _, f := range stack {
		if f.inLoop {
			return true
		}
	}
	return false
}

func langBranchPathFromStack(ownerFuncKey string, stack []langBranchFrame) []wfBranchFrame {
	var bp []wfBranchFrame
	for _, f := range stack {
		if f.isBranch {
			bp = append(bp, wfBranchFrame{
				GroupID:      f.groupID,
				Arm:          f.arm,
				InLoop:       f.inLoop,
				Conditional:  f.conditional,
				OwnerFuncKey: ownerFuncKey,
				StartOrder:   f.startOrder,
			})
		}
	}
	return bp
}

func applyBranchFrameMeta(ff *wfFuncFact, ownerFuncKey string, earlyExits map[langBranchKey]bool, endOrders map[langBranchKey]int) {
	if ff == nil {
		return
	}
	patch := func(bp []wfBranchFrame) {
		for i := range bp {
			k := langBranchKey{groupID: bp[i].GroupID, arm: bp[i].Arm}
			if bp[i].OwnerFuncKey == "" {
				bp[i].OwnerFuncKey = ownerFuncKey
			}
			if earlyExits[k] {
				bp[i].ExitsEarly = true
			}
			if endOrd := endOrders[k]; endOrd > bp[i].EndOrder {
				bp[i].EndOrder = endOrd
			}
		}
	}
	for i := range ff.WriteCalls {
		patch(ff.WriteCalls[i].BranchPath)
	}
	for i := range ff.OutboundHTTPCalls {
		patch(ff.OutboundHTTPCalls[i].BranchPath)
	}
	for i := range ff.ExternalServiceCalls {
		patch(ff.ExternalServiceCalls[i].BranchPath)
	}
	for i := range ff.AsyncSites {
		patch(ff.AsyncSites[i].BranchPath)
	}
	for i := range ff.ReadCalls {
		patch(ff.ReadCalls[i].BranchPath)
	}
	for i := range ff.LocalCalleeSites {
		patch(ff.LocalCalleeSites[i].BranchPath)
	}
}
