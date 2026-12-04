package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	toolCompactionThresholdBytes = 256
	graceBatchOutputCapBytes     = 64 * 1024
	assistantCompactThreshold    = 4096
	maxToolCallsPerTurn          = 64
)

// CanonicalToolCall is the provider-agnostic representation of a model tool invocation.
type CanonicalToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ProviderNativeBlocks preserves ordered raw provider-native assistant content blocks
// (such as Anthropic signed "thinking" and "redacted_thinking" blocks) bound to the exact
// RecipientIdentity that produced them so they are replayed verbatim ONLY to that recipient.
type ProviderNativeBlocks struct {
	Recipient types.RecipientIdentity `json:"recipient"`
	Blocks    []json.RawMessage       `json:"blocks"`
}

// CanonicalMessage is CrossVerify's provider-neutral conversation IR stored across rounds.
type CanonicalMessage struct {
	Role           string                `json:"role"` // "system" | "user" | "assistant" | "tool"
	Content        string                `json:"content,omitempty"`
	ToolCalls      []CanonicalToolCall   `json:"tool_calls,omitempty"`
	ToolCallID     string                `json:"tool_call_id,omitempty"`
	ToolName       string                `json:"tool_name,omitempty"`
	CacheHint      bool                  `json:"cache_hint,omitempty"`
	NativeThinking *ProviderNativeBlocks `json:"native_thinking,omitempty"`
}

// ToolDef is the provider-agnostic JSON-Schema tool specification exposed to reviewer models.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

func trimUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func jsonStringWireLen(s string) int {
	b, _ := json.Marshal(s)
	return len(b)
}

func fitStringToWireBudget(s, suffix string, maxWire int, lineBoundary bool) string {
	if maxWire < 2 {
		return ""
	}
	if jsonStringWireLen(s) <= maxWire {
		return s
	}
	if jsonStringWireLen(suffix) > maxWire {
		lo, hi := 0, len(suffix)
		best := ""
		for lo <= hi {
			mid := (lo + hi) / 2
			cand := trimUTF8(suffix, mid)
			if jsonStringWireLen(cand) <= maxWire {
				best = cand
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		return best
	}
	lo, hi := 0, len(s)
	best := suffix
	for lo <= hi {
		mid := (lo + hi) / 2
		prefix := trimUTF8(s, mid)
		if lineBoundary && mid < len(s) {
			if nl := strings.LastIndexByte(prefix, '\n'); nl >= 0 {
				prefix = prefix[:nl]
			} else {
				prefix = ""
			}
		}
		cand := prefix + suffix
		if jsonStringWireLen(cand) <= maxWire {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}

func compactToolOutputStub(toolName, rawArgs, rawOutput string) string {
	if len(rawOutput) <= toolCompactionThresholdBytes || strings.HasPrefix(rawOutput, "[Prior round ") {
		return rawOutput
	}
	if toolName == "run_verify_command" {
		var vres sandbox.VerifyExecResult
		if json.Unmarshal([]byte(rawOutput), &vres) == nil {
			if (vres.Status == "executed" && vres.ExitCode != 0) || vres.Status == "timeout" {
				return fmt.Sprintf("[Prior round run_verify_command(id=%s) FAILED (status=%s, exit_code=%d); re-run to verify fix]", vres.CommandID, vres.Status, vres.ExitCode)
			}
			return fmt.Sprintf("[Prior round run_verify_command(id=%s) status=%s exit_code=%d compacted (%d bytes)]", vres.CommandID, vres.Status, vres.ExitCode, len(rawOutput))
		}
	}
	argsSummary := strings.Join(strings.Fields(strings.TrimSpace(rawArgs)), " ")
	if len(argsSummary) > 120 {
		argsSummary = trimUTF8(argsSummary, 120) + "..."
	}
	if toolName == "" {
		toolName = "tool"
	}
	return fmt.Sprintf("[Prior round %s(%s) output compacted (%d bytes); re-read from disk if needed]", toolName, argsSummary, len(rawOutput))
}

func collapseMarkdownSection(text, heading, replacement string) string {
	idx := strings.Index(text, heading)
	if idx < 0 {
		return text
	}
	rest := text[idx+len(heading):]
	endOffset := len(rest)
	for _, marker := range []string{"\n### ", "\n## "} {
		if pos := strings.Index(rest, marker); pos >= 0 && pos < endOffset {
			endOffset = pos
		}
	}
	return text[:idx] + heading + "\n" + replacement + rest[endOffset:]
}

func compactPriorUserPrompt(text string) string {
	if len(text) <= 1024 {
		return text
	}
	out := collapseMarkdownSection(text, "### Prior Findings Ledger", "[Superseded prior findings ledger omitted; see latest ledger in current round]")
	out = collapseMarkdownSection(out, "#### Current Inline Text", "[Superseded inline artifact text omitted; see latest revision]")
	if idx := strings.Index(out, "### Author Response / Rebuttal"); idx >= 0 {
		rest := out[idx+len("### Author Response / Rebuttal"):]
		endOffset := len(rest)
		for _, marker := range []string{"\n### ", "\n## "} {
			if pos := strings.Index(rest, marker); pos >= 0 && pos < endOffset {
				endOffset = pos
			}
		}
		if endOffset > 2048 {
			out = out[:idx] + "### Author Response / Rebuttal\n" + trimUTF8(strings.TrimSpace(rest[:endOffset]), 1024) + "\n...[prior author response truncated]" + rest[endOffset:]
		}
	}
	return out
}

func compactPriorAssistantText(text string) string {
	if len(text) <= assistantCompactThreshold || strings.HasPrefix(text, "[Prior round verdict compacted") {
		return text
	}
	if parsed, err := prompts.ParseRoundResult(text); err == nil {
		type miniFinding struct {
			ID       string              `json:"id"`
			Status   types.FindingStatus `json:"status"`
			Severity types.Severity      `json:"severity"`
			Location string              `json:"location"`
		}
		minis := make([]miniFinding, 0, len(parsed.Findings))
		for _, f := range parsed.Findings {
			minis = append(minis, miniFinding{ID: f.ID, Status: f.Status, Severity: f.Severity, Location: f.Location})
		}
		summaryObj := map[string]any{
			"verdict":  parsed.Verdict,
			"summary":  parsed.Summary,
			"findings": minis,
		}
		b, _ := json.Marshal(summaryObj)
		return fmt.Sprintf("[Prior round verdict compacted (%d bytes -> %d bytes)] %s", len(text), len(b), string(b))
	}
	return trimUTF8(text, 2048) + fmt.Sprintf("\n...[prior assistant text compacted from %d bytes]", len(text))
}

func isValidAnthropicThinkingBlockMap(block map[string]any) bool {
	if block == nil {
		return false
	}
	bt, _ := block["type"].(string)
	switch bt {
	case "thinking":
		if _, ok := block["thinking"].(string); !ok {
			return false
		}
		sig, ok := block["signature"].(string)
		return ok && strings.TrimSpace(sig) != ""
	case "redacted_thinking":
		data, ok := block["data"].(string)
		return ok && strings.TrimSpace(data) != ""
	default:
		return false
	}
}

func isValidAnthropicThinkingBlock(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var block map[string]any
	if err := json.Unmarshal(raw, &block); err != nil {
		return false
	}
	return isValidAnthropicThinkingBlockMap(block)
}

func cloneProviderNativeBlocks(nb *ProviderNativeBlocks) *ProviderNativeBlocks {
	if nb == nil {
		return nil
	}
	cp := &ProviderNativeBlocks{
		Recipient: nb.Recipient,
	}
	if len(nb.Blocks) > 0 {
		cp.Blocks = make([]json.RawMessage, len(nb.Blocks))
		for i, blk := range nb.Blocks {
			if len(blk) > 0 {
				raw := make(json.RawMessage, len(blk))
				copy(raw, blk)
				cp.Blocks[i] = raw
			}
		}
	}
	return cp
}

func filterNativeThinkingForRecipient(msgs []CanonicalMessage, recipient types.RecipientIdentity) []CanonicalMessage {
	for i := range msgs {
		if msgs[i].NativeThinking == nil {
			continue
		}
		if !recipient.IsComplete() || !msgs[i].NativeThinking.Recipient.Equals(recipient) {
			msgs[i].NativeThinking = nil
		}
	}
	return msgs
}

func cloneCanonicalMessages(msgs []CanonicalMessage) []CanonicalMessage {
	if msgs == nil {
		return nil
	}
	out := make([]CanonicalMessage, len(msgs))
	for i, m := range msgs {
		cp := m
		if len(m.ToolCalls) > 0 {
			cp.ToolCalls = make([]CanonicalToolCall, len(m.ToolCalls))
			copy(cp.ToolCalls, m.ToolCalls)
		}
		if m.NativeThinking != nil {
			cp.NativeThinking = cloneProviderNativeBlocks(m.NativeThinking)
		}
		out[i] = cp
	}
	return out
}

// ValidateCanonicalTranscript verifies role ordering and strict tool_call/tool_result pairing.
func ValidateCanonicalTranscript(msgs []CanonicalMessage) bool {
	if len(msgs) == 0 {
		return false
	}
	pendingTools := map[string]bool{}
	firstNonSystemIdx := 0
	if msgs[0].Role == "system" {
		firstNonSystemIdx = 1
	}
	if firstNonSystemIdx >= len(msgs) || msgs[firstNonSystemIdx].Role != "user" {
		return false
	}

	for i, m := range msgs {
		switch m.Role {
		case "system":
			if len(pendingTools) > 0 || i > 0 || len(m.ToolCalls) > 0 || m.ToolCallID != "" || m.ToolName != "" || m.NativeThinking != nil {
				return false
			}
		case "user":
			if len(pendingTools) > 0 || len(m.ToolCalls) > 0 || m.ToolCallID != "" || m.ToolName != "" || m.NativeThinking != nil {
				return false
			}
		case "assistant":
			if len(pendingTools) > 0 || m.ToolCallID != "" || m.ToolName != "" {
				return false
			}
			if m.NativeThinking != nil {
				if !m.NativeThinking.Recipient.IsComplete() || len(m.NativeThinking.Blocks) == 0 {
					return false
				}
				for _, blk := range m.NativeThinking.Blocks {
					if !isValidAnthropicThinkingBlock(blk) {
						return false
					}
				}
			}
			for _, tc := range m.ToolCalls {
				if strings.TrimSpace(tc.ID) == "" || pendingTools[tc.ID] {
					return false
				}
				pendingTools[tc.ID] = true
			}
		case "tool":
			if len(m.ToolCalls) > 0 || strings.TrimSpace(m.ToolCallID) == "" || !pendingTools[m.ToolCallID] || m.NativeThinking != nil {
				return false
			}
			delete(pendingTools, m.ToolCallID)
		default:
			return false
		}
	}
	return len(pendingTools) == 0
}

// CompactCanonicalMessages compacts prior-round messages cleanly across all providers while
// preserving system, initial user prompt, recent tool pairs, and strict tool_call/tool_result pairing.
// The returned bool reports whether any compaction or truncation was applied.
func CompactCanonicalMessages(msgs []CanonicalMessage, softCapBytes, hardCapBytes int) ([]CanonicalMessage, bool) {
	if len(msgs) == 0 {
		return nil, false
	}
	out := cloneCanonicalMessages(msgs)
	compacted := false

	firstUserIdx := 0
	if out[0].Role == "system" {
		firstUserIdx = 1
	}
	callsByID := map[string]CanonicalToolCall{}

	for i := range out {
		switch out[i].Role {
		case "assistant":
			for _, tc := range out[i].ToolCalls {
				callsByID[tc.ID] = tc
			}
			if len(out[i].Content) > assistantCompactThreshold {
				next := compactPriorAssistantText(out[i].Content)
				if next != out[i].Content {
					out[i].Content = next
					compacted = true
				}
			}
		case "tool":
			meta := callsByID[out[i].ToolCallID]
			if meta.Name == "" {
				meta.Name = out[i].ToolName
			}
			next := compactToolOutputStub(meta.Name, meta.Arguments, out[i].Content)
			if next != out[i].Content {
				out[i].Content = next
				compacted = true
			}
		case "user":
			if i > firstUserIdx {
				next := compactPriorUserPrompt(out[i].Content)
				if next != out[i].Content {
					out[i].Content = next
					compacted = true
				}
			}
		}
	}

	targetCap := softCapBytes
	if targetCap <= 0 || (hardCapBytes > 0 && hardCapBytes < targetCap) {
		targetCap = hardCapBytes
	}
	if targetCap <= 0 {
		return out, compacted
	}

	marshaledLen := func() int {
		b, _ := json.Marshal(out)
		return len(b)
	}

	baseKeep := firstUserIdx + 1
	if baseKeep > len(out) {
		baseKeep = len(out)
	}

	// Drop oldest complete middle turn groups keeping [system?, initial_user] + latest turns
	// and never splitting an assistant(tool_calls) message from its matching tool results.
	for len(out) > baseKeep+2 && marshaledLen() > targetCap {
		dropEnd := baseKeep + 1
		if out[baseKeep].Role == "assistant" && len(out[baseKeep].ToolCalls) > 0 {
			for dropEnd < len(out) && out[dropEnd].Role == "tool" {
				dropEnd++
			}
		}
		if dropEnd >= len(out) {
			break
		}
		out = append(out[:baseKeep], out[dropEnd:]...)
		compacted = true
	}

	// If still over targetCap, compact oversized tool call arguments.
	if marshaledLen() > targetCap {
		for i := range out {
			for j := range out[i].ToolCalls {
				if len(out[i].ToolCalls[j].Arguments) > 256 {
					out[i].ToolCalls[j].Arguments = `{"_compacted":true}`
					compacted = true
				}
			}
		}
	}

	// Trim oversized non-system message bodies down to 1024 bytes, then 256 bytes if needed.
	for _, limit := range []int{1024, 256} {
		if marshaledLen() <= targetCap {
			break
		}
		for i := len(out) - 1; i >= 0; i-- {
			if out[i].Role == "system" {
				continue
			}
			if len(out[i].Content) > limit {
				if limit == 1024 {
					next := compactPriorAssistantText(out[i].Content)
					if len(next) <= limit {
						out[i].Content = next
						compacted = true
						if marshaledLen() <= targetCap {
							break
						}
						continue
					}
				}
				out[i].Content = trimUTF8(out[i].Content, limit) + "...[compacted to fit soft_context_bytes]"
				compacted = true
				if marshaledLen() <= targetCap {
					break
				}
			}
		}
	}

	// Warm resume always refreshes leading system prompt, so compacting an oversized saved
	// system prompt loses zero runtime fidelity while bounding persisted transcript size.
	if marshaledLen() > targetCap && len(out) > 0 && out[0].Role == "system" && len(out[0].Content) > 256 {
		out[0].Content = trimUTF8(out[0].Content, 256) + "...[system compacted; refreshed on resume]"
		compacted = true
	}

	return out, compacted
}

// ScrubCanonicalMessages runs sandbox.RedactSecrets on outbound user, tool, and assistant
// payloads so raw secrets never cross provider HTTP boundaries or persist in transcripts.
func ScrubCanonicalMessages(msgs []CanonicalMessage) []CanonicalMessage {
	if msgs == nil {
		return nil
	}
	out := cloneCanonicalMessages(msgs)
	for i := range out {
		if out[i].Content != "" {
			red, _ := sandbox.RedactSecrets(out[i].Content)
			out[i].Content = red
		}
		for j := range out[i].ToolCalls {
			if out[i].ToolCalls[j].Arguments != "" {
				red, _ := sandbox.RedactSecrets(out[i].ToolCalls[j].Arguments)
				out[i].ToolCalls[j].Arguments = red
			}
		}
	}
	return out
}

// MarshalCanonicalTranscript encodes msgs deterministically and returns the JSON bytes
// paired with their lowercase SHA-256 hex digest.
func MarshalCanonicalTranscript(msgs []CanonicalMessage) ([]byte, string, error) {
	b, err := json.Marshal(msgs)
	if err != nil {
		return nil, "", err
	}
	return b, types.SHA256Hex(b), nil
}
