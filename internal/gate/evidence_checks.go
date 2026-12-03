package gate

import (
	"path/filepath"
	"slices"
	"strings"

	"crossverify/internal/types"
)

func hasValidHostCommandRecord(hco types.HostCommandOutput) bool {
	if normalizeCmd(hco.Command) != "" {
		return true
	}
	return len(hco.Argv) > 0 && strings.TrimSpace(hco.Argv[0]) != ""
}

// normalizeCmd collapses whitespace outside double quotes while preserving
// exact whitespace inside double-quoted arguments.
func normalizeCmd(cmd string) string {
	s := strings.TrimSpace(cmd)
	var b strings.Builder
	inDouble := false
	pendingSpace := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if ch == '"' {
				inDouble = false
			}
			b.WriteByte(ch)
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if b.Len() > 0 {
				pendingSpace = true
			}
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		if ch == '"' {
			inDouble = true
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// SplitCommandArgsStrict splits a literal shell-free command string into argv tokens ONLY when
// the command has balanced, whitespace-delimited double quotes (no doubled/adjacent quotes such as
// PowerShell "" escapes or mid-token quotes) and contains zero shell metacharacters, single-quote
// ambiguity (which differs between cmd.exe and POSIX/PowerShell), or variable/escape expansions.
// Callers needing shell syntax or special characters should pass structured HostCommandOutput.Argv.
func SplitCommandArgsStrict(cmd string) ([]string, bool) {
	if strings.TrimSpace(cmd) == "" {
		return nil, false
	}
	var args []string
	var cur strings.Builder
	inDouble := false
	hasToken := false
	justClosedQuote := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		// Reject shell metacharacters, expansions, escapes, control chars, and single quotes
		// anywhere so host-shell execution cannot diverge from inferred argv.
		switch ch {
		case '\'', '$', '`', '%', '\\', ';', '|', '&', '<', '>', '(', ')', '{', '}', '*', '?', '[', ']', '~', '^', '!', '#', '\n', '\r', 0:
			return nil, false
		}
		if inDouble {
			if ch == '"' {
				// Reject empty "" or doubled "" (PowerShell escaped quote ambiguity).
				if cur.Len() == 0 {
					return nil, false
				}
				inDouble = false
				justClosedQuote = true
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if justClosedQuote {
			if ch != ' ' && ch != '\t' {
				// Reject adjacent quotes or mid-token quoted concatenation (e.g. "a""b" or "a"b).
				return nil, false
			}
			justClosedQuote = false
		}
		switch ch {
		case ' ', '\t':
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		case '"':
			if hasToken {
				// Reject quote starting mid-token (e.g. -run="foo" or a"b").
				return nil, false
			}
			inDouble = true
			hasToken = true
		default:
			cur.WriteByte(ch)
			hasToken = true
		}
	}
	if inDouble {
		// Unmatched double quote cannot establish an unambiguous argv.
		return nil, false
	}
	if hasToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, false
	}
	return args, true
}

// SplitCommandArgs returns unambiguous argv tokens for literal commands, or nil if the command
// contains unmatched quotes, single quotes, or shell metacharacters/expansions.
func SplitCommandArgs(cmd string) []string {
	args, ok := SplitCommandArgsStrict(cmd)
	if !ok {
		return nil
	}
	return args
}

// HostCommandMatchesArgv checks whether a host command output proves execution of exact targetArgv.
// Prefers structured HostCommandOutput.Argv when supplied; falls back to SplitCommandArgsStrict
// ONLY when the command string is shell-unambiguous.
func HostCommandMatchesArgv(hco types.HostCommandOutput, targetArgv []string) bool {
	if len(targetArgv) == 0 {
		return false
	}
	if len(hco.Argv) > 0 {
		return slices.Equal(hco.Argv, targetArgv)
	}
	parsed, ok := SplitCommandArgsStrict(hco.Command)
	return ok && slices.Equal(parsed, targetArgv)
}

func isDocFileExt(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".md", ".txt", ".rst", ".adoc":
		return true
	default:
		return false
	}
}

func arePathsDocsOnly(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		if !isDocFileExt(p) {
			return false
		}
	}
	return true
}

func isDocsOnlyEvidenceWithFacts(evs []types.FileEvidence, facts PathFactsView, nonDocModePaths []string) bool {
	if len(evs) == 0 {
		return false
	}
	nonDocSet := make(map[string]bool, len(nonDocModePaths))
	for _, p := range nonDocModePaths {
		if p != "" {
			nonDocSet[filepath.ToSlash(p)] = true
		}
	}
	for _, ev := range evs {
		if !isDocFileExt(ev.Path) {
			return false
		}
		if nonDocSet[ev.Path] {
			return false
		}
		if !ev.IsDeletion && facts != nil && !facts.IsRegularNonExecDoc(ev.Path) {
			return false
		}
	}
	return true
}
