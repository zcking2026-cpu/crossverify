package hook

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
)

type ShellDialect string

const (
	DialectAuto       ShellDialect = "auto"
	DialectPOSIX      ShellDialect = "posix"
	DialectPowerShell ShellDialect = "powershell"
	DialectCmd        ShellDialect = "cmd"
)

type ParseContext struct {
	BaseDir     string
	HostDialect ShellDialect
}

type ParseStatus string

const (
	ParseOKNonGated  ParseStatus = "ok_non_gated"
	ParseOKGated     ParseStatus = "ok_gated"
	ParseUnsupported ParseStatus = "unsupported"
)

type DenialCode string

const (
	DenialNone                   DenialCode = ""
	DenialSelfApprovalForbidden  DenialCode = "SELF_APPROVAL_FORBIDDEN"
	DenialUnsupportedSyntax      DenialCode = "UNSUPPORTED_SYNTAX"
	DenialSyntaxUnclosedQuote    DenialCode = "SYNTAX_UNCLOSED_QUOTE"
	DenialSyntaxWrapperDepth     DenialCode = "SYNTAX_WRAPPER_DEPTH"
	DenialSyntaxOpaqueExec       DenialCode = "SYNTAX_OPAQUE_EXEC"
	DenialSyntaxDynamicExec      DenialCode = "SYNTAX_DYNAMIC_EXEC"
	DenialSyntaxDynamicGitSubcmd DenialCode = "SYNTAX_DYNAMIC_GIT_SUBCMD"
	DenialSyntaxDynamicAlias     DenialCode = "SYNTAX_DYNAMIC_ALIAS"
	DenialSyntaxPipeToShell      DenialCode = "SYNTAX_PIPE_TO_SHELL"
	DenialSyntaxDialectAmbiguity DenialCode = "SYNTAX_DIALECT_AMBIGUITY"
	DenialChainedMutation        DenialCode = "CHAINED_MUTATION"

	// PreToolUse payload validation denial codes
	DenialPayloadUnreadable DenialCode = "PAYLOAD_UNREADABLE"
	DenialPayloadTruncated  DenialCode = "PAYLOAD_TRUNCATED"
	DenialMalformedPayload  DenialCode = "MALFORMED_PAYLOAD"

	// Authorization / verification denial codes (Authorizer)
	DenialUnsupportedAction      DenialCode = "UNSUPPORTED_ACTION"
	DenialGitTargetError         DenialCode = "GIT_TARGET_ERROR"
	DenialNoValidPass            DenialCode = "NO_VALID_PASS"
	DenialGitUnavailablePass     DenialCode = "GIT_UNAVAILABLE_PASS"
	DenialPartialCommit          DenialCode = "PARTIAL_COMMIT"
	DenialIndexWorktreeDiverged  DenialCode = "INDEX_WORKTREE_DIVERGED"
	DenialSnapshotMismatch       DenialCode = "SNAPSHOT_MISMATCH"
	DenialFileDeleted            DenialCode = "FILE_DELETED"
	DenialRenameUnreviewed       DenialCode = "RENAME_UNREVIEWED"
	DenialReviewedChangeUnstaged DenialCode = "REVIEWED_CHANGE_UNSTAGED"
	DenialReviewedChangeDropped  DenialCode = "REVIEWED_CHANGE_DROPPED"
	DenialRefUnresolvable        DenialCode = "REF_UNRESOLVABLE"
	DenialRefMismatch            DenialCode = "REF_MISMATCH"
	DenialOverrideInvalid        DenialCode = "OVERRIDE_INVALID"
	DenialOverrideExpired        DenialCode = "OVERRIDE_EXPIRED"
	DenialOverrideRevoked        DenialCode = "OVERRIDE_REVOKED"
	DenialOverrideActionMismatch DenialCode = "OVERRIDE_ACTION_MISMATCH"
	DenialOverrideRepoMismatch   DenialCode = "OVERRIDE_REPO_MISMATCH"
	DenialOverrideSnapshotStale  DenialCode = "OVERRIDE_SNAPSHOT_STALE"
)

type ParseResult struct {
	Status          ParseStatus
	Dialect         ShellDialect
	ForbiddenCmd    string
	Targets         []commitTarget
	UnsupportedCode DenialCode
	UnsupportedErr  string
}

const maxWrapperDepth = 6

type pushTargetSpec struct {
	remote     string
	sourceRefs []string
	hasAll     bool
	hasTags    bool
	hasMirror  bool
	hasDelete  bool
	followTags int // 0 = unset, 1 = --follow-tags, -1 = --no-follow-tags
	deleteOnly bool
	implicit   bool
	invalidErr string
}

type commitTarget struct {
	action              string // "commit" | "push" | "merge"
	workDir             string
	gitCSteps           []string
	gitDir              string
	workTree            string
	indexFile           string
	branchHint          string // set if an earlier segment in the same repo checked out a branch
	branchHintCreated   bool   // true when created via -b/-B/-c/-C
	branchHintDetached  bool   // true when an earlier segment detached HEAD via --detach / switch -d
	mutatedBeforePush   bool   // true when an earlier ref-mutating command touched the repo before push
	partialPathspecs    bool
	overrideToken       string // CROSSVERIFY_OVERRIDE_TOKEN scoped to this specific command segment
	targetRefs          []string
	pushSpec            pushTargetSpec
	pushDeleteOnly      bool              // F-001: true when push only deletes remote refs (no commit pushed)
	configOverrides     []string          // -c / --config-env overrides passed to git
	configEnvOverrides  map[string]string // shell-local GIT_CONFIG* overrides
	configEnvUnset      map[string]bool   // shell-local GIT_CONFIG* unsets
	configEnvIgnoreProc bool              // env -i cleared inherited GIT_CONFIG* vars
	configEnvErr        string
}

type branchHintState struct {
	branch           string
	created          bool
	detached         bool
	requiresAndChain bool
}

type trackedEnvValue struct {
	val     string
	set     bool // false means explicitly unset
	dynamic bool // true means value came from shell expansion
}

type shellEnvUpdate struct {
	name            string // env var name (prefix stripped)
	val             string
	set             bool
	dynamic         bool
	dynamicUnknown  bool
	caseInsensitive bool
}

type shellSegment struct {
	text    string
	prevSep string // separator immediately preceding this segment ("", "&&", "||", ";", "|", "&")
	nextSep string // separator immediately following this segment ("", "&&", "||", ";", "|", "&")
}

type cmdSubst struct {
	body       string
	isBacktick bool
}

type shellToken struct {
	val           string
	raw           string
	quoted        bool
	hasExpand     bool
	hasPctExpand  bool
	hasCmdSub     bool
	cmdSubs       []cmdSubst
	isBlock       bool
	isParenExpr   bool
	hasInputRedir bool
	commaElems    []shellToken
}

func (t shellToken) leadQuoted() bool {
	if t.raw != "" {
		return t.raw[0] == '"' || t.raw[0] == '\''
	}
	return t.quoted
}

// exeBaseName extracts the lowercased executable base name across BOTH '/' and '\'
// separators regardless of runtime.GOOS.
func exeBaseName(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	if s == "" {
		return ""
	}
	if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(s)
}

func isIdentStartByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func isIdentContByte(ch byte) bool {
	return isIdentStartByte(ch) || (ch >= '0' && ch <= '9')
}

func isDollarVarStart(s string, i int) bool {
	if i+1 >= len(s) {
		return false
	}
	nxt := s[i+1]
	return isIdentStartByte(nxt) || nxt == '{' || (nxt >= '0' && nxt <= '9') || nxt == '@' || nxt == '*' || nxt == '?' || nxt == '$'
}

func isWindowsDriveAbs(p string) bool {
	if len(p) < 3 {
		return false
	}
	c := p[0]
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return isAlpha && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func hasPercentVarPattern(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '~' {
			return true
		}
		if i+2 < len(s) && isIdentStartByte(s[i+1]) {
			j := i + 2
			for j < len(s) && isIdentContByte(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '%' {
				return true
			}
		}
	}
	return false
}

func hasBangVarPattern(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '!' {
			continue
		}
		if i+2 < len(s) && isIdentStartByte(s[i+1]) {
			j := i + 2
			for j < len(s) && isIdentContByte(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '!' {
				return true
			}
		}
	}
	return false
}

func consumeBalancedParen(s string, openIdx int, dialect ShellDialect) (closeIdx int, code DenialCode, errMsg string) {
	depth := 1
	var quote byte
	for i := openIdx + 1; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			// quote == '"'
			if dialect == DialectPOSIX {
				if ch == '\\' && i+1 < len(s) {
					nxt := s[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
						i++
						continue
					}
				}
				if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(s, i+1, dialect)
					if c != DenialNone {
						return 0, c, msg
					}
					i = endIdx
					continue
				}
				if ch == '`' {
					endIdx, c, msg := consumeBalancedBacktick(s, i)
					if c != DenialNone {
						return 0, c, msg
					}
					i = endIdx
					continue
				}
			} else if dialect == DialectPowerShell {
				if ch == '`' && i+1 < len(s) {
					i++
					continue
				}
				if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
					i++
					continue
				}
				if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(s, i+1, dialect)
					if c != DenialNone {
						return 0, c, msg
					}
					i = endIdx
					continue
				}
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}

		if dialect == DialectPOSIX && ch == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(s) {
			i++
			continue
		}
		if ch == '#' && (i == openIdx+1 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n' || s[i-1] == '\r' || s[i-1] == ';' || s[i-1] == '(' || s[i-1] == '{') {
			for i+1 < len(s) && s[i+1] != '\n' && s[i+1] != '\r' {
				i++
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if dialect == DialectPOSIX && ch == '`' {
			endIdx, c, msg := consumeBalancedBacktick(s, i)
			if c != DenialNone {
				return 0, c, msg
			}
			i = endIdx
			continue
		}
		if ch == '(' {
			depth++
			continue
		}
		if ch == ')' {
			depth--
			if depth == 0 {
				return i, DenialNone, ""
			}
		}
	}
	if quote != 0 {
		return 0, DenialSyntaxUnclosedQuote, "unclosed quote inside subexpression"
	}
	return 0, DenialSyntaxUnclosedQuote, "unclosed '(' or '$(...)' subexpression"
}

func consumeBalancedBacktick(s string, openIdx int) (closeIdx int, code DenialCode, errMsg string) {
	var quote byte
	for i := openIdx + 1; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '`' {
			return i, DenialNone, ""
		}
	}
	return 0, DenialSyntaxUnclosedQuote, "unclosed backtick command substitution"
}

func unescapePOSIXBacktickBody(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			nxt := raw[i+1]
			if nxt == '`' || nxt == '\\' || nxt == '$' {
				b.WriteByte(nxt)
				i++
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

func consumeBalancedBrace(s string, openIdx int, dialect ShellDialect) (closeIdx int, code DenialCode, errMsg string) {
	depth := 1
	var quote byte
	for i := openIdx + 1; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if dialect == DialectPowerShell {
				if ch == '`' && i+1 < len(s) {
					i++
					continue
				}
				if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
					i++
					continue
				}
				if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(s, i+1, dialect)
					if c != DenialNone {
						return 0, c, msg
					}
					i = endIdx
					continue
				}
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(s) {
			i++
			continue
		}
		if ch == '#' && (i == openIdx+1 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n' || s[i-1] == '\r' || s[i-1] == ';' || s[i-1] == '{') {
			for i+1 < len(s) && s[i+1] != '\n' && s[i+1] != '\r' {
				i++
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
			endIdx, c, msg := consumeBalancedParen(s, i+1, dialect)
			if c != DenialNone {
				return 0, c, msg
			}
			i = endIdx
			continue
		}
		if ch == '{' {
			depth++
			continue
		}
		if ch == '}' {
			depth--
			if depth == 0 {
				return i, DenialNone, ""
			}
		}
	}
	if quote != 0 {
		return 0, DenialSyntaxUnclosedQuote, "unclosed quote inside PowerShell scriptblock"
	}
	return 0, DenialSyntaxUnclosedQuote, "unclosed '{' scriptblock"
}

func splitSegmentsForDialect(cmdLine string, dialect ShellDialect) ([]shellSegment, DenialCode, string) {
	return splitSegmentsForDialectWithCompat(cmdLine, dialect, false)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func matchLineCont(s string, escIdx int) int {
	if escIdx+1 >= len(s) {
		return 0
	}
	if s[escIdx+1] == '\n' {
		return 2
	}
	if s[escIdx+1] == '\r' && escIdx+2 < len(s) && s[escIdx+2] == '\n' {
		return 3
	}
	return 0
}

func splitSegmentsForDialectWithCompat(cmdLine string, dialect ShellDialect, autoCompat bool) ([]shellSegment, DenialCode, string) {
	if dialect == DialectCmd {
		return splitCmdSegmentsChecked(cmdLine)
	}
	if dialect != DialectPowerShell {
		dialect = DialectPOSIX
	}
	var segs []shellSegment
	var cur strings.Builder
	var quote byte
	prevSep := ""
	flush := func(nextSep string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, shellSegment{text: s, prevSep: prevSep, nextSep: nextSep})
		}
		cur.Reset()
		prevSep = nextSep
	}
	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(cmdLine) && cmdLine[i+1] == '\'' {
					cur.WriteString("''")
					i++
					continue
				}
				cur.WriteByte(ch)
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			// quote == '"'
			if dialect == DialectPOSIX {
				if ch == '\\' && i+1 < len(cmdLine) {
					if step := matchLineCont(cmdLine, i); step > 0 {
						i += step - 1
						continue
					}
					nxt := cmdLine[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
						cur.WriteByte(ch)
						cur.WriteByte(nxt)
						i++
						continue
					}
				}
				if ch == '$' && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.WriteString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '`' {
					endIdx, c, msg := consumeBalancedBacktick(cmdLine, i)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.WriteString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
			} else { // DialectPowerShell
				if ch == '`' && i+1 < len(cmdLine) {
					cur.WriteByte(ch)
					cur.WriteByte(cmdLine[i+1])
					i++
					continue
				}
				if ch == '"' && i+1 < len(cmdLine) && cmdLine[i+1] == '"' {
					cur.WriteString(`""`)
					i++
					continue
				}
				if ch == '$' && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.WriteString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			cur.WriteByte(ch)
			if ch == '"' {
				quote = 0
			}
			continue
		}

		// Unquoted
		if dialect == DialectPOSIX && ch == '\\' && i+1 < len(cmdLine) {
			if step := matchLineCont(cmdLine, i); step > 0 {
				i += step - 1
				continue
			}
			cur.WriteByte(ch)
			cur.WriteByte(cmdLine[i+1])
			i++
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(cmdLine) {
			if step := matchLineCont(cmdLine, i); step > 0 {
				i += step - 1
				continue
			}
			cur.WriteByte(ch)
			cur.WriteByte(cmdLine[i+1])
			i++
			continue
		}
		if ch == '#' {
			atWordStart := i == 0
			if !atWordStart {
				prev := cmdLine[i-1]
				atWordStart = prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r' ||
					prev == ';' || prev == '&' || prev == '|' || prev == '(' || prev == '{'
			}
			if atWordStart {
				for i+1 < len(cmdLine) && cmdLine[i+1] != '\n' && cmdLine[i+1] != '\r' {
					i++
				}
				continue
			}
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if (ch == '$' || ((dialect == DialectPowerShell || autoCompat) && ch == '@')) && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
			endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			cur.WriteString(cmdLine[i : endIdx+1])
			i = endIdx
			continue
		}
		if dialect == DialectPOSIX && ch == '`' {
			endIdx, c, msg := consumeBalancedBacktick(cmdLine, i)
			if c != DenialNone {
				return nil, c, msg
			}
			cur.WriteString(cmdLine[i : endIdx+1])
			i = endIdx
			continue
		}
		trimmedCurPre := strings.TrimSpace(cur.String())
		isPSBraceCall := dialect == DialectPowerShell || (autoCompat && (trimmedCurPre == "&" || trimmedCurPre == "." ||
			(strings.HasPrefix(trimmedCurPre, "$") && (strings.HasSuffix(trimmedCurPre, "=&") || strings.HasSuffix(trimmedCurPre, "= &") || strings.HasSuffix(trimmedCurPre, "=.") || strings.HasSuffix(trimmedCurPre, "= .")))))
		if isPSBraceCall && ch == '{' {
			// Skip PowerShell ${...} variable braces here; only scriptblock '{' needs brace balancing.
			if i == 0 || cmdLine[i-1] != '$' {
				endIdx, c, msg := consumeBalancedBrace(cmdLine, i, DialectPowerShell)
				if c != DenialNone {
					return nil, c, msg
				}
				cur.WriteString(cmdLine[i : endIdx+1])
				i = endIdx
				continue
			}
		}
		if ch == '\n' || ch == '\r' || ch == ';' {
			flush(";")
			continue
		}
		if ch == '&' {
			if i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
				flush("&&")
				i++
				continue
			}
			prevIsRedir := i > 0 && (cmdLine[i-1] == '>' || cmdLine[i-1] == '<')
			nextIsRedir := i+1 < len(cmdLine) && cmdLine[i+1] == '>'
			trimmedCur := strings.TrimSpace(cur.String())
			isPSCallContext := (dialect == DialectPowerShell && (strings.HasSuffix(trimmedCur, "=") ||
				strings.HasSuffix(trimmedCur, "(") ||
				strings.HasSuffix(trimmedCur, "{") ||
				strings.HasSuffix(trimmedCur, ","))) ||
				(autoCompat && strings.HasPrefix(trimmedCur, "$") && strings.HasSuffix(trimmedCur, "="))
			if !prevIsRedir && !nextIsRedir && !isPSCallContext && strings.TrimSpace(strings.TrimLeft(cur.String(), "(")) != "" {
				flush("&")
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '|' {
			if i+1 < len(cmdLine) && cmdLine[i+1] == '|' {
				flush("||")
				i++
			} else {
				flush("|")
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if quote != 0 {
		return nil, DenialSyntaxUnclosedQuote, fmt.Sprintf("unclosed %c quote in command", quote)
	}
	flush("")
	return segs, DenialNone, ""
}

func splitCmdSegmentsChecked(cmdLine string) ([]shellSegment, DenialCode, string) {
	var segs []shellSegment
	var cur strings.Builder
	inQuotes := false
	prevRedir := false
	prevSep := ""
	flush := func(nextSep string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, shellSegment{text: s, prevSep: prevSep, nextSep: nextSep})
		}
		cur.Reset()
		prevRedir = false
		prevSep = nextSep
	}
	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if inQuotes {
			cur.WriteByte(ch)
			if ch == '"' {
				inQuotes = false
			}
			prevRedir = false
			continue
		}
		if ch == '"' {
			inQuotes = true
			prevRedir = false
			cur.WriteByte(ch)
			continue
		}
		if ch == '^' {
			if step := matchLineCont(cmdLine, i); step > 0 {
				prevRedir = false
				i += step - 1
				continue
			}
			if i+1 < len(cmdLine) {
				cur.WriteByte(ch)
				cur.WriteByte(cmdLine[i+1])
				i++
			}
			prevRedir = false
			continue
		}
		if ch == '\n' || ch == '\r' {
			flush(";")
			continue
		}
		if ch == '|' {
			if i+1 < len(cmdLine) && cmdLine[i+1] == '|' {
				flush("||")
				i++
			} else {
				flush("|")
			}
			continue
		}
		if ch == '&' {
			if prevRedir {
				cur.WriteByte(ch)
				prevRedir = false
				continue
			}
			if i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
				flush("&&")
				i++
			} else {
				flush("&")
			}
			continue
		}
		prevRedir = ch == '>' || ch == '<'
		cur.WriteByte(ch)
	}
	if inQuotes {
		return nil, DenialSyntaxUnclosedQuote, "unclosed double quote in cmd command"
	}
	flush("")
	return segs, DenialNone, ""
}

func splitShellSegmentsWithOp(cmdLine string) []shellSegment {
	segs, _, _ := splitSegmentsForDialect(cmdLine, DialectPOSIX)
	return segs
}

// splitShellSegments splits a shell command line on ;, &&, ||, |, and newlines
// ONLY outside single/double quotes.
func splitShellSegments(cmdLine string) []string {
	segs := splitShellSegmentsWithOp(cmdLine)
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = s.text
	}
	return out
}

func splitCmdSegmentsWithOp(cmdLine string) []shellSegment {
	segs, _, _ := splitCmdSegmentsChecked(cmdLine)
	return segs
}

// splitCmdSegments splits a cmd.exe command payload on unquoted, unescaped
// &, &&, |, ||, and newlines while respecting double quotes, `^` caret escapes,
// and >& / <& stream redirections (F-004).
func splitCmdSegments(cmdLine string) []string {
	segs := splitCmdSegmentsWithOp(cmdLine)
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = s.text
	}
	return out
}

func unescapePSChar(ch byte) byte {
	switch ch {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	case '0':
		return 0
	default:
		return ch
	}
}

func stripPSLineCont(s string) string {
	if !strings.ContainsRune(s, '`') {
		return s
	}
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			b.WriteByte(ch)
			if quote == '\'' {
				if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					b.WriteByte(s[i])
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if ch == '`' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				b.WriteByte(s[i])
				continue
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			b.WriteByte(ch)
			continue
		}
		if ch == '`' {
			if step := matchLineCont(s, i); step > 0 {
				i += step - 1
				continue
			}
			b.WriteByte(ch)
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func hasPSInlineAssignPrefix(s string) (int, bool) {
	if !strings.HasPrefix(s, "$") || hasPowerShellEnvPrefix(s) {
		return 0, false
	}
	eq := strings.IndexByte(s, '=')
	if eq <= 1 {
		return 0, false
	}
	lhsName := s[1:eq]
	if strings.HasPrefix(lhsName, "{") && strings.HasSuffix(lhsName, "}") {
		lhsName = lhsName[1 : len(lhsName)-1]
	}
	if lhsName == "" || !isEnvAssignKey(lhsName) {
		return 0, false
	}
	return eq + 1, true
}

func isSafePSExprOperandGroup(s string, allowComma bool) bool {
	if s == "" {
		return false
	}
	if !allowComma {
		return isSafePSCompositeToken(s, true)
	}
	start := 0
	var quote byte
	parenDepth := 0
	bracketDepth := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if ch == '`' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
				endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
				if c != DenialNone {
					return false
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '(' {
			parenDepth++
			continue
		}
		if ch == ')' && parenDepth > 0 {
			parenDepth--
			continue
		}
		if ch == '[' {
			bracketDepth++
			continue
		}
		if ch == ']' && bracketDepth > 0 {
			bracketDepth--
			continue
		}
		if ch == ',' && parenDepth == 0 && bracketDepth == 0 {
			part := strings.TrimSpace(s[start:i])
			if part == "" || !isSafePSCompositeToken(part, true) {
				return false
			}
			start = i + 1
		}
	}
	lastPart := strings.TrimSpace(s[start:])
	return lastPart != "" && isSafePSCompositeToken(lastPart, true)
}

func isSafePSExprRootPrefix(s string, rootStart int, exprMode, allowInlineAssign, allowComma bool) bool {
	if rootStart == 0 {
		return true
	}
	if !exprMode || rootStart < 0 || rootStart > len(s) {
		return false
	}
	before := s[:rootStart]
	if allowInlineAssign {
		if rhsOff, ok := hasPSInlineAssignPrefix(before); ok {
			before = before[rhsOff:]
			if before == "" {
				return true
			}
		}
	}
	if before == "-" || before == "+" || before == "!" {
		return true
	}
	last := before[len(before)-1]
	isArith := last == '+' || last == '-' || last == '*' || last == '/' || last == '%'
	if !isArith && !(allowComma && last == ',') {
		return false
	}
	left := before[:len(before)-1]
	if left == "" {
		return last == '+' || last == '-' || last == '!'
	}
	return isSafePSExprOperandGroup(left, allowComma)
}

func findPSOpenDelim(s string, closeIdx int) (int, bool) {
	if closeIdx < 0 || closeIdx >= len(s) {
		return -1, false
	}
	type delimEntry struct {
		ch  byte
		idx int
	}
	var stack []delimEntry
	var quote byte
	quoteStart := -1
	for i := 0; i <= closeIdx; i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					if i == closeIdx {
						return quoteStart, true
					}
					quote = 0
					quoteStart = -1
				}
				continue
			}
			if ch == '`' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
				endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
				if c != DenialNone || endIdx > closeIdx {
					return -1, false
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				if i == closeIdx {
					return quoteStart, true
				}
				quote = 0
				quoteStart = -1
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			quoteStart = i
			continue
		}
		if ch == '`' && i+1 < len(s) {
			i++
			continue
		}
		if ch == '[' || ch == '(' || ch == '{' {
			stack = append(stack, delimEntry{ch: ch, idx: i})
			continue
		}
		if ch == ']' || ch == ')' || ch == '}' {
			if len(stack) == 0 {
				return -1, false
			}
			top := stack[len(stack)-1]
			want := byte('[')
			if ch == ')' {
				want = '('
			} else if ch == '}' {
				want = '{'
			}
			if top.ch != want {
				return -1, false
			}
			stack = stack[:len(stack)-1]
			if i == closeIdx {
				return top.idx, true
			}
		}
	}
	return -1, false
}

func hasValidPSStaticTypePrefix(s string, typeEnd int, exprMode, allowInlineAssign, allowComma bool) bool {
	if !exprMode || typeEnd <= 0 || s[typeEnd-1] != ']' {
		return false
	}
	openBr, ok := findPSOpenDelim(s, typeEnd-1)
	if !ok || openBr+1 >= typeEnd-1 {
		return false
	}
	inner := s[openBr+1 : typeEnd-1]
	if strings.ContainsAny(inner, "$();&|<>\"'") {
		return false
	}
	return isSafePSExprRootPrefix(s, openBr, exprMode, allowInlineAssign, allowComma)
}

func hasValidPSMemberReceiver(s string, dotIdx int, exprMode, allowInlineAssign, allowComma bool) bool {
	pos := dotIdx
	for pos > 0 {
		ch := s[pos-1]
		switch ch {
		case '"', '\'':
			openQ, ok := findPSOpenDelim(s, pos-1)
			return ok && isSafePSExprRootPrefix(s, openQ, exprMode, allowInlineAssign, allowComma)
		case '}':
			openBrace, ok := findPSOpenDelim(s, pos-1)
			return ok && openBrace >= 1 && s[openBrace-1] == '$' && isSafePSExprRootPrefix(s, openBrace-1, exprMode, allowInlineAssign, allowComma)
		case ']':
			openBr, ok := findPSOpenDelim(s, pos-1)
			if !ok || openBr+1 >= pos-1 {
				return false
			}
			if exprMode && isSafePSExprRootPrefix(s, openBr, true, allowInlineAssign, allowComma) {
				inner := s[openBr+1 : pos-1]
				return !strings.ContainsAny(inner, "$();&|<>\"'")
			}
			if openBr == 0 {
				return false
			}
			pos = openBr
			continue
		case ')':
			openParen, ok := findPSOpenDelim(s, pos-1)
			if !ok {
				return false
			}
			if openParen == 0 {
				return true
			}
			prev := s[openParen-1]
			if prev == '$' || prev == '@' {
				return isSafePSExprRootPrefix(s, openParen-1, exprMode, allowInlineAssign, allowComma)
			}
			if exprMode && isSafePSExprRootPrefix(s, openParen, true, allowInlineAssign, allowComma) {
				return true
			}
			return isPowerShellMethodCallPrefixWithMode(s[:openParen], exprMode, allowInlineAssign, allowComma)
		default:
			if !isIdentContByte(ch) {
				return false
			}
			identStart := pos
			for identStart > 0 && isIdentContByte(s[identStart-1]) {
				identStart--
			}
			if identStart > 0 && s[identStart-1] == '$' {
				return isSafePSExprRootPrefix(s, identStart-1, exprMode, allowInlineAssign, allowComma)
			}
			if identStart >= 2 && s[identStart-2:identStart] == "::" {
				return hasValidPSStaticTypePrefix(s, identStart-2, exprMode, allowInlineAssign, allowComma)
			}
			if identStart >= 2 && s[identStart-1] == ':' {
				scopeEnd := identStart - 1
				scopeStart := scopeEnd
				for scopeStart > 0 && isIdentContByte(s[scopeStart-1]) {
					scopeStart--
				}
				if scopeStart > 0 && s[scopeStart-1] == '$' && isSafePSExprRootPrefix(s, scopeStart-1, exprMode, allowInlineAssign, allowComma) {
					scope := strings.ToLower(s[scopeStart:scopeEnd])
					return scope == "env" || scope == "global" || scope == "script" || scope == "local" || scope == "private"
				}
				return false
			}
			if identStart > 0 && s[identStart-1] == '.' {
				if identStart >= 2 && s[identStart-2] == '.' {
					return false
				}
				pos = identStart - 1
				continue
			}
			return false
		}
	}
	return false
}

// isPowerShellMethodCallPrefixWithMode returns true ONLY when prefix ends with a valid
// PowerShell member (.Method) or static (::Method) method access (optionally
// followed by generic type arguments [TypeArg,...]), anchored on a valid receiver
// permitted by the active PowerShell mode (expression mode vs command argument mode).
func isPowerShellMethodCallPrefixWithMode(prefix string, exprMode, allowInlineAssign, allowComma bool) bool {
	if prefix == "" {
		return false
	}
	end := len(prefix)
	if prefix[end-1] == ']' {
		if !exprMode {
			return false
		}
		openBr, ok := findPSOpenDelim(prefix, end-1)
		if !ok || openBr+1 >= end-1 {
			return false
		}
		typeArgs := prefix[openBr+1 : end-1]
		if strings.ContainsAny(typeArgs, "$();&|<>\"'") {
			return false
		}
		first := typeArgs[0]
		if !isIdentStartByte(first) {
			return false
		}
		end = openBr
	}
	if end <= 0 {
		return false
	}
	identStart := end
	for identStart > 0 && isIdentContByte(prefix[identStart-1]) {
		identStart--
	}
	if identStart == end || !isIdentStartByte(prefix[identStart]) {
		return false
	}
	if identStart >= 2 && prefix[identStart-2:identStart] == "::" {
		return hasValidPSStaticTypePrefix(prefix, identStart-2, exprMode, allowInlineAssign, allowComma)
	}
	if identStart >= 1 && prefix[identStart-1] == '.' {
		if identStart >= 2 && prefix[identStart-2] == '.' {
			return false
		}
		return hasValidPSMemberReceiver(prefix, identStart-1, exprMode, allowInlineAssign, allowComma)
	}
	return false
}

func isPowerShellMethodCallPrefix(prefix string) bool {
	return isPowerShellMethodCallPrefixWithMode(prefix, true, true, true)
}

type psTokenMode int

const (
	psModeDefault psTokenMode = iota
	psModeAssignRHS
	psModeMethodArgs
)

func psMethodCallContext(tokens []shellToken, psMode psTokenMode) (exprMode, allowInlineAssign, allowComma bool) {
	switch psMode {
	case psModeMethodArgs:
		return true, false, true
	case psModeAssignRHS:
		if len(tokens) == 0 {
			return true, false, true
		}
		valid, expectOp := evalPSSafeExprPrefix(tokens, true)
		if valid && expectOp {
			return true, false, true
		}
		return false, false, false
	}
	if len(tokens) == 0 {
		return true, true, false
	}
	if rhsIdx, rhsRawFirst, ok := extractPSScalarAssignPrefix(tokens); ok {
		var rhsToks []shellToken
		if rhsRawFirst != "" {
			firstToks, code, _ := tokenizeSegmentForDialectWithMode(rhsRawFirst, DialectPowerShell, false, psModeAssignRHS)
			if code != DenialNone {
				return false, false, false
			}
			rhsToks = make([]shellToken, 0, len(firstToks)+len(tokens)-rhsIdx)
			rhsToks = append(rhsToks, firstToks...)
			rhsToks = append(rhsToks, tokens[rhsIdx:]...)
		} else {
			rhsToks = tokens[rhsIdx:]
		}
		if len(rhsToks) == 0 {
			return true, false, true
		}
		valid, expectOp := evalPSSafeExprPrefix(rhsToks, true)
		if valid && expectOp {
			return true, false, true
		}
		return false, false, false
	}
	valid, expectOp := evalPSSafeExprPrefix(tokens, true)
	if valid && expectOp {
		return true, false, false
	}
	return false, false, false
}

func tokenizeSegmentForDialect(seg string, dialect ShellDialect, autoCompat bool) ([]shellToken, DenialCode, string) {
	return tokenizeSegmentForDialectWithMode(seg, dialect, autoCompat, psModeDefault)
}

func tokenizeSegmentForDialectWithMode(seg string, dialect ShellDialect, autoCompat bool, psMode psTokenMode) ([]shellToken, DenialCode, string) {
	if dialect == "" || dialect == DialectAuto {
		dialect = DialectPOSIX
	}
	var tokens []shellToken
	var cur strings.Builder
	var elemCur strings.Builder
	var commaElems []shellToken
	var quote byte

	tokStart := 0
	elemStart := 0
	hasToken := false
	tokQuoted := false
	tokExpand := false
	tokPctExpand := false
	tokCmdSub := false
	var tokCmdSubs []cmdSubst
	tokRedir := false

	elemHas := false
	elemQuoted := false
	elemExpand := false
	elemPctExpand := false
	elemCmdSub := false
	var elemCmdSubs []cmdSubst
	sawComma := false

	flushElem := func(endIdx int) {
		if !elemHas && elemCur.Len() == 0 && !elemQuoted {
			return
		}
		rawElem := ""
		if elemStart >= 0 && elemStart <= endIdx && endIdx <= len(seg) {
			rawElem = strings.TrimSpace(seg[elemStart:endIdx])
		}
		commaElems = append(commaElems, shellToken{
			val:          elemCur.String(),
			raw:          rawElem,
			quoted:       elemQuoted,
			hasExpand:    elemExpand,
			hasPctExpand: elemPctExpand,
			hasCmdSub:    elemCmdSub,
			cmdSubs:      elemCmdSubs,
		})
		elemCur.Reset()
		elemHas = false
		elemQuoted = false
		elemExpand = false
		elemPctExpand = false
		elemCmdSub = false
		elemCmdSubs = nil
	}

	flushToken := func(endIdx int) {
		if !hasToken && cur.Len() == 0 && !tokQuoted {
			return
		}
		if sawComma {
			flushElem(endIdx)
		}
		val := cur.String()
		if dialect == DialectCmd {
			if hasPercentVarPattern(val) {
				tokExpand = true
				tokPctExpand = true
			}
			if hasBangVarPattern(val) {
				tokExpand = true
			}
		} else if autoCompat && hasPercentVarPattern(val) {
			tokPctExpand = true
		}
		var elems []shellToken
		if sawComma {
			elems = commaElems
		}
		tokens = append(tokens, shellToken{
			val:           val,
			raw:           seg[tokStart:endIdx],
			quoted:        tokQuoted,
			hasExpand:     tokExpand,
			hasPctExpand:  tokPctExpand,
			hasCmdSub:     tokCmdSub,
			cmdSubs:       tokCmdSubs,
			hasInputRedir: tokRedir,
			commaElems:    elems,
		})
		cur.Reset()
		elemCur.Reset()
		commaElems = nil
		hasToken = false
		tokQuoted = false
		tokExpand = false
		tokPctExpand = false
		tokCmdSub = false
		tokCmdSubs = nil
		tokRedir = false
		elemHas = false
		elemQuoted = false
		elemExpand = false
		elemPctExpand = false
		elemCmdSub = false
		elemCmdSubs = nil
		sawComma = false
	}

	writeBoth := func(b byte) {
		cur.WriteByte(b)
		elemCur.WriteByte(b)
		hasToken = true
		elemHas = true
	}

	writeStrBoth := func(s string) {
		cur.WriteString(s)
		elemCur.WriteString(s)
		hasToken = true
		elemHas = true
	}

	for i := 0; i < len(seg); i++ {
		ch := seg[i]

		if dialect == DialectCmd {
			if quote != 0 {
				if ch == '"' {
					quote = 0
					continue
				}
				writeBoth(ch)
				continue
			}
			if ch == '"' {
				if !hasToken {
					tokStart = i
				}
				quote = '"'
				tokQuoted = true
				hasToken = true
				elemQuoted = true
				elemHas = true
				continue
			}
			if ch == '^' {
				if step := matchLineCont(seg, i); step > 0 {
					i += step - 1
					continue
				}
				if !hasToken {
					tokStart = i
				}
				if i+1 < len(seg) {
					writeBoth(seg[i+1])
					i++
				}
				continue
			}
			if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
				flushToken(i)
				continue
			}
			if ch == '<' && !tokRedir && hasToken && !isAllDigits(cur.String()) {
				flushToken(i)
				tokStart = i
				tokRedir = true
				writeBoth(ch)
				continue
			}
			if !hasToken {
				tokStart = i
			}
			if ch == '<' {
				tokRedir = true
			}
			writeBoth(ch)
			continue
		}

		// POSIX or PowerShell
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(seg) && seg[i+1] == '\'' {
					writeBoth('\'')
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
					continue
				}
				writeBoth(ch)
				continue
			}
			// quote == '"'
			if dialect == DialectPOSIX {
				if ch == '\\' && i+1 < len(seg) {
					if step := matchLineCont(seg, i); step > 0 {
						i += step - 1
						continue
					}
					nxt := seg[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
						writeBoth(nxt)
						i++
						continue
					}
					writeBoth(ch)
					writeBoth(nxt)
					i++
					continue
				}
				if ch == '$' && i+1 < len(seg) && seg[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(seg, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					body := seg[i+2 : endIdx]
					cs := cmdSubst{body: body}
					tokCmdSub = true
					tokExpand = true
					tokCmdSubs = append(tokCmdSubs, cs)
					elemCmdSub = true
					elemExpand = true
					elemCmdSubs = append(elemCmdSubs, cs)
					writeStrBoth(seg[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '`' {
					endIdx, c, msg := consumeBalancedBacktick(seg, i)
					if c != DenialNone {
						return nil, c, msg
					}
					body := unescapePOSIXBacktickBody(seg[i+1 : endIdx])
					cs := cmdSubst{body: body, isBacktick: true}
					tokCmdSub = true
					tokExpand = true
					tokCmdSubs = append(tokCmdSubs, cs)
					elemCmdSub = true
					elemExpand = true
					elemCmdSubs = append(elemCmdSubs, cs)
					writeStrBoth(seg[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '$' && isDollarVarStart(seg, i) {
					tokExpand = true
					elemExpand = true
				}
			} else { // DialectPowerShell
				if ch == '`' && i+1 < len(seg) {
					writeBoth(unescapePSChar(seg[i+1]))
					i++
					continue
				}
				if ch == '"' && i+1 < len(seg) && seg[i+1] == '"' {
					writeBoth('"')
					i++
					continue
				}
				if ch == '$' && i+1 < len(seg) && seg[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(seg, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					body := seg[i+2 : endIdx]
					cs := cmdSubst{body: body}
					tokCmdSub = true
					tokExpand = true
					tokCmdSubs = append(tokCmdSubs, cs)
					elemCmdSub = true
					elemExpand = true
					elemCmdSubs = append(elemCmdSubs, cs)
					writeStrBoth(seg[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '$' && isDollarVarStart(seg, i) {
					tokExpand = true
					elemExpand = true
				}
			}
			if ch == '"' {
				quote = 0
				continue
			}
			writeBoth(ch)
			continue
		}

		// Unquoted POSIX / PowerShell
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			flushToken(i)
			continue
		}
		if !hasToken {
			tokStart = i
			elemStart = i
		} else if !elemHas && !elemQuoted {
			elemStart = i
		}
		if (dialect == DialectPowerShell || autoCompat) && cur.Len() == 0 && !tokQuoted && (ch == '&' || ch == '.') {
			var nxt byte
			if i+1 < len(seg) {
				nxt = seg[i+1]
			}
			splitCall := nxt == '"' || nxt == '\'' || nxt == '{' || nxt == '(' || nxt == '$'
			if !splitCall && ch == '&' && len(tokens) == 0 && nxt != 0 && nxt != ' ' && nxt != '\t' && nxt != '\n' && nxt != '\r' && nxt != '&' && nxt != '>' {
				splitCall = true
			}
			if splitCall {
				tokens = append(tokens, shellToken{val: string(ch), raw: string(ch)})
				hasToken = false
				continue
			}
		}
		if (dialect == DialectPowerShell || autoCompat) && ch == ',' {
			sawComma = true
			flushElem(i)
			elemStart = i + 1
			cur.WriteByte(ch)
			hasToken = true
			continue
		}
		if (dialect == DialectPowerShell || (autoCompat && len(tokens) > 0 && !tokens[len(tokens)-1].leadQuoted() && (tokens[len(tokens)-1].val == "&" || tokens[len(tokens)-1].val == "."))) && ch == '{' && !hasToken {
			endIdx, c, msg := consumeBalancedBrace(seg, i, DialectPowerShell)
			if c != DenialNone {
				return nil, c, msg
			}
			body := strings.TrimSpace(seg[i+1 : endIdx])
			tokens = append(tokens, shellToken{
				val:     body,
				raw:     seg[i : endIdx+1],
				isBlock: true,
			})
			hasToken = false
			i = endIdx
			continue
		}
		if ch == '(' && !hasToken {
			endIdx, c, msg := consumeBalancedParen(seg, i, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			inner := strings.TrimSpace(seg[i+1 : endIdx])
			var cs []cmdSubst
			if dialect == DialectPowerShell && inner != "" {
				cs = []cmdSubst{{body: inner}}
			}
			tokens = append(tokens, shellToken{
				val:         seg[i : endIdx+1],
				raw:         seg[i : endIdx+1],
				hasExpand:   dialect == DialectPowerShell,
				hasCmdSub:   dialect == DialectPowerShell && len(cs) > 0,
				cmdSubs:     cs,
				isParenExpr: true,
			})
			hasToken = false
			i = endIdx
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			tokQuoted = true
			hasToken = true
			elemQuoted = true
			elemHas = true
			continue
		}
		if dialect == DialectPOSIX && ch == '\\' && i+1 < len(seg) {
			if step := matchLineCont(seg, i); step > 0 {
				i += step - 1
				continue
			}
			writeBoth(seg[i+1])
			i++
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(seg) {
			if step := matchLineCont(seg, i); step > 0 {
				i += step - 1
				continue
			}
			writeBoth(unescapePSChar(seg[i+1]))
			i++
			continue
		}
		if (ch == '$' || ((dialect == DialectPowerShell || autoCompat) && ch == '@')) && i+1 < len(seg) && seg[i+1] == '(' {
			endIdx, c, msg := consumeBalancedParen(seg, i+1, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			body := seg[i+2 : endIdx]
			cs := cmdSubst{body: body}
			tokCmdSub = true
			tokExpand = true
			tokCmdSubs = append(tokCmdSubs, cs)
			elemCmdSub = true
			elemExpand = true
			elemCmdSubs = append(elemCmdSubs, cs)
			writeStrBoth(seg[i : endIdx+1])
			i = endIdx
			continue
		}
		if dialect == DialectPOSIX && ch == '`' {
			endIdx, c, msg := consumeBalancedBacktick(seg, i)
			if c != DenialNone {
				return nil, c, msg
			}
			body := unescapePOSIXBacktickBody(seg[i+1 : endIdx])
			cs := cmdSubst{body: body, isBacktick: true}
			tokCmdSub = true
			tokExpand = true
			tokCmdSubs = append(tokCmdSubs, cs)
			elemCmdSub = true
			elemExpand = true
			elemCmdSubs = append(elemCmdSubs, cs)
			writeStrBoth(seg[i : endIdx+1])
			i = endIdx
			continue
		}
		if ch == '$' && isDollarVarStart(seg, i) {
			tokExpand = true
			elemExpand = true
		}
		if ch == '<' {
			if !tokRedir && hasToken && !isAllDigits(cur.String()) {
				flushToken(i)
				tokStart = i
				tokRedir = true
				writeBoth(ch)
				continue
			}
			tokRedir = true
		}
		if ch == '(' && cur.Len() > 0 {
			// Check balanced paren inside token like foo=(a b) or [Environment]::SetEnvironmentVariable(...)
			endIdx, c, msg := consumeBalancedParen(seg, i, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			inner := seg[i+1 : endIdx]
			isCallArgList := false
			if dialect == DialectPowerShell {
				rawPrefix := stripPSLineCont(seg[tokStart:i])
				exprMode, allowInlineAssign, allowComma := psMethodCallContext(tokens, psMode)
				isCallArgList = isPowerShellMethodCallPrefixWithMode(rawPrefix, exprMode, allowInlineAssign, allowComma)
			} else if dialect == DialectPOSIX {
				prevByte := seg[i-1]
				isCallArgList = isIdentContByte(prevByte)
			}
			if dialect == DialectPowerShell && !isCallArgList {
				cs := cmdSubst{body: inner}
				tokCmdSub = true
				tokExpand = true
				tokCmdSubs = append(tokCmdSubs, cs)
				elemCmdSub = true
				elemExpand = true
				elemCmdSubs = append(elemCmdSubs, cs)
			} else {
				// Scan command substitutions / expansions inside POSIX array literals or PowerShell .NET/method calls.
				needSubScan := (dialect == DialectPOSIX || dialect == DialectPowerShell) &&
					(strings.ContainsRune(inner, '$') ||
						(dialect == DialectPOSIX && strings.ContainsRune(inner, '`')) ||
						(dialect == DialectPowerShell && strings.ContainsRune(inner, '(')))
				if needSubScan {
					childMode := psModeDefault
					if dialect == DialectPowerShell {
						childMode = psModeMethodArgs
					}
					if subToks, sc, smsg := tokenizeSegmentForDialectWithMode(inner, dialect, autoCompat, childMode); sc == DenialNone {
						isAssignParen := strings.ContainsRune(cur.String(), '=')
						for _, st := range subToks {
							if st.hasExpand && isAssignParen {
								tokExpand = true
								elemExpand = true
							}
							if st.hasCmdSub {
								tokCmdSub = true
								tokCmdSubs = append(tokCmdSubs, st.cmdSubs...)
								elemCmdSub = true
								elemCmdSubs = append(elemCmdSubs, st.cmdSubs...)
							}
						}
					} else {
						return nil, sc, smsg
					}
				}
			}
			writeStrBoth(seg[i : endIdx+1])
			i = endIdx
			continue
		}
		writeBoth(ch)
	}
	if quote != 0 {
		return nil, DenialSyntaxUnclosedQuote, fmt.Sprintf("unclosed %c quote in segment", quote)
	}
	flushToken(len(seg))
	return tokens, DenialNone, ""
}

func tokenizeSegment(seg string) []string {
	toks, _, _ := tokenizeSegmentForDialect(seg, DialectPOSIX, true)
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.val
	}
	return out
}

func quoteJoinArgsForDialect(args []string, dialect ShellDialect) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" {
			parts = append(parts, `""`)
			continue
		}
		if !strings.ContainsAny(a, " \t\n\r\"'`$&|;<>(){}*?~#\\^%!") {
			parts = append(parts, a)
			continue
		}
		switch dialect {
		case DialectPowerShell:
			parts = append(parts, `'`+strings.ReplaceAll(a, `'`, `''`)+`'`)
		case DialectCmd:
			if !strings.ContainsRune(a, '"') {
				parts = append(parts, `"`+a+`"`)
			} else {
				// Split on '"' and splice literal '^"' between double-quoted segments.
				segs := strings.Split(a, `"`)
				var b strings.Builder
				for idx, seg := range segs {
					if idx > 0 {
						b.WriteString(`^"`)
					}
					if seg != "" {
						b.WriteByte('"')
						b.WriteString(seg)
						b.WriteByte('"')
					}
				}
				parts = append(parts, b.String())
			}
		default: // DialectPOSIX / DialectAuto
			parts = append(parts, `'`+strings.ReplaceAll(a, `'`, `'\''`)+`'`)
		}
	}
	return strings.Join(parts, " ")
}

func quoteJoinArgs(args []string) string {
	return quoteJoinArgsForDialect(args, DialectPOSIX)
}

func buildPowerShellCommandVariants(toks []shellToken) (rawJoined string, quotedJoined string) {
	rawParts := make([]string, 0, len(toks))
	quotedParts := make([]string, 0, len(toks))
	for idx, t := range toks {
		if t.isBlock && t.raw != "" {
			rawParts = append(rawParts, t.raw)
			quotedParts = append(quotedParts, t.raw)
			continue
		}
		rawParts = append(rawParts, t.val)
		if t.val == "&" || t.val == "." || t.val == ";" || t.val == "&&" || t.val == "||" || t.val == "|" {
			quotedParts = append(quotedParts, t.val)
			continue
		}
		if (idx == 0 || !t.leadQuoted()) && strings.HasPrefix(t.val, "&") && len(t.val) > 1 {
			quotedParts = append(quotedParts, "& "+quoteJoinArgsForDialect([]string{t.val[1:]}, DialectPowerShell))
			continue
		}
		if (idx == 0 || !t.leadQuoted()) && t.quoted && strings.HasPrefix(t.val, ".") && len(t.val) > 1 {
			quotedParts = append(quotedParts, ". "+quoteJoinArgsForDialect([]string{t.val[1:]}, DialectPowerShell))
			continue
		}
		quotedParts = append(quotedParts, quoteJoinArgsForDialect([]string{t.val}, DialectPowerShell))
	}
	return strings.Join(rawParts, " "), strings.Join(quotedParts, " ")
}

func tokenSliceValues(toks []shellToken) []string {
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.val
	}
	return out
}

// IsGitCommitCommand reports whether any command segment executes `git commit`.
func IsGitCommitCommand(cmdLine string) bool {
	res := ParseCommand(cmdLine, "")
	for _, t := range res.Targets {
		if t.action == "commit" {
			return true
		}
	}
	return false
}

// isCrossVerifyApproveCommand reports whether any shell segment invokes `crossverify approve`
// or `crossverify override`.
func isCrossVerifyApproveCommand(cmdLine string) bool {
	return ParseCommand(cmdLine, "").ForbiddenCmd != ""
}

func stripCmdEchoPrefix(seg string) string {
	return strings.TrimSpace(strings.TrimLeft(seg, "@ \t"))
}

func valueHasDynamicExpansion(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "$null") {
		return false
	}
	return strings.Contains(trimmed, "$(") || strings.ContainsRune(trimmed, '`') || strings.ContainsRune(trimmed, '$')
}

func valueHasDynamicExpansionForDialect(raw string, dialect ShellDialect) bool {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "$null") {
		return false
	}
	if dialect == DialectCmd {
		return hasPercentVarPattern(trimmed) || hasBangVarPattern(trimmed)
	}
	// If single-quoted literal with no escapes breaking out, static.
	if len(trimmed) >= 2 && trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'' {
		if dialect == DialectPOSIX && !strings.ContainsRune(trimmed[1:len(trimmed)-1], '\'') {
			return false
		}
		if dialect == DialectPowerShell && !strings.Contains(strings.ReplaceAll(trimmed[1:len(trimmed)-1], "''", ""), "'") {
			return false
		}
	}
	return strings.Contains(trimmed, "$(") || strings.ContainsRune(trimmed, '`') || strings.ContainsRune(trimmed, '$')
}

func hasPowerShellEnvPrefix(key string) bool {
	k := strings.TrimSpace(strings.Trim(key, `"'`))
	low := strings.ToLower(k)
	return strings.HasPrefix(low, "$env:") || strings.HasPrefix(low, "${env:") || strings.HasPrefix(low, "env:")
}

func stripEnvPrefix(key string) string {
	k := strings.TrimSpace(strings.Trim(key, `"'`))
	low := strings.ToLower(k)
	if strings.HasPrefix(low, "${env:") && strings.HasSuffix(k, "}") {
		k = k[len("${env:") : len(k)-1]
		return strings.TrimLeft(k, `/\`)
	}
	if strings.HasPrefix(low, "$env:") {
		k = k[len("$env:"):]
		return strings.TrimLeft(k, `/\`)
	}
	if strings.HasPrefix(low, "env:") {
		k = k[len("env:"):]
		return strings.TrimLeft(k, `/\`)
	}
	return k
}

func copyEnvMap(src map[string]trackedEnvValue) map[string]trackedEnvValue {
	dst := make(map[string]trackedEnvValue, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func lookupTrackedEnv(envMap map[string]trackedEnvValue, name string, caseInsensitive bool) (trackedEnvValue, bool) {
	if v, ok := envMap[name]; ok {
		return v, true
	}
	if caseInsensitive || runtime.GOOS == "windows" {
		for k, v := range envMap {
			if strings.EqualFold(k, name) {
				return v, true
			}
		}
	}
	return trackedEnvValue{}, false
}

func scanLeadingEnvAndCallWithTokens(
	tokens []shellToken,
	dialect ShellDialect,
	autoCompat bool,
	initIndex, initGitDir, initWorkTree string,
	initOverrideToken string,
	initEnv map[string]trackedEnvValue,
	initIgnoreEnv bool,
) (cmdIdx int, indexVal, gitDirVal, workTreeVal string, overrideTokenVal string, segEnv map[string]trackedEnvValue, ignoreProcEnv bool, dynGitEnvErr string) {
	indexVal = initIndex
	gitDirVal = initGitDir
	workTreeVal = initWorkTree
	overrideTokenVal = initOverrideToken
	segEnv = copyEnvMap(initEnv)
	ignoreProcEnv = initIgnoreEnv

	caseInsensitive := runtime.GOOS == "windows" || dialect == DialectPowerShell || dialect == DialectCmd

	applyEnv := func(name, val string, dyn bool) {
		if dyn && dynGitEnvErr == "" {
			dynGitEnvErr = fmt.Sprintf("CrossVerify gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", name)
		}
		switch name {
		case "GIT_INDEX_FILE":
			indexVal = val
		case "GIT_DIR":
			gitDirVal = val
		case "GIT_WORK_TREE":
			workTreeVal = val
		}
	}

	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if !tok.leadQuoted() {
			if (dialect == DialectPowerShell || autoCompat) && (tok.val == "&" || (tok.val == "." && i+1 < len(tokens))) {
				i++
				continue
			}
			if (dialect == DialectCmd || autoCompat) && strings.EqualFold(tok.val, "call") {
				i++
				continue
			}
		}
		if (dialect == DialectPOSIX || autoCompat) && !tok.leadQuoted() {
			if eq := strings.IndexByte(tok.val, '='); eq > 0 && isEnvAssignKey(tok.val[:eq]) {
				rawName := tok.val[:eq]
				tokCI := caseInsensitive || hasPowerShellEnvPrefix(rawName)
				key := canonicalTrackedEnvKeyWithCase(rawName, tokCI)
				rawVal := tok.val[eq+1:]
				val := unwrapEnvAssignmentValue(rawVal)
				dyn := tok.hasExpand || valueHasDynamicExpansion(rawVal)
				if canon := canonicalGitEnvKeyWithCase(key, tokCI); canon != "" {
					applyEnv(canon, val, dyn)
				}
				if canon := canonicalOverrideTokenEnvKeyWithCase(key, tokCI); canon != "" {
					if dyn {
						overrideTokenVal = ""
					} else {
						overrideTokenVal = strings.TrimSpace(val)
					}
				}
				if key != "" {
					segEnv[key] = trackedEnvValue{val: val, set: true, dynamic: dyn}
				}
				i++
				continue
			}
		}
		break
	}
	return i, indexVal, gitDirVal, workTreeVal, overrideTokenVal, segEnv, ignoreProcEnv, dynGitEnvErr
}

type wrapperSpec struct {
	isWrapper             bool
	childTokens           []shellToken
	childScript           string
	altChildScripts       []string
	childDialect          ShellDialect
	childDir              string
	childEnv              map[string]trackedEnvValue
	childIndex            string
	childGitDir           string
	childWorkTree         string
	childOverrideToken    string
	childIgnoreEnv        bool
	childDynEnvErr        string
	childCmdDelayed       bool
	childOpaqueGitContext bool
	failCode              DenialCode
	failErr               string
	noCommand             bool
}

func isShellExeName(exe string) bool {
	switch exe {
	case "sh", "sh.exe", "bash", "bash.exe", "zsh", "zsh.exe", "dash", "dash.exe",
		"pwsh", "pwsh.exe", "powershell", "powershell.exe", "cmd", "cmd.exe":
		return true
	}
	return false
}

func decodePowerShellEncodedCommand(raw string) (string, bool) {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" || valueHasDynamicExpansion(s) {
		return "", false
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if cleaned == "" {
		return "", false
	}
	rawBytes, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil || len(rawBytes) < 2 || len(rawBytes)%2 != 0 {
		return "", false
	}
	u16 := make([]uint16, len(rawBytes)/2)
	for k := 0; k < len(u16); k++ {
		u16[k] = uint16(rawBytes[2*k]) | uint16(rawBytes[2*k+1])<<8
	}
	decoded := string(utf16.Decode(u16))
	if strings.TrimSpace(decoded) == "" || strings.ContainsRune(decoded, '\x00') {
		return "", false
	}
	for _, r := range decoded {
		if r == utf8.RuneError {
			return "", false
		}
	}
	return decoded, true
}

func isTokenDynamic(tok shellToken, dialect ShellDialect) bool {
	if tok.hasExpand || tok.hasCmdSub || tok.isParenExpr || tok.hasPctExpand {
		return true
	}
	if dialect == DialectCmd {
		return hasPercentVarPattern(tok.val) || hasBangVarPattern(tok.val)
	}
	if dialect == DialectAuto && hasPercentVarPattern(tok.val) {
		return true
	}
	return false
}

func flattenStartProcessArgs(toks []shellToken) ([]shellToken, bool) {
	var out []shellToken
	for _, t := range toks {
		if len(t.commaElems) > 0 {
			for _, ce := range t.commaElems {
				if ce.val == "" && !ce.quoted {
					continue
				}
				out = append(out, ce)
			}
			continue
		}
		if strings.HasPrefix(t.val, "@(") && strings.HasSuffix(t.val, ")") && !t.quoted {
			inner := strings.TrimSpace(t.val[2 : len(t.val)-1])
			if inner == "" {
				continue
			}
			subToks, code, _ := tokenizeSegmentForDialect(inner, DialectPowerShell, false)
			if code != DenialNone {
				return nil, false
			}
			subFlat, ok := flattenStartProcessArgs(subToks)
			if !ok {
				return nil, false
			}
			out = append(out, subFlat...)
			continue
		}
		out = append(out, t)
	}
	return out, true
}

type simplePrefixSpec struct {
	boolFlags     []string
	valueFlags    []string
	valuePrefixes []string
	noCmdFlags    []string
	allowClearEnv bool
	allowNegNum   bool
	takesDuration bool
}

var simplePrefixSpecs = map[string]simplePrefixSpec{
	"command": {boolFlags: []string{"-p"}, noCmdFlags: []string{"-v", "-V"}},
	"exec":    {boolFlags: []string{"-l"}, valueFlags: []string{"-a"}, allowClearEnv: true},
	"nohup":   {noCmdFlags: []string{"--help", "--version"}},
	"time":    {boolFlags: []string{"-p", "-a", "--append", "-v", "--verbose", "-q", "--quiet"}, valueFlags: []string{"-o", "--output", "-f", "--format"}, valuePrefixes: []string{"--output=", "--format="}},
	"timeout": {boolFlags: []string{"--preserve-status", "--foreground", "-v", "--verbose"}, valueFlags: []string{"-k", "--kill-after", "-s", "--signal"}, valuePrefixes: []string{"--kill-after=", "--signal=", "-k", "-s"}, takesDuration: true},
	"nice":    {valueFlags: []string{"-n", "--adjustment"}, valuePrefixes: []string{"--adjustment="}, allowNegNum: true},
	"stdbuf":  {valueFlags: []string{"-i", "--input", "-o", "--output", "-e", "--error"}, valuePrefixes: []string{"--input=", "--output=", "--error=", "-i", "-o", "-e"}},
}

func stringInSlice(s string, list []string) bool {
	for _, item := range list {
		if s == item {
			return true
		}
	}
	return false
}

func unwrapSimplePrefixWrapper(exe string, spec simplePrefixSpec, tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = dialect
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if tok.val == "--" {
			j++
			break
		}
		if stringInSlice(tok.val, spec.noCmdFlags) {
			res.noCommand = true
			return res
		}
		if spec.allowClearEnv && tok.val == "-c" {
			res.childIndex = ""
			res.childGitDir = ""
			res.childWorkTree = ""
			res.childOverrideToken = ""
			res.childEnv = map[string]trackedEnvValue{}
			res.childIgnoreEnv = true
			continue
		}
		if stringInSlice(tok.val, spec.boolFlags) {
			continue
		}
		if stringInSlice(tok.val, spec.valueFlags) {
			if j+1 >= len(tokens) {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("%s %s missing value", exe, tok.val)
				return res
			}
			j++
			continue
		}
		matchedPrefix := false
		for _, p := range spec.valuePrefixes {
			if strings.HasPrefix(tok.val, p) && len(tok.val) > len(p) {
				matchedPrefix = true
				break
			}
		}
		if matchedPrefix {
			continue
		}
		if spec.allowNegNum && strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
			rest := strings.TrimPrefix(tok.val[1:], "n")
			allDigits := rest != ""
			for k := 0; k < len(rest); k++ {
				if rest[k] < '0' || rest[k] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				continue
			}
		}
		if strings.HasPrefix(tok.val, "-") {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unsupported %s option %q", exe, tok.val)
			return res
		}
		break
	}
	if spec.takesDuration {
		if j >= len(tokens) {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("%s missing duration", exe)
			return res
		}
		j++
	}
	if j >= len(tokens) {
		res.noCommand = true
		return res
	}
	res.childTokens = tokens[j:]
	return res
}

func unwrapWrapperOrSubshell(
	tokens []shellToken,
	dialect ShellDialect,
	autoCompat bool,
	curDir string,
	segEnv map[string]trackedEnvValue,
	segIndex, segGitDir, segWorkTree string,
	segOverrideToken string,
	segIgnoreEnv bool,
	segDynErr string,
) wrapperSpec {
	res := wrapperSpec{
		childDir:           curDir,
		childEnv:           copyEnvMap(segEnv),
		childIndex:         segIndex,
		childGitDir:        segGitDir,
		childWorkTree:      segWorkTree,
		childOverrideToken: segOverrideToken,
		childIgnoreEnv:     segIgnoreEnv,
		childDynEnvErr:     segDynErr,
	}
	if len(tokens) == 0 {
		return res
	}
	first := tokens[0]
	if isTokenDynamic(first, dialect) {
		return res
	}
	exe := exeBaseName(first.val)

	// PowerShell literal scriptblock: { ... } (when preceded by '&' or '.')
	// Note: '&' and '.' were stripped by scanLeadingEnvAndCallWithTokens; check if tokens[0].isBlock.
	if first.isBlock && (dialect == DialectPowerShell || autoCompat) {
		res.isWrapper = true
		res.childDialect = DialectPowerShell
		res.childScript = first.val
		return res
	}

	applyChildEnv := func(rawName, val string, dyn, set, ci bool) {
		key := canonicalTrackedEnvKeyWithCase(rawName, ci)
		if canon := canonicalGitEnvKeyWithCase(key, ci); canon != "" {
			if dyn && res.childDynEnvErr == "" {
				res.childDynEnvErr = fmt.Sprintf("CrossVerify gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", canon)
			}
			newVal := ""
			if set {
				newVal = val
			}
			switch canon {
			case "GIT_INDEX_FILE":
				res.childIndex = newVal
			case "GIT_DIR":
				res.childGitDir = newVal
			case "GIT_WORK_TREE":
				res.childWorkTree = newVal
			}
		}
		if canon := canonicalOverrideTokenEnvKeyWithCase(key, ci); canon != "" {
			if set && !dyn {
				res.childOverrideToken = strings.TrimSpace(val)
			} else {
				res.childOverrideToken = ""
			}
		}
		if key != "" {
			if set {
				res.childEnv[key] = trackedEnvValue{val: val, set: true, dynamic: dyn}
			} else {
				res.childEnv[key] = trackedEnvValue{set: false}
			}
		}
	}

	if spec, ok := simplePrefixSpecs[exe]; ok {
		return unwrapSimplePrefixWrapper(exe, spec, tokens, dialect, res)
	}

	// Prefix wrappers & shells: env, sudo, sh/bash/zsh/dash, cmd, pwsh/powershell, Start-Process
	switch exe {
	case "env", "env.exe":
		res.isWrapper = true
		res.childDialect = dialect
		if res.childDialect == "" || res.childDialect == DialectAuto {
			res.childDialect = DialectPOSIX
		}
		stopFlags := false
		usedSplitS := false
		spliceSplitPayload := func(payload string, atIdx int) ([]shellToken, bool) {
			if usedSplitS {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = "nested or repeated env -S/--split-string is not supported; failing closed"
				return nil, false
			}
			usedSplitS = true
			splitToks, sc, se := tokenizeSegmentForDialect(payload, DialectPOSIX, false)
			if sc != DenialNone {
				res.failCode = sc
				res.failErr = se
				return nil, false
			}
			rem := make([]shellToken, 0, len(splitToks)+len(tokens)-(atIdx+1))
			rem = append(rem, splitToks...)
			rem = append(rem, tokens[atIdx+1:]...)
			return append(tokens[:atIdx+1], rem...), true
		}
		j := 1
		for ; j < len(tokens); j++ {
			tok := tokens[j]
			if !stopFlags {
				if tok.val == "--" {
					stopFlags = true
					j++
					break
				}
				if tok.val == "-" || tok.val == "-i" || tok.val == "--ignore-environment" {
					res.childIndex = ""
					res.childGitDir = ""
					res.childWorkTree = ""
					res.childOverrideToken = ""
					res.childEnv = map[string]trackedEnvValue{}
					res.childIgnoreEnv = true
					continue
				}
				if tok.val == "-0" || tok.val == "--null" || tok.val == "-v" || tok.val == "--debug" || tok.val == "--list-signal-handling" {
					continue
				}
				if tok.val == "--help" || tok.val == "--version" {
					res.noCommand = true
					return res
				}
				if tok.val == "-u" || tok.val == "--unset" {
					if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "env -u/--unset missing or dynamic variable name"
						return res
					}
					applyChildEnv(tokens[j+1].val, "", false, false, runtime.GOOS == "windows")
					j++
					continue
				}
				if strings.HasPrefix(tok.val, "--unset=") {
					name := tok.val[len("--unset="):]
					if name == "" || valueHasDynamicExpansion(name) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "env --unset= missing or dynamic variable name"
						return res
					}
					applyChildEnv(name, "", false, false, runtime.GOOS == "windows")
					continue
				}
				if tok.val == "-C" || tok.val == "--chdir" {
					if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || strings.TrimSpace(tokens[j+1].val) == "" {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "env -C/--chdir missing or dynamic directory"
						return res
					}
					res.childDir = resolveDirStep(res.childDir, tokens[j+1].val)
					j++
					continue
				}
				if strings.HasPrefix(tok.val, "--chdir=") {
					dir := tok.val[len("--chdir="):]
					if strings.TrimSpace(dir) == "" || valueHasDynamicExpansion(dir) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "env --chdir= missing or dynamic directory"
						return res
					}
					res.childDir = resolveDirStep(res.childDir, dir)
					continue
				}
				if strings.HasPrefix(tok.val, "-C") && len(tok.val) > 2 {
					dir := tok.val[2:]
					if valueHasDynamicExpansion(dir) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "env -C dynamic directory"
						return res
					}
					res.childDir = resolveDirStep(res.childDir, dir)
					continue
				}
				if tok.val == "-S" || tok.val == "--split-string" {
					if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || valueHasDynamicExpansion(tokens[j+1].val) || strings.TrimSpace(tokens[j+1].val) == "" {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "env -S/--split-string missing or dynamic payload"
						return res
					}
					payload := tokens[j+1].val
					j++
					var ok bool
					tokens, ok = spliceSplitPayload(payload, j)
					if !ok {
						return res
					}
					continue
				}
				if strings.HasPrefix(tok.val, "--split-string=") {
					sval := tok.val[len("--split-string="):]
					if strings.TrimSpace(sval) == "" || valueHasDynamicExpansion(sval) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "env --split-string= missing or dynamic payload"
						return res
					}
					var ok bool
					tokens, ok = spliceSplitPayload(sval, j)
					if !ok {
						return res
					}
					continue
				}
				if strings.HasPrefix(tok.val, "-S") && len(tok.val) > 2 {
					sval := tok.val[2:]
					if valueHasDynamicExpansion(sval) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "env -S dynamic payload"
						return res
					}
					var ok bool
					tokens, ok = spliceSplitPayload(sval, j)
					if !ok {
						return res
					}
					continue
				}
				if tok.val == "-a" || tok.val == "--argv0" || tok.val == "--block-signal" || tok.val == "--ignore-signal" || tok.val == "--default-signal" {
					if j+1 >= len(tokens) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = fmt.Sprintf("env %s missing argument", tok.val)
						return res
					}
					j++
					continue
				}
				if strings.HasPrefix(tok.val, "--argv0=") || strings.HasPrefix(tok.val, "--block-signal=") ||
					strings.HasPrefix(tok.val, "--ignore-signal=") || strings.HasPrefix(tok.val, "--default-signal=") {
					continue
				}
				if strings.HasPrefix(tok.val, "-") {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("unsupported env flag %q", tok.val)
					return res
				}
			}
			if !stopFlags {
				if eq := strings.IndexByte(tok.val, '='); eq > 0 && isEnvAssignKey(tok.val[:eq]) {
					rawName := tok.val[:eq]
					rawVal := tok.val[eq+1:]
					val := unwrapEnvAssignmentValue(rawVal)
					dyn := tok.hasExpand || valueHasDynamicExpansion(rawVal)
					applyChildEnv(rawName, val, dyn, true, runtime.GOOS == "windows")
					continue
				}
			}
			break
		}
		if j >= len(tokens) {
			res.noCommand = true
			return res
		}
		if usedSplitS {
			res.childDialect = DialectPOSIX
		}
		res.childTokens = tokens[j:]
		return res

	case "sudo", "sudo.exe":
		res.isWrapper = true
		res.childDialect = dialect
		res.childOpaqueGitContext = true
		stopFlags := false
		j := 1
		for ; j < len(tokens); j++ {
			tok := tokens[j]
			if !stopFlags {
				if tok.val == "--" {
					stopFlags = true
					j++
					break
				}
				if tok.val == "-E" || tok.val == "--preserve-env" || tok.val == "-n" || tok.val == "--non-interactive" ||
					tok.val == "-H" || tok.val == "--set-home" || tok.val == "-S" || tok.val == "--stdin" ||
					tok.val == "-b" || tok.val == "--background" || tok.val == "-k" || tok.val == "-K" || tok.val == "-P" {
					continue
				}
				if strings.HasPrefix(tok.val, "--preserve-env=") {
					continue
				}
				if tok.val == "-s" || tok.val == "--shell" || tok.val == "-i" || tok.val == "--login" {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = fmt.Sprintf("sudo shell flag %q is opaque; failing closed", tok.val)
					return res
				}
				if tok.val == "-D" || tok.val == "--chdir" {
					if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || strings.TrimSpace(tokens[j+1].val) == "" {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "sudo -D/--chdir missing or dynamic directory"
						return res
					}
					res.childDir = resolveDirStep(res.childDir, tokens[j+1].val)
					j++
					continue
				}
				if strings.HasPrefix(tok.val, "--chdir=") {
					dir := tok.val[len("--chdir="):]
					if strings.TrimSpace(dir) == "" || valueHasDynamicExpansion(dir) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "sudo --chdir= missing or dynamic directory"
						return res
					}
					res.childDir = resolveDirStep(res.childDir, dir)
					continue
				}
				if tok.val == "-u" || tok.val == "--user" || tok.val == "-g" || tok.val == "--group" ||
					tok.val == "-C" || tok.val == "-p" || tok.val == "--prompt" || tok.val == "-h" || tok.val == "--host" ||
					tok.val == "-r" || tok.val == "--role" || tok.val == "-t" || tok.val == "--type" || tok.val == "-U" {
					if j+1 >= len(tokens) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = fmt.Sprintf("sudo %s missing argument", tok.val)
						return res
					}
					j++
					continue
				}
				if strings.HasPrefix(tok.val, "--user=") || strings.HasPrefix(tok.val, "--group=") || strings.HasPrefix(tok.val, "--prompt=") {
					continue
				}
				if strings.HasPrefix(tok.val, "-") {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("unmodeled sudo option %q; failing closed", tok.val)
					return res
				}
			}
			if !stopFlags {
				if eq := strings.IndexByte(tok.val, '='); eq > 0 && isEnvAssignKey(tok.val[:eq]) {
					rawName := tok.val[:eq]
					rawVal := tok.val[eq+1:]
					val := unwrapEnvAssignmentValue(rawVal)
					dyn := tok.hasExpand || valueHasDynamicExpansion(rawVal)
					applyChildEnv(rawName, val, dyn, true, runtime.GOOS == "windows")
					continue
				}
			}
			break
		}
		if j >= len(tokens) {
			res.noCommand = true
			return res
		}
		res.childTokens = tokens[j:]
		return res

	case "script":
		res.isWrapper = true
		res.childDialect = DialectPOSIX
		j := 1
		for ; j < len(tokens); j++ {
			tok := tokens[j]
			if tok.val == "--" {
				j++
				break
			}
			if tok.val == "--help" || tok.val == "--version" || tok.val == "-h" || tok.val == "-V" {
				res.noCommand = true
				return res
			}
			if tok.val == "--command" {
				if j+1 >= len(tokens) {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "script --command missing command payload"
					return res
				}
				payloadTok := tokens[j+1]
				if payloadTok.val == "-" || strings.TrimSpace(payloadTok.val) == "" || (isDollarVarStart(payloadTok.val, 0) && !strings.ContainsAny(payloadTok.val, " \t;&|")) {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "script --command has empty or dynamic payload"
					return res
				}
				res.childScript = payloadTok.val
				return res
			}
			if strings.HasPrefix(tok.val, "--command=") {
				payload := tok.val[len("--command="):]
				if payload == "-" || strings.TrimSpace(payload) == "" || (isDollarVarStart(payload, 0) && !strings.ContainsAny(payload, " \t;&|")) {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "script --command= has empty or dynamic payload"
					return res
				}
				res.childScript = payload
				return res
			}
			if tok.val == "--append" || tok.val == "--flush" || tok.val == "--force" || tok.val == "--quiet" || tok.val == "--return" ||
				strings.HasPrefix(tok.val, "--log-in=") || strings.HasPrefix(tok.val, "--log-out=") ||
				strings.HasPrefix(tok.val, "--log-timing=") || strings.HasPrefix(tok.val, "--timing=") ||
				strings.HasPrefix(tok.val, "--output-limit=") || strings.HasPrefix(tok.val, "--echo=") {
				continue
			}
			if tok.val == "--log-in" || tok.val == "--log-out" || tok.val == "--log-timing" ||
				tok.val == "--timing" || tok.val == "--output-limit" || tok.val == "--echo" {
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("script %s missing argument", tok.val)
					return res
				}
				j++
				continue
			}
			if strings.HasPrefix(tok.val, "--") {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unrecognized script option %q; failing closed", tok.val)
				return res
			}
			if strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
				flags := tok.val[1:]
				if idx := strings.IndexByte(flags, 'c'); idx >= 0 {
					var payload string
					if idx < len(flags)-1 {
						payload = flags[idx+1:]
					} else {
						if j+1 >= len(tokens) {
							res.failCode = DenialSyntaxOpaqueExec
							res.failErr = "script -c missing command payload"
							return res
						}
						payload = tokens[j+1].val
					}
					if payload == "-" || strings.TrimSpace(payload) == "" || (isDollarVarStart(payload, 0) && !strings.ContainsAny(payload, " \t;&|")) {
						res.failCode = DenialSyntaxOpaqueExec
						res.failErr = "script -c has empty or dynamic payload"
						return res
					}
					res.childScript = payload
					return res
				}
				last := flags[len(flags)-1]
				if last == 'B' || last == 'I' || last == 'O' || last == 'T' || last == 'o' || last == 'E' {
					if j+1 >= len(tokens) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = fmt.Sprintf("script option %q missing argument", tok.val)
						return res
					}
					j++
					continue
				}
				for k := 0; k < len(flags); k++ {
					switch flags[k] {
					case 'a', 'd', 'e', 'f', 'F', 'k', 'p', 'q', 'r', 't':
					default:
						res.failCode = DenialUnsupportedSyntax
						res.failErr = fmt.Sprintf("unrecognized script option %q; failing closed", tok.val)
						return res
					}
				}
				continue
			}
			break
		}
		if len(tokens[j:]) <= 1 {
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = "interactive script session without command is opaque; failing closed"
			return res
		}
		res.childTokens = tokens[j+1:]
		return res

	case "sh", "sh.exe", "bash", "bash.exe", "zsh", "zsh.exe", "dash", "dash.exe":
		res.isWrapper = true
		res.childDialect = DialectPOSIX
		for j := 1; j < len(tokens); j++ {
			tok := tokens[j]
			if tok.val == "--" {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "POSIX shell positional script execution is opaque"
				return res
			}
			if strings.HasPrefix(tok.val, "--") {
				if tok.val == "--rcfile" || tok.val == "--init-file" ||
					strings.HasPrefix(tok.val, "--rcfile=") || strings.HasPrefix(tok.val, "--init-file=") {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = fmt.Sprintf("shell init option %q alters execution context; failing closed", tok.val)
					return res
				}
				if tok.val == "--help" || tok.val == "--version" {
					res.noCommand = true
					return res
				}
				if tok.val == "--login" || tok.val == "--norc" || tok.val == "--noprofile" || tok.val == "--posix" {
					continue
				}
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unrecognized shell option %q; failing closed", tok.val)
				return res
			}
			if strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
				flags := tok.val[1:]
				if strings.ContainsRune(flags, 's') {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "shell -s reads commands from stdin; failing closed"
					return res
				}
				if strings.ContainsRune(flags, 'c') {
					if j+1 >= len(tokens) {
						res.failCode = DenialSyntaxOpaqueExec
						res.failErr = "shell -c missing command payload"
						return res
					}
					payloadTok := tokens[j+1]
					if payloadTok.val == "-" || strings.TrimSpace(payloadTok.val) == "" {
						res.failCode = DenialSyntaxOpaqueExec
						res.failErr = "shell -c has empty or stdin payload"
						return res
					}
					if isDollarVarStart(payloadTok.val, 0) && !strings.ContainsAny(payloadTok.val, " \t;&|") {
						res.failCode = DenialSyntaxOpaqueExec
						res.failErr = "shell -c with dynamic variable payload is opaque"
						return res
					}
					res.childScript = payloadTok.val
					return res
				}
				if strings.HasSuffix(flags, "o") || strings.HasSuffix(flags, "O") {
					if j+1 >= len(tokens) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = fmt.Sprintf("shell option %q missing argument", tok.val)
						return res
					}
					j++
				}
				continue
			}
			if strings.HasPrefix(tok.val, "+") && len(tok.val) > 1 {
				flags := tok.val[1:]
				if strings.HasSuffix(flags, "o") || strings.HasSuffix(flags, "O") {
					j++
				}
				continue
			}
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = "POSIX shell positional script execution is opaque"
			return res
		}
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "interactive shell invocation without -c is opaque"
		return res

	case "cmd", "cmd.exe":
		res.isWrapper = true
		res.childDialect = DialectCmd
		for j := 1; j < len(tokens); j++ {
			low := strings.ToLower(tokens[j].val)
			if low == "/c" || low == "/k" || low == "//c" || low == "//k" {
				if j+1 >= len(tokens) {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "cmd /c missing command payload"
					return res
				}
				if j+2 == len(tokens) {
					res.childScript = tokens[j+1].val
				} else {
					res.childScript = quoteJoinArgsForDialect(tokenSliceValues(tokens[j+1:]), DialectCmd)
				}
				return res
			}
			if low == "/v:on" || low == "//v:on" {
				res.childCmdDelayed = true
				continue
			}
			if low == "/v:off" || low == "//v:off" || low == "/e:on" || low == "/e:off" ||
				low == "/f:on" || low == "/f:off" || low == "/q" || low == "/a" || low == "/u" ||
				low == "/d" || low == "/s" || low == "/x" || low == "/y" || strings.HasPrefix(low, "/t:") {
				continue
			}
			if strings.HasPrefix(low, "/") {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unrecognized cmd option %q; failing closed", tokens[j].val)
				return res
			}
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = "cmd invocation without /c or /k is opaque"
			return res
		}
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "cmd invocation without /c or /k is opaque"
		return res

	case "pwsh", "pwsh.exe", "powershell", "powershell.exe":
		res.isWrapper = true
		res.childDialect = DialectPowerShell
		for j := 1; j < len(tokens); j++ {
			tok := tokens[j]
			low := strings.ToLower(tok.val)
			flagName := low
			colonVal := ""
			hasColon := false
			if colonIdx := strings.IndexByte(low, ':'); colonIdx > 0 {
				flagName = low[:colonIdx]
				colonVal = tok.val[colonIdx+1:]
				hasColon = true
			}
			isPSFlagPrefix := func(name, full, short string) bool {
				if name == short || name == full {
					return true
				}
				return len(name) >= 2 && strings.HasPrefix(full, name) && (short == "" || strings.HasPrefix(name, short) || strings.HasPrefix(full, name))
			}
			takeVal := func() (shellToken, bool) {
				if hasColon {
					return shellToken{val: colonVal, hasExpand: valueHasDynamicExpansion(colonVal)}, colonVal != ""
				}
				if j+1 >= len(tokens) {
					return shellToken{}, false
				}
				j++
				return tokens[j], true
			}

			if flagName == "-file" || flagName == "-f" || (len(flagName) >= 2 && strings.HasPrefix("-file", flagName)) {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "PowerShell -File execution is opaque; failing closed"
				return res
			}
			if flagName == "-workingdirectory" || flagName == "-wd" || (len(flagName) >= 3 && strings.HasPrefix("-workingdirectory", flagName)) {
				vtok, ok := takeVal()
				if !ok || strings.TrimSpace(vtok.val) == "" || isTokenDynamic(vtok, dialect) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "PowerShell -WorkingDirectory missing or dynamic value"
					return res
				}
				res.childDir = resolveDirStep(res.childDir, vtok.val)
				continue
			}
			if flagName == "-encodedcommand" || flagName == "-enc" || flagName == "-ec" || flagName == "-e" ||
				(len(flagName) >= 3 && strings.HasPrefix("-encodedcommand", flagName)) {
				vtok, ok := takeVal()
				if !ok || isTokenDynamic(vtok, dialect) {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "PowerShell -EncodedCommand missing or dynamic payload"
					return res
				}
				decoded, decOK := decodePowerShellEncodedCommand(vtok.val)
				if !decOK {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "PowerShell -EncodedCommand failed base64/UTF-16LE decoding"
					return res
				}
				res.childScript = decoded
				return res
			}
			if flagName == "-command" || flagName == "-c" || (len(flagName) >= 2 && strings.HasPrefix("-command", flagName) && !strings.HasPrefix(flagName, "-conf")) {
				if hasColon {
					if colonVal == "" || colonVal == "-" {
						res.failCode = DenialSyntaxOpaqueExec
						res.failErr = "PowerShell -Command has empty or stdin payload"
						return res
					}
					if j+1 == len(tokens) {
						res.childScript = colonVal
					} else {
						args := append([]shellToken{{val: colonVal, raw: colonVal}}, tokens[j+1:]...)
						rawJoined, quotedJoined := buildPowerShellCommandVariants(args)
						res.childScript = rawJoined
						if quotedJoined != rawJoined {
							res.altChildScripts = []string{quotedJoined}
						}
					}
					return res
				}
				if j+1 >= len(tokens) || tokens[j+1].val == "-" {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "PowerShell -Command missing payload or reads stdin ('-')"
					return res
				}
				if j+2 == len(tokens) {
					res.childScript = tokens[j+1].val
				} else {
					rawJoined, quotedJoined := buildPowerShellCommandVariants(tokens[j+1:])
					res.childScript = rawJoined
					if quotedJoined != rawJoined {
						res.altChildScripts = []string{quotedJoined}
					}
				}
				return res
			}
			if flagName == "-version" || flagName == "-v" || flagName == "-help" || flagName == "-h" || flagName == "-?" {
				res.noCommand = true
				return res
			}
			if isPSFlagPrefix(flagName, "-noprofile", "-nop") ||
				isPSFlagPrefix(flagName, "-noninteractive", "-noni") ||
				isPSFlagPrefix(flagName, "-nologo", "-nol") ||
				isPSFlagPrefix(flagName, "-noexit", "-noe") ||
				flagName == "-sta" || flagName == "-mta" ||
				flagName == "-login" || flagName == "-l" {
				continue
			}
			if isPSFlagPrefix(flagName, "-executionpolicy", "-ep") ||
				isPSFlagPrefix(flagName, "-inputformat", "-if") ||
				isPSFlagPrefix(flagName, "-outputformat", "-of") ||
				isPSFlagPrefix(flagName, "-settingsfile", "") ||
				isPSFlagPrefix(flagName, "-configurationname", "-config") ||
				isPSFlagPrefix(flagName, "-custompipename", "") ||
				isPSFlagPrefix(flagName, "-windowstyle", "-w") {
				if _, ok := takeVal(); !ok {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("PowerShell option %q missing value", tok.val)
					return res
				}
				continue
			}
			if strings.HasPrefix(flagName, "-") {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unrecognized PowerShell option %q; failing closed", tok.val)
				return res
			}
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = "PowerShell positional script execution is opaque"
			return res
		}
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "interactive PowerShell invocation without -Command/-EncodedCommand is opaque"
		return res

	case "start-process", "saps", "start":
		if dialect == DialectPOSIX && !autoCompat {
			return res
		}
		if dialect == DialectCmd {
			// cmd.exe internal `start`: start ["title"] [/D path] [/I] [/B] [/WAIT] [/MIN] [/MAX] cmd [args...]
			res.isWrapper = true
			res.childDialect = DialectCmd
			j := 1
			sawTitle := false
			for ; j < len(tokens); j++ {
				tok := tokens[j]
				low := strings.ToLower(tok.val)
				if !tok.quoted && strings.HasPrefix(low, "/") {
					if low == "/d" {
						if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || strings.TrimSpace(tokens[j+1].val) == "" {
							res.failCode = DenialUnsupportedSyntax
							res.failErr = "cmd start /D missing or dynamic directory"
							return res
						}
						res.childDir = resolveDirStep(res.childDir, tokens[j+1].val)
						j++
						continue
					}
					if low == "/b" || low == "/wait" || low == "/w" || low == "/min" || low == "/max" || low == "/i" || low == "/separate" || low == "/shared" || low == "/low" || low == "/normal" || low == "/high" || low == "/realtime" || low == "/abovenormal" || low == "/belownormal" {
						continue
					}
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("unsupported cmd start flag %q", tok.val)
					return res
				}
				if tok.quoted && !sawTitle && j+1 < len(tokens) {
					sawTitle = true
					continue
				}
				break
			}
			if j >= len(tokens) {
				res.noCommand = true
				return res
			}
			res.childTokens = tokens[j:]
			return res
		}

		res.isWrapper = true
		res.childDialect = DialectPowerShell
		var fileTok *shellToken
		var argToks []shellToken
		var pos []shellToken

		for j := 1; j < len(tokens); j++ {
			tok := tokens[j]
			if !tok.leadQuoted() && strings.HasPrefix(tok.val, "-") && !(strings.HasPrefix(tok.val, "--") && tok.val != "--%" && (len(pos) > 0 || fileTok != nil)) {
				low := strings.ToLower(tok.val)
				flagName := low
				colonVal := ""
				hasColon := false
				if c := strings.IndexByte(low, ':'); c > 0 {
					flagName = low[:c]
					colonVal = tok.val[c+1:]
					hasColon = true
				}
				takeSPVal := func() (shellToken, bool) {
					if hasColon {
						return shellToken{val: colonVal, hasExpand: valueHasDynamicExpansion(colonVal)}, colonVal != ""
					}
					if j+1 >= len(tokens) {
						return shellToken{}, false
					}
					j++
					return tokens[j], true
				}
				switch {
				case flagName == "-filepath" || (len(flagName) >= 3 && strings.HasPrefix("-filepath", flagName)):
					vt, ok := takeSPVal()
					if !ok {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "Start-Process -FilePath missing value"
						return res
					}
					fileTok = &vt
				case flagName == "-workingdirectory" || flagName == "-wd" || (len(flagName) >= 3 && strings.HasPrefix("-workingdirectory", flagName)):
					vt, ok := takeSPVal()
					if !ok || strings.TrimSpace(vt.val) == "" || isTokenDynamic(vt, DialectPowerShell) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "Start-Process -WorkingDirectory missing or dynamic value"
						return res
					}
					res.childDir = resolveDirStep(res.childDir, vt.val)
				case flagName == "-argumentlist" || flagName == "-args" || (len(flagName) >= 4 && strings.HasPrefix("-argumentlist", flagName)):
					if hasColon {
						argToks = append(argToks, shellToken{val: colonVal, quoted: true, hasExpand: valueHasDynamicExpansion(colonVal)})
						continue
					}
					if j+1 >= len(tokens) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "Start-Process -ArgumentList missing value"
						return res
					}
					for j+1 < len(tokens) {
						nxt := tokens[j+1]
						if !nxt.leadQuoted() && strings.HasPrefix(nxt.val, "-") {
							break
						}
						argToks = append(argToks, nxt)
						j++
					}
				case flagName == "-wait" || flagName == "-nonewwindow" || flagName == "-passthru" ||
					flagName == "-loaduserprofile" || flagName == "-verbose" || flagName == "-vb" ||
					flagName == "-debug" || flagName == "-db" || flagName == "-whatif" || flagName == "-wi" ||
					flagName == "-confirm" || flagName == "-cf":
					continue
				case flagName == "-usenewevironment" || flagName == "-usenewenvironment":
					res.childIndex = ""
					res.childGitDir = ""
					res.childWorkTree = ""
					res.childOverrideToken = ""
					res.childEnv = map[string]trackedEnvValue{}
					res.childIgnoreEnv = true
				default:
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("Start-Process unmodeled option %q; failing closed", tok.val)
					return res
				}
				continue
			}
			pos = append(pos, tok)
		}
		if fileTok == nil && len(pos) > 0 {
			fileTok = &pos[0]
			pos = pos[1:]
		}
		if len(argToks) == 0 && len(pos) > 0 {
			argToks = pos
		}
		if fileTok == nil || strings.TrimSpace(fileTok.val) == "" {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = "Start-Process missing target executable"
			return res
		}
		if isTokenDynamic(*fileTok, DialectPowerShell) || (!fileTok.leadQuoted() && strings.HasPrefix(fileTok.val, "@")) {
			res.failCode = DenialSyntaxDynamicExec
			res.failErr = "Start-Process dynamic -FilePath"
			return res
		}
		flatArgs, ok := flattenStartProcessArgs(argToks)
		if !ok {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = "Start-Process unparseable -ArgumentList"
			return res
		}
		for _, a := range flatArgs {
			if isTokenDynamic(a, DialectPowerShell) {
				res.failCode = DenialSyntaxDynamicExec
				res.failErr = "Start-Process dynamic -ArgumentList"
				return res
			}
		}
		if len(flatArgs) == 0 {
			res.childTokens = []shellToken{*fileTok}
			return res
		}
		if len(flatArgs) == 1 && strings.ContainsAny(flatArgs[0].val, " \t") {
			res.childScript = quoteJoinArgsForDialect([]string{fileTok.val}, DialectPowerShell) + " " + flatArgs[0].val
			return res
		}
		child := make([]shellToken, 0, 1+len(flatArgs))
		child = append(child, *fileTok)
		child = append(child, flatArgs...)
		res.childTokens = child
		return res
	}
	return res
}

func encodeRepoKeyPart(s string) string {
	return fmt.Sprintf("%d:%s", len(s), s)
}

func resolveRepoKeys(
	segDir string,
	gitCSteps []string,
	rawGitDir, rawWorkTree string,
	cache map[string]string,
) (repoKey string, repoOK bool, mutKey string, mutOK bool) {
	discoveryDir := segDir
	if strings.TrimSpace(discoveryDir) == "" {
		discoveryDir = rawWorkTree
	}
	if strings.TrimSpace(discoveryDir) == "" {
		if wd, err := os.Getwd(); err == nil {
			discoveryDir = wd
		}
	}
	if strings.TrimSpace(discoveryDir) == "" {
		return "", false, "", false
	}
	var cKeyB strings.Builder
	for _, step := range gitCSteps {
		cKeyB.WriteString(encodeRepoKeyPart(step))
	}
	baseKey := encodeRepoKeyPart(discoveryDir) + cKeyB.String() + encodeRepoKeyPart(rawGitDir) + encodeRepoKeyPart(rawWorkTree)
	gdCacheKey := "gitdir\x00" + baseKey
	cdCacheKey := "commondir\x00" + baseKey
	if cache != nil {
		gdCached, gdOK := cache[gdCacheKey]
		cdCached, cdOK := cache[cdCacheKey]
		if gdOK && cdOK {
			return gdCached, true, cdCached, true
		}
	}
	rawGitDirOut, rawCommonDir := resolveGitDirAndCommonDirWithOptions(discoveryDir, sandbox.GitRunOptions{
		CSteps:   gitCSteps,
		GitDir:   rawGitDir,
		WorkTree: rawWorkTree,
	})
	normalizeDir := func(p string) (string, bool) {
		if p == "" {
			return "", false
		}
		norm, err := config.NormalizeWorkspacePath(p)
		if err != nil || norm == "" {
			return "", false
		}
		if runtime.GOOS == "windows" {
			norm = strings.ToLower(norm)
		}
		return norm, true
	}
	repoKey, repoOK = normalizeDir(rawGitDirOut)
	mutKey, mutOK = normalizeDir(rawCommonDir)
	if cache != nil {
		if repoOK {
			cache[gdCacheKey] = repoKey
		}
		if mutOK {
			cache[cdCacheKey] = mutKey
		}
	}
	return repoKey, repoOK, mutKey, mutOK
}

var gitPushLongOptions = []string{
	"--all", "--no-all",
	"--atomic", "--no-atomic",
	"--branches", "--no-branches",
	"--delete", "--no-delete",
	"--dry-run", "--no-dry-run",
	"--exec", "--no-exec",
	"--follow-tags", "--no-follow-tags",
	"--force", "--no-force",
	"--force-if-includes", "--no-force-if-includes",
	"--force-with-lease", "--no-force-with-lease",
	"--ipv4",
	"--ipv6",
	"--mirror", "--no-mirror",
	"--porcelain", "--no-porcelain",
	"--progress", "--no-progress",
	"--prune", "--no-prune",
	"--push-option",
	"--quiet", "--no-quiet",
	"--receive-pack",
	"--recurse-submodules", "--no-recurse-submodules",
	"--repo",
	"--set-upstream", "--no-set-upstream",
	"--signed", "--no-signed",
	"--tags", "--no-tags",
	"--thin", "--no-thin",
	"--verbose", "--no-verbose",
	"--verify", "--no-verify",
}

func resolvePushLongOption(base string) (canonical string, ambiguous bool, matched bool) {
	for _, opt := range gitPushLongOptions {
		if base == opt {
			return opt, false, true
		}
	}
	if len(strings.TrimPrefix(base, "--")) < 2 {
		return "", true, false
	}
	var matches []string
	for _, opt := range gitPushLongOptions {
		if strings.HasPrefix(opt, base) {
			matches = append(matches, opt)
		}
	}
	if len(matches) > 1 {
		return "", true, false
	}
	if len(matches) == 1 {
		return matches[0], false, true
	}
	return "", false, false
}

// parsePushSourceRefs extracts remote, explicit source refspecs, and push flags
// (--all/--branches, --tags, --mirror, --delete/-d, --follow-tags and --no-* negations/abbreviations) from `git push` arguments.
func parsePushSourceRefs(args []string) pushTargetSpec {
	takesNext := func(canonical string) bool {
		switch canonical {
		case "-o", "--push-option", "--repo", "--receive-pack", "--exec":
			return true
		}
		return false
	}
	acceptsEq := func(canonical string) bool {
		if takesNext(canonical) {
			return true
		}
		switch canonical {
		case "--force-with-lease", "--signed", "--recurse-submodules":
			return true
		}
		return false
	}
	var spec pushTargetSpec
	repoFlagRemote := ""
	var pos []string
	afterDash := false
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if afterDash {
			pos = append(pos, tok)
			continue
		}
		if tok == "--" {
			afterDash = true
			continue
		}
		if strings.HasPrefix(tok, "--") && len(tok) > 2 {
			base := tok
			eqVal := ""
			hasEq := false
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				base = tok[:eq]
				eqVal = tok[eq+1:]
				hasEq = true
			}
			canonical, ambiguous, matched := resolvePushLongOption(base)
			if ambiguous {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: ambiguous git push long option %q; failing closed.", tok)
				return spec
			}
			if !matched {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: unrecognized git push long option %q; failing closed.", tok)
				return spec
			}
			if hasEq && !acceptsEq(canonical) {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: unexpected value on git push option %q; failing closed.", tok)
				return spec
			}
			if takesNext(canonical) {
				if hasEq {
					if canonical == "--repo" {
						repoFlagRemote = eqVal
					}
					continue
				}
				if canonical == "--repo" && i+1 < len(args) {
					repoFlagRemote = strings.Trim(args[i+1], `"'`)
				}
				i++
				continue
			}
			switch canonical {
			case "--all", "--branches":
				spec.hasAll = true
			case "--no-all", "--no-branches":
				spec.hasAll = false
			case "--tags":
				spec.hasTags = true
			case "--no-tags":
				spec.hasTags = false
			case "--mirror":
				spec.hasMirror = true
			case "--no-mirror":
				spec.hasMirror = false
			case "--delete":
				spec.hasDelete = true
			case "--no-delete":
				spec.hasDelete = false
			case "--follow-tags":
				spec.followTags = 1
			case "--no-follow-tags":
				spec.followTags = -1
			}
			continue
		}
		if takesNext(tok) {
			i++
			continue
		}
		if tok == "-d" {
			spec.hasDelete = true
			continue
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 1 {
			flags := tok[1:]
			takesFollowingArg := false
			for idx, r := range flags {
				if r == 'o' {
					if idx == len(flags)-1 {
						takesFollowingArg = true
					}
					break
				}
				if r == 'd' {
					spec.hasDelete = true
				}
			}
			if takesFollowingArg && i+1 < len(args) {
				i++
			}
			continue
		}
		pos = append(pos, tok)
	}

	if len(pos) >= 1 {
		spec.remote = pos[0]
	} else if repoFlagRemote != "" {
		spec.remote = repoFlagRemote
	}

	if spec.hasDelete && (spec.hasAll || spec.hasMirror || spec.hasTags) {
		spec.invalidErr = "CrossVerify push gate: invalid git push option combination (--delete with --all/--mirror/--tags); failing closed."
		return spec
	}
	if (spec.hasAll || spec.hasMirror) && len(pos) >= 2 {
		spec.invalidErr = "CrossVerify push gate: ambiguous git push combining --all/--mirror with explicit refspecs; failing closed."
		return spec
	}
	if spec.hasDelete {
		if len(pos) < 2 {
			spec.invalidErr = "CrossVerify push gate: ambiguous git push --delete without explicit remote and refspec; failing closed."
			return spec
		}
		spec.deleteOnly = true
		return spec
	}

	if len(pos) >= 2 {
		sawDeleteSpec := false
		for _, rawSpec := range pos[1:] {
			if strings.HasPrefix(rawSpec, "^") {
				spec.invalidErr = "CrossVerify push gate: negative push refspecs are not supported; failing closed."
				return spec
			}
			if strings.Count(rawSpec, ":") > 1 {
				spec.invalidErr = "CrossVerify push gate: malformed push refspec; failing closed."
				return spec
			}
			colon := strings.IndexByte(rawSpec, ':')
			hasColon := colon >= 0
			src := rawSpec
			dst := ""
			if hasColon {
				src = rawSpec[:colon]
				dst = rawSpec[colon+1:]
			}
			src = strings.TrimPrefix(src, "+")
			if src == "" {
				if hasColon && dst == "" {
					spec.invalidErr = "CrossVerify push gate: matching push refspec ':' pushes all matching branches; failing closed."
					return spec
				}
				if hasColon && dst != "" {
					sawDeleteSpec = true
					continue
				}
				spec.invalidErr = "CrossVerify push gate: malformed empty push refspec; failing closed."
				return spec
			}
			spec.sourceRefs = append(spec.sourceRefs, src)
		}
		if len(spec.sourceRefs) == 0 && sawDeleteSpec && !spec.hasAll && !spec.hasTags && !spec.hasMirror {
			spec.deleteOnly = true
		}
		return spec
	}

	if !spec.hasAll && !spec.hasTags && !spec.hasMirror {
		spec.implicit = true
	}
	return spec
}

// parseMergeSourceRefs extracts source branch/commit refs from `git merge` arguments (F-002).
func parseMergeSourceRefs(args []string) []string {
	takesNext := func(f string) bool {
		switch f {
		case "-s", "--strategy", "-X", "--strategy-option", "-m", "-F", "--file", "--cleanup", "--into-name":
			return true
		}
		return false
	}
	var refs []string
	afterDash := false
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if afterDash {
			refs = append(refs, tok)
			continue
		}
		if tok == "--" {
			afterDash = true
			continue
		}
		if takesNext(tok) {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		refs = append(refs, tok)
	}
	return refs
}

func canonicalOverrideTokenEnvKeyWithCase(key string, caseInsensitive bool) string {
	k := stripEnvPrefix(key)
	if caseInsensitive || hasPowerShellEnvPrefix(key) {
		k = strings.ToUpper(k)
	}
	if k == "CROSSVERIFY_OVERRIDE_TOKEN" {
		return "CROSSVERIFY_OVERRIDE_TOKEN"
	}
	return ""
}

// hasPartialCommitArgs reports whether arguments following `git commit` narrow the commit
// to a subset of paths (explicit pathspecs, --only/-o, --include/-i, or --pathspec-from-file) (F-001).
func hasPartialCommitArgs(args []string) bool {
	takesNextValue := func(flag string) bool {
		switch flag {
		case "-m", "--message", "-F", "--file", "-C", "--reuse-message",
			"-c", "--reedit-message", "-t", "--template", "--author",
			"--date", "--cleanup", "--fixup", "--squash", "--trailer":
			return true
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return i+1 < len(args)
		}
		if tok == "-o" || tok == "--only" || tok == "-i" || tok == "--include" ||
			tok == "--pathspec-from-file" || strings.HasPrefix(tok, "--pathspec-from-file=") {
			return true
		}
		if takesNextValue(tok) {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		return true
	}
	return false
}

func canonicalGitEnvKeyWithCase(key string, caseInsensitive bool) string {
	k := stripEnvPrefix(key)
	if caseInsensitive || hasPowerShellEnvPrefix(key) {
		k = strings.ToUpper(k)
	}
	switch k {
	case "GIT_INDEX_FILE":
		return "GIT_INDEX_FILE"
	case "GIT_DIR":
		return "GIT_DIR"
	case "GIT_WORK_TREE":
		return "GIT_WORK_TREE"
	default:
		return ""
	}
}

func canonicalGitEnvKey(key string) string {
	return canonicalGitEnvKeyWithCase(key, true)
}

func resolveDirStep(base, step string) string {
	if step == "" {
		return base
	}
	if filepath.IsAbs(step) || isWindowsDriveAbs(step) {
		return step
	}
	if runtime.GOOS == "windows" {
		if strings.HasPrefix(step, `\`) || strings.HasPrefix(step, `/`) {
			if vol := filepath.VolumeName(base); vol != "" {
				return vol + step
			}
			return step
		}
		if vol := filepath.VolumeName(step); vol != "" {
			return step
		}
	}
	if base == "" {
		return step
	}
	vol := ""
	if runtime.GOOS == "windows" {
		vol = filepath.VolumeName(base)
	}
	rest := base[len(vol):]
	trimmedRest := strings.TrimRight(rest, `/\`)
	if trimmedRest == "" {
		if rest != "" {
			return vol + rest[:1] + step
		}
		return vol + step
	}
	return vol + trimmedRest + string(os.PathSeparator) + step
}

func resolveLogicalDirStep(base, step string) string {
	if step == "" {
		return base
	}
	if filepath.IsAbs(step) || isWindowsDriveAbs(step) {
		return filepath.Clean(step)
	}
	if base != "" {
		return filepath.Clean(resolveDirStep(base, step))
	}
	return filepath.Clean(step)
}

func resolvePhysicalDirStep(base, step string) string {
	phys := resolveDirStep(base, step)
	if phys == "" {
		return ""
	}
	if real, err := filepath.EvalSymlinks(phys); err == nil && strings.TrimSpace(real) != "" {
		return real
	}
	return phys
}

type cdResolveMode int

const (
	cdModeDefault cdResolveMode = iota
	cdModeLogical
	cdModePhysical
)

func isPOSIXCDShortFlags(tv string) bool {
	if len(tv) < 2 || tv[0] != '-' {
		return false
	}
	for i := 1; i < len(tv); i++ {
		switch tv[i] {
		case 'L', 'P', 'e':
		default:
			return false
		}
	}
	return true
}

func parsePOSIXSetPhysicalCD(tokens []shellToken, curPhys, curUnknown bool) (bool, bool) {
	phys := curPhys
	unknown := curUnknown
	for k := 1; k < len(tokens); k++ {
		tok := tokens[k]
		if isTokenDynamic(tok, DialectPOSIX) {
			return phys, true
		}
		tv := tok.val
		if tv == "--" || tv == "-" {
			break
		}
		isMinus := strings.HasPrefix(tv, "-") && len(tv) > 1
		isPlus := strings.HasPrefix(tv, "+") && len(tv) > 1
		if !isMinus && !isPlus {
			break
		}
		for idx := 1; idx < len(tv); idx++ {
			switch tv[idx] {
			case 'P':
				phys = isMinus
				unknown = false
			case 'o':
				var opt string
				var optDyn bool
				if idx+1 < len(tv) {
					opt = tv[idx+1:]
					optDyn = valueHasDynamicExpansion(opt)
					idx = len(tv)
				} else if k+1 < len(tokens) {
					k++
					opt = tokens[k].val
					optDyn = isTokenDynamic(tokens[k], DialectPOSIX)
				}
				if optDyn {
					unknown = true
				} else if opt == "physical" {
					phys = isMinus
					unknown = false
				}
			}
		}
	}
	return phys, unknown
}

func parseCDFlagsAndTarget(tokens []shellToken, dialect ShellDialect, autoCompat bool) (mode cdResolveMode, targetTok *shellToken, tainted bool) {
	afterDashDash := false
	firstLow := ""
	if len(tokens) > 0 {
		firstLow = strings.ToLower(tokens[0].val)
	}
	isPSCmd := firstLow == "set-location" || firstLow == "sl" || firstLow == "push-location"
	isPushd := firstLow == "pushd" || firstLow == "push-location"

	for k := 1; k < len(tokens); k++ {
		tok := tokens[k]
		tv := tok.val
		if !afterDashDash {
			if tv == "--" {
				afterDashDash = true
				continue
			}
			if isTokenDynamic(tok, dialect) {
				return mode, nil, true
			}
			if dialect == DialectCmd && !tok.quoted && strings.EqualFold(tv, "/d") {
				continue
			}
			if tv == "-" {
				return mode, nil, true
			}
			if isPushd && strings.HasPrefix(tv, "+") && len(tv) > 1 {
				return mode, nil, true
			}
			if strings.HasPrefix(tv, "-") && len(tv) > 1 {
				low := strings.ToLower(tv)
				if isPSCmd || dialect == DialectPowerShell {
					if low == "-path" || low == "-literalpath" || low == "-passthru" {
						continue
					}
					if strings.HasPrefix(low, "-path:") || strings.HasPrefix(low, "-literalpath:") {
						colonIdx := strings.IndexByte(tv, ':')
						val := tv[colonIdx+1:]
						if strings.TrimSpace(val) == "" || valueHasDynamicExpansion(val) {
							return mode, nil, true
						}
						t := shellToken{val: val, raw: val, hasExpand: valueHasDynamicExpansion(val)}
						return mode, &t, false
					}
				}
				if !isPSCmd && (dialect == DialectPOSIX || autoCompat) && isPOSIXCDShortFlags(tv) {
					for idx := 1; idx < len(tv); idx++ {
						switch tv[idx] {
						case 'L':
							mode = cdModeLogical
						case 'P':
							mode = cdModePhysical
						case 'e':
						}
					}
					continue
				}
				return mode, nil, true
			}
		}
		if isTokenDynamic(tok, dialect) {
			return mode, nil, true
		}
		if !tok.quoted && (tv == "~" || strings.HasPrefix(tv, "~/") || strings.HasPrefix(tv, `~\`)) {
			return mode, nil, true
		}
		return mode, &tokens[k], false
	}
	if dialect == DialectCmd && !isPushd {
		return mode, nil, false
	}
	return mode, nil, true
}

func isEnvAssignKey(key string) bool {
	if hasPowerShellEnvPrefix(key) {
		key = stripEnvPrefix(key)
	}
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		ch := key[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func unwrapEnvAssignmentValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	if strings.EqualFold(s, "$null") {
		return ""
	}
	return s
}

func isPowerShellNullExpr(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "$null")
}

func isStaticPowerShellEnvRHS(rawVal string) (string, bool) {
	s := strings.TrimSpace(rawVal)
	if s == "" {
		return "", false
	}
	if s[0] == '\'' {
		var buf strings.Builder
		for i := 1; i < len(s); i++ {
			ch := s[i]
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					buf.WriteByte('\'')
					i++
					continue
				}
				if i == len(s)-1 {
					return buf.String(), true
				}
				return "", false
			}
			buf.WriteByte(ch)
		}
		return "", false
	}
	if s[0] == '"' {
		var buf strings.Builder
		for i := 1; i < len(s); i++ {
			ch := s[i]
			if ch == '`' {
				if i+1 >= len(s) {
					return "", false
				}
				buf.WriteByte(unescapePSChar(s[i+1]))
				i++
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				buf.WriteByte('"')
				i++
				continue
			}
			if ch == '$' && (isDollarVarStart(s, i) || (i+1 < len(s) && s[i+1] == '(')) {
				return "", false
			}
			if ch == '"' {
				if i == len(s)-1 {
					return buf.String(), true
				}
				return "", false
			}
			buf.WriteByte(ch)
		}
		return "", false
	}
	if strings.ContainsAny(s, " \t\r\n'\"+$`(){},;|&<>@") {
		return "", false
	}
	return s, true
}

func parsePowerShellDollarEnvAssign(trimmed string) (shellEnvUpdate, bool) {
	low := strings.ToLower(trimmed)
	var eq int
	var lhs string
	if strings.HasPrefix(low, "${env:") {
		closeBrace := strings.IndexByte(trimmed, '}')
		if closeBrace <= len("${env:") {
			return shellEnvUpdate{}, false
		}
		rest := strings.TrimSpace(trimmed[closeBrace+1:])
		if !strings.HasPrefix(rest, "=") {
			return shellEnvUpdate{}, false
		}
		lhs = trimmed[:closeBrace+1]
		eq = strings.IndexByte(trimmed, '=')
	} else if strings.HasPrefix(low, "$env:") {
		eq = strings.IndexByte(trimmed, '=')
		if eq <= len("$env:") {
			return shellEnvUpdate{}, false
		}
		lhs = strings.TrimSpace(trimmed[:eq])
		if !isEnvAssignKey(lhs) {
			return shellEnvUpdate{}, false
		}
	} else {
		return shellEnvUpdate{}, false
	}

	rawVal := strings.TrimSpace(trimmed[eq+1:])
	name := canonicalTrackedEnvKeyWithCase(lhs, true)
	if isPowerShellNullExpr(rawVal) {
		return shellEnvUpdate{name: name, set: false, caseInsensitive: true}, true
	}
	if staticVal, ok := isStaticPowerShellEnvRHS(rawVal); ok {
		return shellEnvUpdate{
			name:            name,
			val:             staticVal,
			set:             true,
			dynamic:         false,
			caseInsensitive: true,
		}, true
	}
	return shellEnvUpdate{
		name:            name,
		val:             unwrapEnvAssignmentValue(rawVal),
		set:             true,
		dynamic:         true,
		caseInsensitive: true,
	}, true
}

var psSetEnvVarRe = regexp.MustCompile(`(?is)^(?:\[void\]\s*|\$null\s*=\s*)?\[(?:system\.)?environment\]::setenvironmentvariable\s*\((.*)\)\s*$`)

func splitCommaSeparatedExprs(inner string) ([]string, bool) {
	var args []string
	var cur strings.Builder
	var quote byte
	parenDepth := 0
	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		if quote != 0 {
			if quote == '\'' {
				if ch == '\'' && i+1 < len(inner) && inner[i+1] == '\'' {
					cur.WriteString("''")
					i++
					continue
				}
				cur.WriteByte(ch)
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if ch == '`' && i+1 < len(inner) {
				cur.WriteByte(ch)
				cur.WriteByte(inner[i+1])
				i++
				continue
			}
			if ch == '"' && i+1 < len(inner) && inner[i+1] == '"' {
				cur.WriteString(`""`)
				i++
				continue
			}
			cur.WriteByte(ch)
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '`' && i+1 < len(inner) {
			cur.WriteByte(ch)
			cur.WriteByte(inner[i+1])
			i++
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == '(' {
			parenDepth++
			cur.WriteByte(ch)
			continue
		}
		if ch == ')' {
			if parenDepth > 0 {
				parenDepth--
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == ',' && parenDepth == 0 {
			args = append(args, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if quote != 0 || parenDepth != 0 {
		return nil, false
	}
	args = append(args, strings.TrimSpace(cur.String()))
	return args, true
}

func parseEnvironmentSetEnvVar(trimmed string) ([]shellEnvUpdate, bool) {
	m := psSetEnvVarRe.FindStringSubmatch(trimmed)
	if m == nil {
		return nil, false
	}
	rawArgs, ok := splitCommaSeparatedExprs(m[1])
	if !ok || len(rawArgs) < 2 || len(rawArgs) > 3 {
		return []shellEnvUpdate{{dynamicUnknown: true, caseInsensitive: true}}, true
	}
	nameToks, nCode, _ := tokenizeSegmentForDialect(rawArgs[0], DialectPowerShell, false)
	if nCode != DenialNone || len(nameToks) != 1 || nameToks[0].hasExpand || nameToks[0].hasCmdSub || nameToks[0].val == "" {
		return []shellEnvUpdate{{dynamicUnknown: true, caseInsensitive: true}}, true
	}
	name := canonicalTrackedEnvKeyWithCase(nameToks[0].val, true)
	if len(rawArgs) == 3 {
		tgtToks, tCode, _ := tokenizeSegmentForDialect(rawArgs[2], DialectPowerShell, false)
		if tCode != DenialNone || len(tgtToks) != 1 || tgtToks[0].hasExpand || tgtToks[0].hasCmdSub {
			return []shellEnvUpdate{{name: name, set: true, dynamic: true, caseInsensitive: true}}, true
		}
	}
	if isPowerShellNullExpr(rawArgs[1]) {
		return []shellEnvUpdate{{name: name, set: false, caseInsensitive: true}}, true
	}
	if staticVal, ok := isStaticPowerShellEnvRHS(rawArgs[1]); ok {
		return []shellEnvUpdate{{
			name:            name,
			val:             staticVal,
			set:             true,
			dynamic:         false,
			caseInsensitive: true,
		}}, true
	}
	return []shellEnvUpdate{{name: name, set: true, dynamic: true, caseInsensitive: true}}, true
}

func parsePowerShellProviderEnvKey(raw string) (stripped string, isEnvProvider bool, isDynamic bool) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "env:") || strings.HasPrefix(low, "$env:") || strings.HasPrefix(low, "${env:") {
		if strings.ContainsRune(s, '$') && !strings.HasPrefix(low, "$env:") && !strings.HasPrefix(low, "${env:") {
			return "", true, true
		}
		if strings.HasPrefix(low, "$env:") && strings.Contains(s[len("$env:"):], "$") {
			return "", true, true
		}
		return stripEnvPrefix(s), true, false
	}
	return "", false, false
}

// parseStandaloneEnvUpdatesForDialect detects shell-level environment assignments or removals
// across PowerShell, POSIX, and cmd syntaxes.
func parseStandaloneEnvUpdatesForDialect(seg string, dialect ShellDialect, autoCompat bool) ([]shellEnvUpdate, bool) {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" {
		return nil, false
	}

	if dialect == DialectPowerShell || autoCompat {
		if upd, ok := parsePowerShellDollarEnvAssign(trimmed); ok {
			return []shellEnvUpdate{upd}, true
		}
		if upds, ok := parseEnvironmentSetEnvVar(trimmed); ok {
			return upds, true
		}
	}

	tokDialect := dialect
	if tokDialect == "" || tokDialect == DialectAuto {
		tokDialect = DialectPOSIX
	}
	tokens, code, _ := tokenizeSegmentForDialect(trimmed, tokDialect, autoCompat)
	if code != DenialNone || len(tokens) == 0 {
		return nil, false
	}

	var updates []shellEnvUpdate
	cmd := strings.ToLower(tokens[0].val)

	if (dialect == DialectPOSIX || autoCompat) && !tokens[0].quoted {
		switch cmd {
		case "export":
			for _, tok := range tokens[1:] {
				if eq := strings.IndexByte(tok.val, '='); eq > 0 && isEnvAssignKey(tok.val[:eq]) {
					rawVal := tok.val[eq+1:]
					ci := runtime.GOOS == "windows"
					updates = append(updates, shellEnvUpdate{
						name:            canonicalTrackedEnvKeyWithCase(tok.val[:eq], ci),
						val:             unwrapEnvAssignmentValue(rawVal),
						set:             true,
						dynamic:         tok.hasExpand || tok.hasCmdSub || valueHasDynamicExpansion(rawVal),
						caseInsensitive: ci,
					})
				}
			}
			return updates, len(updates) > 0
		case "unset":
			for _, tok := range tokens[1:] {
				if isEnvAssignKey(tok.val) {
					ci := runtime.GOOS == "windows"
					updates = append(updates, shellEnvUpdate{
						name:            canonicalTrackedEnvKeyWithCase(tok.val, ci),
						set:             false,
						caseInsensitive: ci,
					})
				}
			}
			return updates, len(updates) > 0
		}
	}

	if (dialect == DialectCmd || autoCompat) && !tokens[0].quoted && cmd == "set" {
		if len(tokens) >= 2 {
			rawRest := strings.TrimSpace(trimmed[len(tokens[0].val):])
			if eq := strings.IndexByte(tokens[1].val, '='); eq > 0 && isEnvAssignKey(tokens[1].val[:eq]) {
				name := canonicalTrackedEnvKeyWithCase(tokens[1].val[:eq], true)
				rawVal := tokens[1].val[eq+1:]
				if len(tokens) > 2 {
					if rawEq := strings.IndexByte(rawRest, '='); rawEq > 0 {
						rawVal = rawRest[rawEq+1:]
					}
				}
				return []shellEnvUpdate{{
					name:            name,
					val:             unwrapEnvAssignmentValue(rawVal),
					set:             true,
					dynamic:         tokens[1].hasExpand || valueHasDynamicExpansionForDialect(rawVal, DialectCmd),
					caseInsensitive: true,
				}}, true
			}
		}
		return nil, false
	}

	if (dialect == DialectPowerShell || autoCompat) && !tokens[0].quoted {
		psToks, psCode, _ := tokenizeSegmentForDialect(trimmed, DialectPowerShell, false)
		if psCode == DenialNone && len(psToks) > 0 {
			switch cmd {
			case "set-item", "si", "new-item", "ni":
				var pathTok *shellToken
				var nameTok *shellToken
				var valTok *shellToken
				var pos []shellToken
				for k := 1; k < len(psToks); k++ {
					t := psToks[k]
					if !t.leadQuoted() && strings.HasPrefix(t.val, "-") {
						low := strings.ToLower(t.val)
						flagName := low
						colonVal := ""
						hasColon := false
						if ci := strings.IndexByte(low, ':'); ci > 0 {
							flagName = low[:ci]
							colonVal = t.val[ci+1:]
							hasColon = true
						}
						takeArg := func() (shellToken, bool) {
							if hasColon {
								rawAfterColon := colonVal
								if rawCi := strings.IndexByte(t.raw, ':'); rawCi > 0 {
									rawAfterColon = t.raw[rawCi+1:]
								}
								return shellToken{val: colonVal, raw: rawAfterColon, hasExpand: valueHasDynamicExpansion(colonVal)}, true
							}
							if k+1 >= len(psToks) {
								return shellToken{}, false
							}
							k++
							return psToks[k], true
						}
						switch flagName {
						case "-path", "-literalpath", "-lp", "-pspath":
							if v, ok := takeArg(); ok {
								pathTok = &v
							}
						case "-name":
							if v, ok := takeArg(); ok {
								nameTok = &v
							}
						case "-value", "-v":
							if v, ok := takeArg(); ok {
								valTok = &v
							}
						case "-itemtype", "-type", "-erroraction", "-ea", "-warningaction", "-credential", "-confirm", "-whatif":
							if !hasColon && (flagName == "-itemtype" || flagName == "-type" || flagName == "-erroraction" || flagName == "-ea" || flagName == "-warningaction" || flagName == "-credential") && k+1 < len(psToks) {
								k++
							}
						case "-force", "-passthru":
						}
						continue
					}
					pos = append(pos, t)
				}
				if pathTok == nil && len(pos) > 0 {
					pathTok = &pos[0]
					pos = pos[1:]
				}
				if valTok == nil && len(pos) > 0 {
					valTok = &pos[0]
				}
				if pathTok == nil {
					return nil, false
				}
				targetPath := pathTok.val
				if nameTok != nil && strings.EqualFold(strings.TrimRight(strings.ToLower(targetPath), `/\`), "env:") {
					targetPath = "Env:" + nameTok.val
				}
				stripped, isEnvProv, isDynPath := parsePowerShellProviderEnvKey(targetPath)
				if !isEnvProv {
					// If canonical env key matches directly without Env: (legacy compatibility), allow only if static
					if canonicalGitEnvKeyWithCase(targetPath, true) == "" &&
						canonicalGitConfigEnvKeyWithCase(targetPath, true) == "" &&
						canonicalOverrideTokenEnvKeyWithCase(targetPath, true) == "" {
						return nil, false
					}
					stripped = stripEnvPrefix(targetPath)
				}
				if isDynPath || pathTok.hasExpand || pathTok.hasCmdSub || (nameTok != nil && (nameTok.hasExpand || nameTok.hasCmdSub)) {
					return []shellEnvUpdate{{dynamicUnknown: true, caseInsensitive: true}}, true
				}
				key := canonicalTrackedEnvKeyWithCase(stripped, true)
				if valTok == nil {
					if cmd == "new-item" || cmd == "ni" {
						return []shellEnvUpdate{{name: key, val: "", set: true, caseInsensitive: true}}, true
					}
					return nil, false
				}
				if isPowerShellNullExpr(valTok.raw) || isPowerShellNullExpr(valTok.val) {
					return []shellEnvUpdate{{name: key, set: false, caseInsensitive: true}}, true
				}
				rawExpr := valTok.raw
				if rawExpr == "" {
					rawExpr = valTok.val
				}
				if staticVal, ok := isStaticPowerShellEnvRHS(rawExpr); ok && len(pos) <= 1 && !valTok.hasExpand && !valTok.hasCmdSub && !valTok.isParenExpr {
					return []shellEnvUpdate{{
						name:            key,
						val:             staticVal,
						set:             true,
						dynamic:         false,
						caseInsensitive: true,
					}}, true
				}
				return []shellEnvUpdate{{
					name:            key,
					val:             valTok.val,
					set:             true,
					dynamic:         true,
					caseInsensitive: true,
				}}, true

			case "remove-item", "ri", "clear-item", "cli", "del", "rm", "erase":
				var pathToks []shellToken
				for k := 1; k < len(psToks); k++ {
					t := psToks[k]
					if !t.leadQuoted() && strings.HasPrefix(t.val, "-") {
						low := strings.ToLower(t.val)
						flagName := low
						colonVal := ""
						hasColon := false
						if ci := strings.IndexByte(low, ':'); ci > 0 {
							flagName = low[:ci]
							colonVal = t.val[ci+1:]
							hasColon = true
						}
						switch flagName {
						case "-path", "-literalpath", "-lp", "-pspath":
							if hasColon {
								pathToks = append(pathToks, shellToken{val: colonVal, hasExpand: valueHasDynamicExpansion(colonVal)})
							} else if k+1 < len(psToks) {
								k++
								pathToks = append(pathToks, psToks[k])
							}
						case "-erroraction", "-ea", "-include", "-exclude", "-filter", "-credential":
							if !hasColon && k+1 < len(psToks) {
								k++
							}
						}
						continue
					}
					pathToks = append(pathToks, t)
				}
				flatPaths, ok := flattenStartProcessArgs(pathToks)
				if !ok {
					flatPaths = pathToks
				}
				var remUpdates []shellEnvUpdate
				for _, pt := range flatPaths {
					stripped, isEnvProv, isDynPath := parsePowerShellProviderEnvKey(pt.val)
					if !isEnvProv {
						if canonicalGitEnvKeyWithCase(pt.val, true) == "" &&
							canonicalGitConfigEnvKeyWithCase(pt.val, true) == "" &&
							canonicalOverrideTokenEnvKeyWithCase(pt.val, true) == "" {
							continue
						}
						stripped = stripEnvPrefix(pt.val)
					}
					if isDynPath || pt.hasExpand || pt.hasCmdSub {
						remUpdates = append(remUpdates, shellEnvUpdate{dynamicUnknown: true, caseInsensitive: true})
						continue
					}
					remUpdates = append(remUpdates, shellEnvUpdate{
						name:            canonicalTrackedEnvKeyWithCase(stripped, true),
						set:             false,
						caseInsensitive: true,
					})
				}
				if len(remUpdates) > 0 {
					return remUpdates, true
				}
				return nil, false
			}
		}
	}

	if dialect == DialectPOSIX || autoCompat {
		allAssign := true
		for _, tok := range tokens {
			if tok.leadQuoted() {
				allAssign = false
				break
			}
			eq := strings.IndexByte(tok.val, '=')
			if eq <= 0 || !isEnvAssignKey(tok.val[:eq]) {
				allAssign = false
				break
			}
			rawName := tok.val[:eq]
			ci := runtime.GOOS == "windows" || hasPowerShellEnvPrefix(rawName)
			rawVal := tok.val[eq+1:]
			updates = append(updates, shellEnvUpdate{
				name:            canonicalTrackedEnvKeyWithCase(rawName, ci),
				val:             unwrapEnvAssignmentValue(rawVal),
				set:             true,
				dynamic:         tok.hasExpand || tok.hasCmdSub || valueHasDynamicExpansion(rawVal),
				caseInsensitive: ci,
			})
		}
		if allAssign && len(updates) > 0 {
			return updates, true
		}
	}
	return nil, false
}

func parseStandaloneEnvUpdates(seg string) ([]shellEnvUpdate, bool) {
	return parseStandaloneEnvUpdatesForDialect(seg, DialectPOSIX, true)
}

func resolveConfigEnvSpec(specArg string, segEnv map[string]trackedEnvValue, ignoreProcEnv bool, caseInsensitive bool) (override string, ok bool, errMsg string) {
	eq := strings.IndexByte(specArg, '=')
	if eq <= 0 || eq+1 >= len(specArg) {
		return "", false, fmt.Sprintf("CrossVerify push gate: malformed --config-env specification %q; failing closed.", specArg)
	}
	key := strings.TrimSpace(specArg[:eq])
	envName := strings.TrimSpace(specArg[eq+1:])
	if key == "" || envName == "" {
		return "", false, fmt.Sprintf("CrossVerify push gate: malformed --config-env specification %q; failing closed.", specArg)
	}
	var val string
	found := false
	if b, tracked := lookupTrackedEnv(segEnv, envName, caseInsensitive); tracked {
		if !b.set {
			return "", false, fmt.Sprintf("CrossVerify push gate: --config-env %q references unset environment variable %q; failing closed.", key, envName)
		}
		if b.dynamic {
			return "", false, fmt.Sprintf("CrossVerify push gate: --config-env %q references dynamically assigned environment variable %q; failing closed.", key, envName)
		}
		val = b.val
		found = true
	} else if !ignoreProcEnv {
		val, found = os.LookupEnv(envName)
	}
	if !found {
		return "", false, fmt.Sprintf("CrossVerify push gate: --config-env %q references unset environment variable %q; failing closed.", key, envName)
	}
	if strings.ContainsRune(val, '\x00') {
		return "", false, fmt.Sprintf("CrossVerify push gate: --config-env %q value contains NUL byte; failing closed.", key)
	}
	kv := key + "=" + val
	if isTrackedGitConfigOverride(kv) {
		return kv, true, ""
	}
	return "", false, ""
}

func canonicalGitConfigEnvKeyWithCase(key string, caseInsensitive bool) string {
	k := stripEnvPrefix(key)
	if caseInsensitive || hasPowerShellEnvPrefix(key) {
		k = strings.ToUpper(k)
	}
	switch k {
	case "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
		"HOME", "XDG_CONFIG_HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH":
		return k
	}
	if strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") {
		return k
	}
	return ""
}

func canonicalGitConfigEnvKey(key string) string {
	return canonicalGitConfigEnvKeyWithCase(key, runtime.GOOS == "windows")
}

func canonicalTrackedEnvKeyWithCase(key string, caseInsensitive bool) string {
	stripped := stripEnvPrefix(key)
	if canon := canonicalGitConfigEnvKeyWithCase(key, caseInsensitive); canon != "" {
		return canon
	}
	if canon := canonicalGitEnvKeyWithCase(key, caseInsensitive); canon != "" {
		return canon
	}
	if canon := canonicalOverrideTokenEnvKeyWithCase(key, caseInsensitive); canon != "" {
		return canon
	}
	if caseInsensitive {
		return strings.ToUpper(stripped)
	}
	return stripped
}

func canonicalTrackedEnvKey(key string) string {
	return canonicalTrackedEnvKeyWithCase(key, runtime.GOOS == "windows")
}

func isGitConfigEnvKey(key string) bool {
	return canonicalGitConfigEnvKeyWithCase(key, runtime.GOOS == "windows") != ""
}

func extractGitConfigEnvState(segEnv map[string]trackedEnvValue, caseInsensitive bool) (overrides map[string]string, unsets map[string]bool, errMsg string) {
	for rawKey, b := range segEnv {
		up := canonicalGitConfigEnvKeyWithCase(rawKey, caseInsensitive || runtime.GOOS == "windows")
		if up == "" {
			continue
		}
		if b.dynamic {
			return nil, nil, fmt.Sprintf("CrossVerify push gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", up)
		}
		if !b.set {
			if unsets == nil {
				unsets = map[string]bool{}
			}
			unsets[up] = true
			continue
		}
		if strings.ContainsRune(b.val, '\x00') {
			return nil, nil, fmt.Sprintf("CrossVerify push gate: environment variable %s contains invalid NUL byte; failing closed.", up)
		}
		if overrides == nil {
			overrides = map[string]string{}
		}
		overrides[up] = b.val
	}
	return overrides, unsets, ""
}

func isIncludePathConfigKey(lowKey string) bool {
	return lowKey == "include.path" || (strings.HasPrefix(lowKey, "includeif.") && strings.HasSuffix(lowKey, ".path"))
}

func isContextAffectingGitConfigKey(lowKey string) bool {
	switch lowKey {
	case "core.worktree", "core.bare", "core.filemode",
		"core.ignorecase", "core.precomposeunicode", "core.symlinks",
		"core.autocrlf", "core.eol", "core.safecrlf",
		"core.excludesfile", "core.attributesfile",
		"core.fsmonitor", "core.untrackedcache", "core.splitindex",
		"core.hookspath", "core.quotepath", "core.repositoryformatversion":
		return true
	}
	return strings.HasPrefix(lowKey, "extensions.")
}

func isBooleanContextGitConfigKey(lowKey string) bool {
	switch lowKey {
	case "core.bare", "core.filemode", "core.ignorecase", "core.precomposeunicode",
		"core.symlinks", "core.fsmonitor", "core.untrackedcache", "core.splitindex", "core.quotepath":
		return true
	}
	return false
}

func isTrackedGitConfigOverride(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return false
	}
	lowKey := strings.ToLower(strings.TrimSpace(kv[:eq]))
	return isAllowedPushConfigOverride(kv) || isContextAffectingGitConfigKey(lowKey)
}

func normalizePushConfigOverride(raw string) (kv string, allowed bool, errMsg string) {
	if eq := strings.IndexByte(raw, '='); eq >= 0 {
		if eq == 0 {
			return "", false, ""
		}
		if isTrackedGitConfigOverride(raw) {
			return raw, true, ""
		}
		return "", false, ""
	}
	trimmed := strings.TrimSpace(raw)
	lowKey := strings.ToLower(trimmed)
	if lowKey == "push.followtags" || (strings.HasPrefix(lowKey, "remote.") && strings.HasSuffix(lowKey, ".mirror")) || isBooleanContextGitConfigKey(lowKey) {
		return trimmed + "=true", true, ""
	}
	if lowKey == "push.default" || lowKey == "remote.pushdefault" ||
		isIncludePathConfigKey(lowKey) ||
		isContextAffectingGitConfigKey(lowKey) ||
		(strings.HasPrefix(lowKey, "remote.") && (strings.HasSuffix(lowKey, ".push") || strings.HasSuffix(lowKey, ".pushurl"))) ||
		(strings.HasPrefix(lowKey, "branch.") && (strings.HasSuffix(lowKey, ".remote") || strings.HasSuffix(lowKey, ".pushremote"))) {
		return "", false, fmt.Sprintf("CrossVerify gate: valueless `-c %s` override cannot be resolved unambiguously; failing closed.", trimmed)
	}
	return "", false, ""
}

func isAllowedPushConfigOverride(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return false
	}
	lowKey := strings.ToLower(strings.TrimSpace(kv[:eq]))
	return strings.HasPrefix(lowKey, "push.") ||
		strings.HasPrefix(lowKey, "remote.") ||
		strings.HasPrefix(lowKey, "branch.") ||
		isIncludePathConfigKey(lowKey)
}

func isMutatingGitSubcommand(subcmd string, args []string) bool {
	switch strings.ToLower(subcmd) {
	case "commit", "merge", "rebase", "reset", "cherry-pick", "revert", "am", "pull", "fetch", "update-ref":
		return true
	case "tag":
		readOnly := false
		mutating := false
		pos := 0
		takesVal := func(f string) bool {
			switch f {
			case "-m", "--message", "-F", "--file", "-u", "--local-user", "--cleanup",
				"--sort", "--format", "--color", "--contains", "--no-contains",
				"--merged", "--no-merged", "--points-at", "-n":
				return true
			}
			return false
		}
		afterDash := false
		for i := 0; i < len(args); i++ {
			tok := strings.Trim(args[i], `"'`)
			if afterDash {
				pos++
				continue
			}
			if tok == "--" {
				afterDash = true
				continue
			}
			switch tok {
			case "-a", "--annotate", "-s", "--sign", "-f", "--force", "-d", "--delete",
				"-m", "--message", "-F", "--file", "-u", "--local-user", "--create-reflog", "-e", "--edit":
				mutating = true
			case "-l", "--list", "-v", "--verify", "--contains", "--no-contains",
				"--merged", "--no-merged", "--points-at":
				readOnly = true
			}
			if takesVal(tok) {
				i++
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			pos++
		}
		if mutating {
			return true
		}
		if readOnly {
			return false
		}
		return pos > 0
	case "branch":
		readOnly := false
		mutating := false
		pos := 0
		takesVal := func(f string) bool {
			switch f {
			case "--contains", "--no-contains", "--merged", "--no-merged", "--points-at",
				"--sort", "--format", "--color", "--abbrev", "-u", "--set-upstream-to":
				return true
			}
			return false
		}
		afterDash := false
		for i := 0; i < len(args); i++ {
			tok := strings.Trim(args[i], `"'`)
			if afterDash {
				pos++
				continue
			}
			if tok == "--" {
				afterDash = true
				continue
			}
			switch tok {
			case "-d", "-D", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy",
				"-f", "--force", "-u", "--set-upstream-to", "--unset-upstream", "--edit-description",
				"--create-reflog", "-t", "--track":
				mutating = true
			case "-l", "--list", "-a", "--all", "-r", "--remotes", "--show-current",
				"--contains", "--no-contains", "--merged", "--no-merged", "--points-at":
				readOnly = true
			}
			if takesVal(tok) {
				i++
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			pos++
		}
		if mutating {
			return true
		}
		if readOnly {
			return false
		}
		return pos > 0
	default:
		return false
	}
}

func parseGitGateTargets(cmdLine, baseDir string) []commitTarget {
	return ParseCommand(cmdLine, baseDir).Targets
}

// ParseCommand parses cmdLine in DialectAuto using baseDir as initial working directory.
func ParseCommand(cmdLine, baseDir string) ParseResult {
	return ParseCommandWithContext(cmdLine, ParseContext{
		BaseDir:     baseDir,
		HostDialect: DialectAuto,
	})
}

func hasSingleQuotedAmpOrPipe(cmdLine string) bool {
	var quote byte
	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if quote == '\'' {
			if ch == '\'' {
				quote = 0
			} else if ch == '&' || ch == '|' {
				return true
			}
			continue
		}
		if quote == '"' {
			if ch == '\\' && i+1 < len(cmdLine) && (cmdLine[i+1] == '"' || cmdLine[i+1] == '\\') {
				i++
				continue
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
		}
	}
	return false
}

func hasCmdSensitiveSyntax(cmdLine string) bool {
	if strings.ContainsRune(cmdLine, '^') || hasPercentVarPattern(cmdLine) {
		return true
	}
	trimmed := strings.TrimSpace(cmdLine)
	if strings.HasPrefix(trimmed, "@") {
		return true
	}
	return hasSingleQuotedAmpOrPipe(cmdLine)
}

func isExplicitWrapperNativeSyntax(cmdLine string, targetDialect ShellDialect) bool {
	segs, segCode, _ := splitSegmentsForDialectWithCompat(cmdLine, targetDialect, true)
	if segCode != DenialNone || len(segs) != 1 {
		return false
	}
	firstSeg := strings.TrimSpace(segs[0].text)
	toks, code, _ := tokenizeSegmentForDialect(firstSeg, targetDialect, false)
	if code != DenialNone || len(toks) == 0 {
		return false
	}
	exe := exeBaseName(toks[0].val)
	switch targetDialect {
	case DialectPOSIX:
		return (exe == "sh" || exe == "sh.exe" || exe == "bash" || exe == "bash.exe" ||
			exe == "zsh" || exe == "zsh.exe" || exe == "dash" || exe == "dash.exe") &&
			strings.Contains(firstSeg, `\"`)
	case DialectPowerShell:
		return (exe == "pwsh" || exe == "pwsh.exe" || exe == "powershell" || exe == "powershell.exe") &&
			strings.Contains(firstSeg, "`\"")
	}
	return false
}

func sameExistingDir(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	ia, errA := os.Stat(a)
	if errA != nil || !ia.IsDir() {
		return false
	}
	ib, errB := os.Stat(b)
	if errB != nil || !ib.IsDir() {
		return false
	}
	return os.SameFile(ia, ib)
}

func sameTargetWorkDir(a, b string) bool {
	if a == b {
		return true
	}
	return sameExistingDir(a, b)
}

func sameTargetCore(a, b commitTarget) bool {
	if a.action != b.action ||
		!sameTargetWorkDir(a.workDir, b.workDir) ||
		a.gitDir != b.gitDir ||
		a.workTree != b.workTree ||
		a.indexFile != b.indexFile ||
		a.mutatedBeforePush != b.mutatedBeforePush ||
		a.partialPathspecs != b.partialPathspecs ||
		a.overrideToken != b.overrideToken ||
		a.pushDeleteOnly != b.pushDeleteOnly ||
		a.configEnvIgnoreProc != b.configEnvIgnoreProc ||
		a.configEnvErr != b.configEnvErr {
		return false
	}
	if len(a.gitCSteps) != len(b.gitCSteps) {
		return false
	}
	for i := range a.gitCSteps {
		if a.gitCSteps[i] != b.gitCSteps[i] {
			return false
		}
	}
	if len(a.targetRefs) != len(b.targetRefs) {
		return false
	}
	for i := range a.targetRefs {
		if a.targetRefs[i] != b.targetRefs[i] {
			return false
		}
	}
	if len(a.configOverrides) != len(b.configOverrides) {
		return false
	}
	for i := range a.configOverrides {
		if a.configOverrides[i] != b.configOverrides[i] {
			return false
		}
	}
	if len(a.configEnvOverrides) != len(b.configEnvOverrides) {
		return false
	}
	for k, v := range a.configEnvOverrides {
		if bv, ok := b.configEnvOverrides[k]; !ok || bv != v {
			return false
		}
	}
	if len(a.configEnvUnset) != len(b.configEnvUnset) {
		return false
	}
	for k, v := range a.configEnvUnset {
		if b.configEnvUnset[k] != v {
			return false
		}
	}
	if a.pushSpec.remote != b.pushSpec.remote ||
		a.pushSpec.hasAll != b.pushSpec.hasAll ||
		a.pushSpec.hasTags != b.pushSpec.hasTags ||
		a.pushSpec.hasMirror != b.pushSpec.hasMirror ||
		a.pushSpec.hasDelete != b.pushSpec.hasDelete ||
		a.pushSpec.followTags != b.pushSpec.followTags ||
		a.pushSpec.deleteOnly != b.pushSpec.deleteOnly ||
		a.pushSpec.implicit != b.pushSpec.implicit ||
		a.pushSpec.invalidErr != b.pushSpec.invalidErr {
		return false
	}
	return true
}

func targetsEqual(a, b []commitTarget) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameTargetCore(a[i], b[i]) {
			return false
		}
	}
	return true
}

func isWordIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func containsWordFolded(haystack, word string, allowDashPrefix bool) bool {
	start := 0
	for {
		idx := strings.Index(haystack[start:], word)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || (!isWordIdentByte(haystack[abs-1]) && (allowDashPrefix || haystack[abs-1] != '-'))
		rightIdx := abs + len(word)
		rightOK := rightIdx >= len(haystack) || !isWordIdentByte(haystack[rightIdx])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func stripOuterWrapperToken(cmdLine string) string {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return trimmed
	}
	// If command starts with an unquoted outer shell wrapper (sh/bash/pwsh/powershell),
	// inspect the remainder so the outer wrapper name alone does not trigger itself.
	ws := strings.IndexAny(trimmed, " \t\r\n")
	if ws <= 0 {
		return trimmed
	}
	first := exeBaseName(trimmed[:ws])
	if first == "sh" || first == "sh.exe" || first == "bash" || first == "bash.exe" ||
		first == "zsh" || first == "zsh.exe" || first == "dash" || first == "dash.exe" ||
		first == "pwsh" || first == "pwsh.exe" || first == "powershell" || first == "powershell.exe" {
		return strings.TrimSpace(trimmed[ws:])
	}
	return trimmed
}

func containsSensitiveTokenWord(cmdLine string) bool {
	low := strings.ToLower(stripOuterWrapperToken(cmdLine))
	deobf := strings.Map(func(r rune) rune {
		switch r {
		case '\\', '`', '^', '\'', '"', '\r', '\n':
			return -1
		}
		return r
	}, low)
	for _, s := range []string{low, deobf} {
		for _, kw := range []string{
			"git", "crossverify", "eval", "iex", "invoke-expression", "invoke-command", "icm",
			"start-process", "saps", "sudo", "set-item", "new-item",
		} {
			if strings.Contains(s, kw) {
				return true
			}
		}
		for _, cmdKw := range []string{
			"env", "sh", "bash", "zsh", "dash", "pwsh", "powershell", "cmd",
			"timeout", "exec", "command", "nohup", "nice", "stdbuf", "script",
		} {
			if containsWordFolded(s, cmdKw, false) {
				return true
			}
		}
	}
	return false
}

func reconcileAutoDialectResults(cmdLine string, posixRes, psRes ParseResult, hasCmd bool, cmdRes ParseResult) ParseResult {
	results := []ParseResult{posixRes, psRes}
	if hasCmd {
		results = append(results, cmdRes)
	}
	for _, r := range results {
		if r.ForbiddenCmd != "" {
			r.Dialect = DialectAuto
			return r
		}
	}

	// Handle explicit single-dialect outer shell wrapper using its own escape syntax (`\"` for sh/bash, `` `" `` for pwsh).
	if !hasCmd {
		if posixRes.Status != ParseUnsupported && isExplicitWrapperNativeSyntax(cmdLine, DialectPOSIX) {
			if (psRes.Status == ParseUnsupported && psRes.UnsupportedCode == DenialSyntaxUnclosedQuote &&
				(posixRes.Status == ParseOKGated || !containsSensitiveTokenWord(cmdLine))) ||
				(psRes.Status == posixRes.Status && targetsEqual(posixRes.Targets, psRes.Targets)) {
				posixRes.Dialect = DialectAuto
				return posixRes
			}
		}
		if psRes.Status != ParseUnsupported && isExplicitWrapperNativeSyntax(cmdLine, DialectPowerShell) {
			if (posixRes.Status == ParseUnsupported && posixRes.UnsupportedCode == DenialSyntaxUnclosedQuote &&
				(psRes.Status == ParseOKGated || !containsSensitiveTokenWord(cmdLine))) ||
				(posixRes.Status == psRes.Status && targetsEqual(psRes.Targets, posixRes.Targets)) {
				psRes.Dialect = DialectAuto
				return psRes
			}
		}
	}

	var firstUnsupported *ParseResult
	allUnsupportedSame := true
	for idx := range results {
		r := &results[idx]
		if r.Status == ParseUnsupported {
			if firstUnsupported == nil {
				firstUnsupported = r
			} else if r.UnsupportedCode != firstUnsupported.UnsupportedCode {
				allUnsupportedSame = false
			}
		}
	}
	if firstUnsupported != nil {
		// Check if ALL dialects returned ParseUnsupported with the same code
		allUnsupported := true
		for _, r := range results {
			if r.Status != ParseUnsupported {
				allUnsupported = false
				break
			}
		}
		if allUnsupported && allUnsupportedSame {
			out := *firstUnsupported
			out.Dialect = DialectAuto
			return out
		}
		if allUnsupported {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: firstUnsupported.UnsupportedCode,
				UnsupportedErr:  firstUnsupported.UnsupportedErr,
			}
		}
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         DialectAuto,
			UnsupportedCode: DenialSyntaxDialectAmbiguity,
			UnsupportedErr:  fmt.Sprintf("CrossVerify gate: ambiguous cross-dialect command syntax (%s); failing closed.", firstUnsupported.UnsupportedErr),
		}
	}

	first := results[0]
	for _, r := range results[1:] {
		if r.Status != first.Status {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: DenialSyntaxDialectAmbiguity,
				UnsupportedErr:  "CrossVerify gate: shell dialects disagree on whether command executes gated actions; failing closed.",
			}
		}
		if first.Status == ParseOKGated && !targetsEqual(first.Targets, r.Targets) {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: DenialSyntaxDialectAmbiguity,
				UnsupportedErr:  "CrossVerify gate: shell dialects disagree on gated Git targets or target directory; failing closed.",
			}
		}
	}
	first.Dialect = DialectAuto
	return first
}

// ParseCommandWithContext parses cmdLine under the given ParseContext (BaseDir and trusted HostDialect).
func ParseCommandWithContext(cmdLine string, pctx ParseContext) ParseResult {
	dialect := pctx.HostDialect
	if dialect == "" {
		dialect = DialectAuto
	}
	if dialect != DialectAuto {
		res := parseCommandWithDialectState(cmdLine, pctx.BaseDir, dialect, false)
		res.Dialect = dialect
		return res
	}
	posixRes := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectPOSIX, true)
	psRes := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectPowerShell, true)
	hasCmd := hasCmdSensitiveSyntax(cmdLine)
	var cmdRes ParseResult
	if hasCmd {
		cmdRes = parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectCmd, true)
	}
	return reconcileAutoDialectResults(cmdLine, posixRes, psRes, hasCmd, cmdRes)
}

func parseCommandWithDialectState(cmdLine, baseDir string, dialect ShellDialect, autoCompat bool) ParseResult {
	unknownBranchTainted := false
	unknownRepoMutated := false
	return parseCommandRecursive(
		cmdLine,
		baseDir,
		os.Getenv("GIT_INDEX_FILE"),
		os.Getenv("GIT_DIR"),
		os.Getenv("GIT_WORK_TREE"),
		map[string]branchHintState{},
		&unknownBranchTainted,
		map[string]bool{},
		&unknownRepoMutated,
		map[string]string{},
		nil,
		false,
		"",
		dialect,
		autoCompat,
		strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")),
		0,
		0,
		false,
		false,
		false,
		false,
		nil,
	)
}

var psExprOperators = map[string]bool{
	"+": true, "-": true, "*": true, "/": true, "%": true, ",": true,
	"-eq": true, "-ne": true, "-gt": true, "-ge": true, "-lt": true, "-le": true,
	"-ceq": true, "-cne": true, "-cgt": true, "-cge": true, "-clt": true, "-cle": true,
	"-ieq": true, "-ine": true, "-igt": true, "-ige": true, "-ilt": true, "-ile": true,
	"-and": true, "-or": true, "-xor": true, "-band": true, "-bor": true, "-bxor": true,
	"-like": true, "-notlike": true, "-clike": true, "-ilike": true, "-cnotlike": true, "-inotlike": true,
	"-match": true, "-notmatch": true, "-cmatch": true, "-imatch": true, "-cnotmatch": true, "-inotmatch": true,
	"-replace": true, "-creplace": true, "-ireplace": true,
	"-split": true, "-csplit": true, "-isplit": true, "-join": true,
	"-contains": true, "-notcontains": true, "-ccontains": true, "-icontains": true,
	"-in": true, "-notin": true, "-cin": true, "-iin": true, "-cnotin": true, "-inotin": true,
	"-is": true, "-isnot": true, "-as": true, "-f": true, "-shl": true, "-shr": true,
}

func isPSNumberLiteral(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
		if s == "" {
			return false
		}
	}
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		hex := s[2:]
		for i := 0; i < len(hex); i++ {
			c := hex[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	sawDigit := false
	sawDot := false
	sawExp := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			sawDigit = true
			continue
		}
		if c == '.' && !sawDot && !sawExp {
			sawDot = true
			continue
		}
		if (c == 'e' || c == 'E') && sawDigit && !sawExp {
			sawExp = true
			if i+1 < len(s) && (s[i+1] == '+' || s[i+1] == '-') {
				i++
			}
			sawDigit = false
			continue
		}
		return false
	}
	return sawDigit
}

func isSafePSQuotedLiteral(raw string, allowScannedCmdSub bool) bool {
	s := strings.TrimSpace(raw)
	if len(s) < 2 {
		return false
	}
	if s[0] == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				return i == len(s)-1
			}
		}
		return false
	}
	if s[0] == '"' {
		for i := 1; i < len(s); i++ {
			if s[i] == '`' {
				if i+1 >= len(s) {
					return false
				}
				i++
				continue
			}
			if s[i] == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if s[i] == '$' && i+1 < len(s) && s[i+1] == '(' {
				if !allowScannedCmdSub {
					return false
				}
				endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
				if c != DenialNone {
					return false
				}
				i = endIdx
				continue
			}
			if s[i] == '"' {
				return i == len(s)-1
			}
		}
		return false
	}
	return false
}

func isSafePSSubExprToken(raw string) bool {
	s := strings.TrimSpace(strings.TrimSuffix(raw, ","))
	if strings.HasPrefix(s, "$(") || strings.HasPrefix(s, "@(") {
		endIdx, c, _ := consumeBalancedParen(s, 1, DialectPowerShell)
		return c == DenialNone && endIdx == len(s)-1
	}
	if strings.HasPrefix(s, "(") {
		endIdx, c, _ := consumeBalancedParen(s, 0, DialectPowerShell)
		return c == DenialNone && endIdx == len(s)-1
	}
	return false
}

func isSafePSVarName(v string, allowScannedParen bool) bool {
	if len(v) < 2 || v[0] != '$' {
		return false
	}
	pos := 1
	if v[1] == '{' {
		closeBrace := strings.IndexByte(v[2:], '}')
		if closeBrace <= 0 {
			return false
		}
		inner := v[2 : 2+closeBrace]
		if strings.ContainsAny(inner, "$(){};&|<>\"'`+-*/%") {
			return false
		}
		pos = 2 + closeBrace + 1
	} else {
		identStart := pos
		for pos < len(v) && isIdentContByte(v[pos]) {
			pos++
		}
		if pos == identStart {
			return false
		}
		if pos < len(v) && v[pos] == ':' {
			scope := strings.ToLower(v[identStart:pos])
			if scope != "env" && scope != "global" && scope != "script" && scope != "local" && scope != "private" {
				return false
			}
			pos++
			nameStart := pos
			for pos < len(v) && isIdentContByte(v[pos]) {
				pos++
			}
			if pos == nameStart {
				return false
			}
		}
	}
	for pos < len(v) {
		switch v[pos] {
		case '.':
			pos++
			propStart := pos
			for pos < len(v) && isIdentContByte(v[pos]) {
				pos++
			}
			if pos == propStart {
				return false
			}
		case '[':
			if pos+1 >= len(v) {
				return false
			}
			bracketDepth := 1
			var quote byte
			i := pos + 1
			for ; i < len(v); i++ {
				ch := v[i]
				if quote != 0 {
					if quote == '\'' {
						if ch == '\'' && i+1 < len(v) && v[i+1] == '\'' {
							i++
							continue
						}
						if ch == '\'' {
							quote = 0
						}
						continue
					}
					if ch == '`' {
						if i+1 >= len(v) {
							return false
						}
						i++
						continue
					}
					if ch == '"' && i+1 < len(v) && v[i+1] == '"' {
						i++
						continue
					}
					if ch == '$' && i+1 < len(v) && v[i+1] == '(' {
						if !allowScannedParen {
							return false
						}
						endIdx, c, _ := consumeBalancedParen(v, i+1, DialectPowerShell)
						if c != DenialNone {
							return false
						}
						i = endIdx
						continue
					}
					if ch == '"' {
						quote = 0
					}
					continue
				}
				if ch == '\'' || ch == '"' {
					quote = ch
					continue
				}
				if (ch == '$' || ch == '@') && i+1 < len(v) && v[i+1] == '(' {
					if !allowScannedParen {
						return false
					}
					endIdx, c, _ := consumeBalancedParen(v, i+1, DialectPowerShell)
					if c != DenialNone {
						return false
					}
					i = endIdx
					continue
				}
				if ch == '(' {
					if !allowScannedParen {
						return false
					}
					endIdx, c, _ := consumeBalancedParen(v, i, DialectPowerShell)
					if c != DenialNone {
						return false
					}
					i = endIdx
					continue
				}
				if ch == ')' || ch == ';' || ch == '&' || ch == '|' || ch == '<' || ch == '>' || ch == '{' || ch == '}' || ch == '`' {
					return false
				}
				if ch == '[' {
					bracketDepth++
					continue
				}
				if ch == ']' {
					bracketDepth--
					if bracketDepth == 0 {
						break
					}
				}
			}
			if quote != 0 || bracketDepth != 0 || i >= len(v) || i == pos+1 {
				return false
			}
			pos = i + 1
		default:
			return false
		}
	}
	return true
}

func isSafeStaticDotNetCall(t shellToken, allowAlreadyScannedCmdSub bool) bool {
	if t.hasExpand || ((t.hasCmdSub || len(t.cmdSubs) > 0) && !allowAlreadyScannedCmdSub) {
		return false
	}
	v := strings.TrimSpace(t.val)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, ")") {
		return false
	}
	sep := strings.Index(v, "::")
	if sep < 3 || v[sep-1] != ']' {
		return false
	}
	typePart := v[1 : sep-1]
	if typePart == "" || strings.ContainsAny(typePart, "$();&|<>\"'`") {
		return false
	}
	afterSep := v[sep+2:]
	paren := strings.IndexByte(afterSep, '(')
	if paren <= 0 {
		return false
	}
	methodName := afterSep[:paren]
	if !isIdentStartByte(methodName[0]) {
		return false
	}
	for i := 1; i < len(methodName); i++ {
		if !isIdentContByte(methodName[i]) {
			return false
		}
	}
	closeIdx, code, _ := consumeBalancedParen(afterSep, paren, DialectPowerShell)
	return code == DenialNone && closeIdx == len(afterSep)-1
}

func isSafePSCompositeToken(raw string, allowScannedParen bool) bool {
	s := strings.TrimSpace(strings.TrimSuffix(raw, ","))
	if s == "" || !allowScannedParen {
		return false
	}
	var parts []string
	start := 0
	bracketDepth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if ch == '`' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
				endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
				if c != DenialNone {
					return false
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if (ch == '$' || ch == '@') && i+1 < len(s) && s[i+1] == '(' {
			endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
			if c != DenialNone {
				return false
			}
			i = endIdx
			continue
		}
		if ch == '(' {
			endIdx, c, _ := consumeBalancedParen(s, i, DialectPowerShell)
			if c != DenialNone {
				return false
			}
			i = endIdx
			continue
		}
		if ch == '[' {
			bracketDepth++
			continue
		}
		if ch == ']' {
			if bracketDepth > 0 {
				bracketDepth--
			}
			continue
		}
		if bracketDepth == 0 && (ch == '+' || ch == '-' || ch == '*' || ch == '/' || ch == '%') {
			if i == start {
				return false
			}
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if quote != 0 || bracketDepth != 0 || start >= len(s) {
		return false
	}
	parts = append(parts, s[start:])
	for _, p := range parts {
		if p == "" {
			return false
		}
		if strings.HasPrefix(p, "$(") || strings.HasPrefix(p, "@(") || strings.HasPrefix(p, "(") {
			if !isSafePSSubExprToken(p) {
				return false
			}
			continue
		}
		if isSafePSAttachedUnaryOrCast(p, allowScannedParen) {
			continue
		}
		if strings.HasPrefix(p, "[") && strings.HasSuffix(p, ")") && isSafeStaticDotNetCall(shellToken{val: p, raw: p}, allowScannedParen) {
			continue
		}
		if p[0] == '\'' || p[0] == '"' {
			if !isSafePSQuotedLiteral(p, allowScannedParen) {
				return false
			}
			continue
		}
		if !isSafePSVarName(p, allowScannedParen) && !isPSNumberLiteral(p) {
			return false
		}
	}
	return true
}

func isSafePSValueToken(t shellToken, allowAlreadyScannedCmdSub bool) bool {
	if t.isBlock {
		return false
	}
	if (t.hasCmdSub || len(t.cmdSubs) > 0) && !allowAlreadyScannedCmdSub {
		return false
	}
	if !t.leadQuoted() && (t.val == "&" || t.val == "." || t.val == "|") {
		return false
	}
	if len(t.commaElems) > 0 {
		nonEmpty := 0
		for _, ce := range t.commaElems {
			if ce.val == "" && !ce.quoted {
				continue
			}
			nonEmpty++
			if !isSafePSValueToken(ce, allowAlreadyScannedCmdSub) {
				return false
			}
		}
		return nonEmpty > 0
	}
	if t.isParenExpr {
		return !strings.HasPrefix(t.val, "(") || allowAlreadyScannedCmdSub
	}
	if t.leadQuoted() {
		rawCheck := strings.TrimSuffix(strings.TrimSpace(t.raw), ",")
		if rawCheck != "" {
			if isSafePSQuotedLiteral(rawCheck, allowAlreadyScannedCmdSub) {
				return true
			}
			return allowAlreadyScannedCmdSub && isSafePSCompositeToken(rawCheck, true)
		}
		return !strings.ContainsAny(t.val, "+()$`;|&")
	}
	v := strings.TrimSuffix(t.val, ",")
	if allowAlreadyScannedCmdSub {
		subCheck := strings.TrimSuffix(strings.TrimSpace(t.raw), ",")
		if subCheck == "" {
			subCheck = v
		}
		if isSafePSSubExprToken(subCheck) {
			return true
		}
	}
	if isSafePSVarName(v, allowAlreadyScannedCmdSub) || isPSNumberLiteral(v) || isSafeStaticDotNetCall(t, allowAlreadyScannedCmdSub) {
		return true
	}
	return allowAlreadyScannedCmdSub && t.raw != "" && isSafePSCompositeToken(t.raw, true)
}

func splitPSAttachedSubExpr(raw string) (prefix string, ok bool) {
	s := strings.TrimSpace(strings.TrimSuffix(raw, ","))
	parenIdx := strings.IndexByte(s, '(')
	if parenIdx <= 0 {
		return "", false
	}
	if strings.HasSuffix(s[:parenIdx], "$") || strings.HasSuffix(s[:parenIdx], "@") {
		parenIdx--
	}
	if parenIdx <= 0 || !isSafePSSubExprToken(s[parenIdx:]) {
		return "", false
	}
	return s[:parenIdx], true
}

func isSafePSAttachedUnaryOrCast(raw string, allowAlreadyScannedCmdSub bool) bool {
	if !allowAlreadyScannedCmdSub {
		return false
	}
	prefix, ok := splitPSAttachedSubExpr(raw)
	if !ok {
		return false
	}
	low := strings.ToLower(prefix)
	if low == "-not" || low == "-bnot" || prefix == "!" {
		return true
	}
	if strings.HasPrefix(prefix, "[") && strings.HasSuffix(prefix, "]") {
		return hasValidPSStaticTypePrefix(prefix, len(prefix), true, false, false)
	}
	return false
}

func isSafePSAttachedBinaryOp(raw string, allowAlreadyScannedCmdSub bool) bool {
	if !allowAlreadyScannedCmdSub {
		return false
	}
	prefix, ok := splitPSAttachedSubExpr(raw)
	if !ok {
		return false
	}
	return psExprOperators[strings.ToLower(prefix)]
}

func allCmdSubsCoveredByParent(parentToks, rhsToks []shellToken) bool {
	covered := make(map[string]bool)
	for _, pt := range parentToks {
		for _, cs := range pt.cmdSubs {
			covered[cs.body] = true
		}
	}
	for _, rt := range rhsToks {
		for _, cs := range rt.cmdSubs {
			if !covered[cs.body] {
				return false
			}
		}
	}
	return true
}

func evalPSSafeExprPrefix(toks []shellToken, allowAlreadyScannedCmdSub bool) (valid bool, expectOperand bool) {
	if len(toks) == 0 {
		return true, true
	}
	if len(toks) == 1 && toks[0].isBlock {
		return true, false
	}
	expectOperand = true
	for _, t := range toks {
		if t.isBlock || (!t.leadQuoted() && (t.val == "&" || t.val == "." || t.val == "|")) {
			return false, false
		}
		low := strings.ToLower(t.val)
		if expectOperand {
			if !t.leadQuoted() && (low == "-not" || low == "-bnot" || t.val == "!") {
				continue
			}
			rawCheck := t.raw
			if rawCheck == "" {
				rawCheck = t.val
			}
			if !t.leadQuoted() && isSafePSAttachedUnaryOrCast(rawCheck, allowAlreadyScannedCmdSub) {
				expectOperand = strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",")
				continue
			}
			if !isSafePSValueToken(t, allowAlreadyScannedCmdSub) {
				return false, false
			}
			if strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",") {
				expectOperand = true
			} else {
				expectOperand = false
			}
			continue
		}
		if !t.leadQuoted() && psExprOperators[low] {
			expectOperand = true
			continue
		}
		rawCheck := t.raw
		if rawCheck == "" {
			rawCheck = t.val
		}
		if !t.leadQuoted() && isSafePSAttachedBinaryOp(rawCheck, allowAlreadyScannedCmdSub) {
			expectOperand = strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",")
			continue
		}
		return false, false
	}
	return true, expectOperand
}

func isSafePowerShellExprRHS(toks []shellToken, allowAlreadyScannedCmdSub bool) bool {
	valid, expectOperand := evalPSSafeExprPrefix(toks, allowAlreadyScannedCmdSub)
	return valid && !expectOperand
}

func extractPSScalarAssignPrefix(tokens []shellToken) (rhsStartIdx int, rhsRawFirst string, matched bool) {
	if len(tokens) == 0 || tokens[0].leadQuoted() {
		return 0, "", false
	}
	t0 := tokens[0].val
	if !strings.HasPrefix(t0, "$") || hasPowerShellEnvPrefix(t0) {
		return 0, "", false
	}
	if eq := strings.IndexByte(t0, '='); eq > 1 {
		lhsName := t0[1:eq]
		if strings.HasPrefix(lhsName, "{") && strings.HasSuffix(lhsName, "}") {
			lhsName = lhsName[1 : len(lhsName)-1]
		}
		if lhsName == "" || !isEnvAssignKey(lhsName) {
			return 0, "", false
		}
		if rawEq := strings.IndexByte(tokens[0].raw, '='); rawEq >= 0 {
			rhsRawFirst = tokens[0].raw[rawEq+1:]
		} else {
			rhsRawFirst = t0[eq+1:]
		}
		return 1, rhsRawFirst, true
	}
	if len(tokens) >= 2 && !tokens[1].leadQuoted() && tokens[1].val == "=" {
		lhsName := t0[1:]
		if strings.HasPrefix(lhsName, "{") && strings.HasSuffix(lhsName, "}") {
			lhsName = lhsName[1 : len(lhsName)-1]
		}
		if lhsName == "" || !isEnvAssignKey(lhsName) {
			return 0, "", false
		}
		return 2, "", true
	}
	return 0, "", false
}

func isPowerShellScalarAssign(tokens []shellToken) (rhsStart string, isScalarLiteralOrVar bool, matched bool) {
	rhsStartIdx, rhsRawFirst, ok := extractPSScalarAssignPrefix(tokens)
	if !ok {
		return "", false, false
	}
	rhsRest := tokens[rhsStartIdx:]

	var rhsParts []string
	if rhsRawFirst != "" {
		rhsParts = append(rhsParts, rhsRawFirst)
	}
	for _, rt := range rhsRest {
		if rt.raw != "" {
			rhsParts = append(rhsParts, rt.raw)
		} else {
			rhsParts = append(rhsParts, quoteJoinArgsForDialect([]string{rt.val}, DialectPowerShell))
		}
	}
	rhsStr := strings.TrimSpace(strings.Join(rhsParts, " "))
	if rhsStr == "" {
		return "", true, true
	}
	rhsToks, code, _ := tokenizeSegmentForDialectWithMode(rhsStr, DialectPowerShell, false, psModeAssignRHS)
	if code != DenialNone {
		return rhsStr, false, true
	}
	covered := allCmdSubsCoveredByParent(tokens, rhsToks)
	return rhsStr, isSafePowerShellExprRHS(rhsToks, covered), true
}

func checkAliasConfigOverride(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	key := kv
	if eq >= 0 {
		key = kv[:eq]
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(key)), "alias.")
}

func segEnvHasAliasConfig(segEnv map[string]trackedEnvValue) bool {
	for rawKey, b := range segEnv {
		if !b.set || b.dynamic {
			continue
		}
		up := strings.ToUpper(stripEnvPrefix(rawKey))
		if strings.HasPrefix(up, "GIT_CONFIG_KEY_") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(b.val)), "alias.") {
				return true
			}
		}
		if up == "GIT_CONFIG_PARAMETERS" {
			if strings.Contains(strings.ToLower(b.val), "alias.") {
				return true
			}
		}
	}
	return false
}

func segEnvHasDynamicGitEnv(segEnv map[string]trackedEnvValue, caseInsensitive bool) string {
	for rawKey, b := range segEnv {
		canon := canonicalGitEnvKeyWithCase(rawKey, caseInsensitive || runtime.GOOS == "windows")
		if canon != "" && b.set && b.dynamic {
			return fmt.Sprintf("CrossVerify gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", canon)
		}
	}
	return ""
}

func cloneBranchHints(src map[string]branchHintState) map[string]branchHintState {
	dst := make(map[string]branchHintState, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneBoolMap(src map[string]bool) map[string]bool {
	dst := make(map[string]bool, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func mapsEqual[K comparable, V comparable](a, b map[K]V) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		if bv, ok := b[k]; !ok || av != bv {
			return false
		}
	}
	return true
}

func branchHintsEqual(a, b map[string]branchHintState) bool {
	return mapsEqual(a, b)
}

func boolMapsEqual(a, b map[string]bool) bool {
	return mapsEqual(a, b)
}

type posixGroupKind uint8

const (
	posixGroupParen posixGroupKind = '('
	posixGroupBrace posixGroupKind = '{'
	posixGroupIf    posixGroupKind = 'i'
	posixGroupLoop  posixGroupKind = 'l'
	posixGroupCase  posixGroupKind = 'c'
)

type posixGroupFrame struct {
	kind         posixGroupKind
	openSegIdx   int
	caseSawIn    bool
	openedByPipe bool
}

func hasEvenQuoteParity(s string) bool {
	return strings.Count(s, `"`)%2 == 0 && strings.Count(s, `'`)%2 == 0
}

func stripLeadingPOSIXBrace(s string) (string, bool) {
	if s == "{" {
		return "", true
	}
	if strings.HasPrefix(s, "{ ") || strings.HasPrefix(s, "{\t") {
		return strings.TrimSpace(s[1:]), true
	}
	return s, false
}

func stripTrailingPOSIXBrace(s string) (string, bool) {
	if !hasEvenQuoteParity(s) {
		return s, false
	}
	if s == "}" {
		return "", true
	}
	if strings.HasSuffix(s, " }") || strings.HasSuffix(s, "\t}") {
		return strings.TrimSpace(s[:len(s)-1]), true
	}
	if strings.HasSuffix(s, ";}") {
		return strings.TrimSpace(s[:len(s)-2]), true
	}
	return s, false
}

func cutLeadingPOSIXKeyword(s string) (kw, rest string, ok bool) {
	if s == "" || s[0] == '"' || s[0] == '\'' || s[0] == '\\' {
		return "", s, false
	}
	end := len(s)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == ' ' || ch == '\t' || ch == '(' || ch == '{' {
			end = i
			break
		}
	}
	kw = s[:end]
	switch kw {
	case "if", "then", "elif", "else", "fi",
		"for", "while", "until", "do", "done",
		"case", "in", "esac":
		return kw, strings.TrimSpace(s[end:]), true
	}
	return "", s, false
}

func hasOpenPOSIXCompound(stack []posixGroupFrame) bool {
	for _, f := range stack {
		if f.kind == posixGroupIf || f.kind == posixGroupLoop || f.kind == posixGroupCase {
			return true
		}
	}
	return false
}

func skipPOSIXQuotedOrSubst(s string, i int) (int, bool) {
	switch s[i] {
	case '\'':
		closeIdx := strings.IndexByte(s[i+1:], '\'')
		if closeIdx < 0 {
			return 0, false
		}
		return i + 1 + closeIdx + 1, true
	case '"':
		for j := i + 1; j < len(s); j++ {
			ch := s[j]
			if ch == '\\' && j+1 < len(s) {
				j++
				continue
			}
			if ch == '$' && j+1 < len(s) && s[j+1] == '(' {
				endIdx, code, _ := consumeBalancedParen(s, j+1, DialectPOSIX)
				if code != DenialNone {
					return 0, false
				}
				j = endIdx
				continue
			}
			if ch == '`' {
				endIdx, code, _ := consumeBalancedBacktick(s, j)
				if code != DenialNone {
					return 0, false
				}
				j = endIdx
				continue
			}
			if ch == '"' {
				return j + 1, true
			}
		}
		return 0, false
	case '\\':
		if i+1 < len(s) {
			return i + 2, true
		}
		return i + 1, true
	case '$':
		if i+1 < len(s) && s[i+1] == '(' {
			endIdx, code, _ := consumeBalancedParen(s, i+1, DialectPOSIX)
			if code != DenialNone {
				return 0, false
			}
			return endIdx + 1, true
		}
	case '`':
		endIdx, code, _ := consumeBalancedBacktick(s, i)
		if code != DenialNone {
			return 0, false
		}
		return endIdx + 1, true
	}
	return i + 1, true
}

func stripPOSIXCaseHeaderIn(rest string) (wordAndIn, afterIn string, sawIn bool) {
	i := 0
	for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
		i++
	}
	wordStart := i
	for i < len(rest) && rest[i] != ' ' && rest[i] != '\t' {
		next, ok := skipPOSIXQuotedOrSubst(rest, i)
		if !ok {
			return "", "", false
		}
		i = next
	}
	if i == wordStart {
		return "", "", false
	}
	for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
		i++
	}
	if !strings.HasPrefix(rest[i:], "in") {
		return "", "", false
	}
	endIn := i + 2
	if endIn < len(rest) && rest[endIn] != ' ' && rest[endIn] != '\t' && rest[endIn] != '(' {
		return "", "", false
	}
	return strings.TrimSpace(rest[:endIn]), strings.TrimSpace(rest[endIn:]), true
}

func startsWithPOSIXRedirection(s string) bool {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i < len(s) && (s[i] == '<' || s[i] == '>')
}

func stripPOSIXCasePattern(s string) (patPrefix, rest string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", false
	}
	startsWithParen := s[0] == '('
	i := 0
	if startsWithParen {
		i = 1
	}
	for i < len(s) {
		ch := s[i]
		if ch == ' ' || ch == '\t' {
			return "", "", false
		}
		if ch == '\'' || ch == '"' || ch == '\\' || ch == '`' || (ch == '$' && i+1 < len(s) && s[i+1] == '(') {
			next, stepOK := skipPOSIXQuotedOrSubst(s, i)
			if !stepOK {
				return "", "", false
			}
			i = next
			continue
		}
		if ch == ')' {
			if (startsWithParen && i == 1) || (!startsWithParen && i == 0) {
				return "", "", false
			}
			after := strings.TrimSpace(s[i+1:])
			if startsWithParen && (after == "" || startsWithPOSIXRedirection(after)) {
				return "", "", false
			}
			return s[:i+1], after, true
		}
		i++
	}
	return "", "", false
}

func matchTrailingCompoundCloser(s string, kind posixGroupKind) bool {
	switch s {
	case "fi":
		return kind == posixGroupIf
	case "done":
		return kind == posixGroupLoop
	case "esac":
		return kind == posixGroupCase
	}
	return false
}

// stripPOSIXGroupDelimiters peels leading POSIX subshell/brace/compound openers and
// trailing matching closers while tracking stack state uniformly for prepass and execution.
func stripPOSIXGroupDelimiters(
	workSeg string,
	stack []posixGroupFrame,
	segIdx int,
	pipedInto bool,
) (stripped string, nextStack []posixGroupFrame, opened []posixGroupKind, closed []posixGroupFrame, caseScanPrefixes []string) {
	cur := append([]posixGroupFrame(nil), stack...)
	for {
		workSeg = strings.TrimSpace(workSeg)
		if workSeg == "" {
			break
		}
		if len(cur) > 0 && cur[len(cur)-1].kind == posixGroupCase && cur[len(cur)-1].caseSawIn {
			if patPrefix, rest, ok := stripPOSIXCasePattern(workSeg); ok {
				caseScanPrefixes = append(caseScanPrefixes, patPrefix)
				workSeg = rest
				continue
			}
		}
		if strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") && !strings.HasPrefix(workSeg, "@(") {
			cur = append(cur, posixGroupFrame{kind: posixGroupParen, openSegIdx: segIdx})
			opened = append(opened, posixGroupParen)
			workSeg = strings.TrimSpace(workSeg[1:])
			continue
		}
		if next, ok := stripLeadingPOSIXBrace(workSeg); ok {
			cur = append(cur, posixGroupFrame{
				kind:         posixGroupBrace,
				openSegIdx:   segIdx,
				openedByPipe: pipedInto && len(opened) == 0,
			})
			opened = append(opened, posixGroupBrace)
			workSeg = next
			continue
		}
		if kw, rest, ok := cutLeadingPOSIXKeyword(workSeg); ok {
			switch kw {
			case "if":
				cur = append(cur, posixGroupFrame{
					kind:         posixGroupIf,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				})
				opened = append(opened, posixGroupIf)
				workSeg = rest
				continue
			case "while", "until":
				cur = append(cur, posixGroupFrame{
					kind:         posixGroupLoop,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				})
				opened = append(opened, posixGroupLoop)
				workSeg = rest
				continue
			case "for":
				cur = append(cur, posixGroupFrame{
					kind:         posixGroupLoop,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				})
				opened = append(opened, posixGroupLoop)
			case "case":
				f := posixGroupFrame{
					kind:         posixGroupCase,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				}
				if wordAndIn, afterIn, sawIn := stripPOSIXCaseHeaderIn(rest); sawIn {
					f.caseSawIn = true
					cur = append(cur, f)
					opened = append(opened, posixGroupCase)
					caseScanPrefixes = append(caseScanPrefixes, "case "+wordAndIn)
					workSeg = afterIn
					if workSeg != "" {
						continue
					}
				} else {
					cur = append(cur, f)
					opened = append(opened, posixGroupCase)
					caseScanPrefixes = append(caseScanPrefixes, workSeg)
					workSeg = ""
				}
			case "then", "elif", "else", "do":
				if hasOpenPOSIXCompound(cur) {
					workSeg = rest
					continue
				}
			case "in":
				if len(cur) > 0 && cur[len(cur)-1].kind == posixGroupCase && !cur[len(cur)-1].caseSawIn {
					cur[len(cur)-1].caseSawIn = true
					workSeg = rest
					if workSeg != "" {
						continue
					}
				}
			}
		}
		break
	}

	openParens := 0
	openBraces := 0
	for _, f := range cur {
		switch f.kind {
		case posixGroupParen:
			openParens++
		case posixGroupBrace:
			openBraces++
		}
	}

	type peelStep struct {
		kind   posixGroupKind
		before string
	}
	var peeled []peelStep
	cand := workSeg
	peeledParens := 0
	peeledBraces := 0
	for {
		if strings.HasSuffix(cand, ")") && hasEvenQuoteParity(cand) && peeledParens < openParens {
			peeled = append(peeled, peelStep{kind: posixGroupParen, before: cand})
			peeledParens++
			cand = strings.TrimSpace(cand[:len(cand)-1])
			continue
		}
		if next, ok := stripTrailingPOSIXBrace(cand); ok && peeledBraces < openBraces {
			peeled = append(peeled, peelStep{kind: posixGroupBrace, before: cand})
			peeledBraces++
			cand = next
			continue
		}
		break
	}

	// Match compound closer (`fi`/`done`/`esac`) if cand is literally one, then verify
	// peeled trailing `)` / `}` unwind cur in exact LIFO stack order.
	if len(cur) > 0 && matchTrailingCompoundCloser(cand, cur[len(cur)-1].kind) {
		closed = append(closed, cur[len(cur)-1])
		cur = cur[:len(cur)-1]
		cand = ""
	}
	matchedAll := true
	for idx := len(peeled) - 1; idx >= 0; idx-- {
		if len(cur) > 0 && cur[len(cur)-1].kind == peeled[idx].kind {
			closed = append(closed, cur[len(cur)-1])
			cur = cur[:len(cur)-1]
		} else {
			matchedAll = false
			break
		}
	}
	if !matchedAll {
		// Partial mismatch: keep original workSeg and stack state before peeling trailing closers.
		if len(closed) > 0 {
			// Undo only if a compound closer was popped before a mismatched peeled closer.
			for k := len(closed) - 1; k >= 0; k-- {
				cur = append(cur, closed[k])
			}
			closed = nil
		}
		cand = workSeg
	}

	return cand, cur, opened, closed, caseScanPrefixes
}

const maxSubstDepth = 16

func parseCommandRecursive(
	cmdLine, baseDir, initIndex, initGitDir, initWorkTree string,
	initHints map[string]branchHintState,
	unknownBranchTainted *bool,
	mutatedRepos map[string]bool,
	unknownRepoMutated *bool,
	repoKeyCache map[string]string,
	initEnv map[string]trackedEnvValue,
	initIgnoreEnv bool,
	initDynGitErr string,
	dialect ShellDialect,
	autoCompat bool,
	initOverrideToken string,
	depth int,
	substDepth int,
	inheritedPipedInto bool,
	inheritedInputRedir bool,
	cmdDelayedExp bool,
	initPosixPhysicalCD bool,
	onBranchSwitch func(repoKey string, repoOK bool),
) ParseResult {
	type dirStackEntry struct {
		dir     string
		tainted bool
	}
	type shellFrame struct {
		dir                    string
		indexVal               string
		gitDir                 string
		workTree               string
		envOverrides           map[string]trackedEnvValue
		ignoreProcEnv          bool
		overrideToken          string
		dynUnknownEnv          bool
		unknownDirTainted      bool
		posixPhysicalCD        bool
		posixPhysicalCDUnknown bool
		dirStack               []dirStackEntry
		dirRequiresAndChain    bool
		physCDRequiresAndChain bool
		envRequiresAndChain    bool
		touchedBranchRepos     map[string]bool
		touchedUnknownBranch   bool
	}
	curDir := baseDir
	unknownDirTainted := false
	posixPhysicalCD := initPosixPhysicalCD
	posixPhysicalCDUnknown := false
	dirRequiresAndChain := false
	physCDRequiresAndChain := false
	envRequiresAndChain := false
	sessionIndex := initIndex
	sessionGitDir := initGitDir
	sessionWorkTree := initWorkTree
	sessionBranchHints := initHints
	if sessionBranchHints == nil {
		sessionBranchHints = map[string]branchHintState{}
	}
	if mutatedRepos == nil {
		mutatedRepos = map[string]bool{}
	}
	if unknownBranchTainted == nil {
		var tmp bool
		unknownBranchTainted = &tmp
	}
	if unknownRepoMutated == nil {
		var tmp bool
		unknownRepoMutated = &tmp
	}
	sessionEnv := copyEnvMap(initEnv)
	sessionIgnoreEnv := initIgnoreEnv
	sessionOverrideToken := initOverrideToken
	sessionDynUnknownEnv := false
	var dirStack []dirStackEntry
	var subshellStack []shellFrame
	var asyncStack []shellFrame
	var posixGroupStack []posixGroupFrame
	condCompoundDepth := 0
	finalPipeCompoundDepth := 0
	var targets []commitTarget

	captureShellFrame := func() shellFrame {
		return shellFrame{
			dir:                    curDir,
			indexVal:               sessionIndex,
			gitDir:                 sessionGitDir,
			workTree:               sessionWorkTree,
			envOverrides:           copyEnvMap(sessionEnv),
			ignoreProcEnv:          sessionIgnoreEnv,
			overrideToken:          sessionOverrideToken,
			dynUnknownEnv:          sessionDynUnknownEnv,
			unknownDirTainted:      unknownDirTainted,
			posixPhysicalCD:        posixPhysicalCD,
			posixPhysicalCDUnknown: posixPhysicalCDUnknown,
			dirStack:               append([]dirStackEntry(nil), dirStack...),
			dirRequiresAndChain:    dirRequiresAndChain,
			physCDRequiresAndChain: physCDRequiresAndChain,
			envRequiresAndChain:    envRequiresAndChain,
		}
	}
	restoreShellFrame := func(top shellFrame) {
		curDir = top.dir
		sessionIndex = top.indexVal
		sessionGitDir = top.gitDir
		sessionWorkTree = top.workTree
		sessionEnv = top.envOverrides
		sessionIgnoreEnv = top.ignoreProcEnv
		sessionOverrideToken = top.overrideToken
		sessionDynUnknownEnv = top.dynUnknownEnv
		unknownDirTainted = top.unknownDirTainted
		posixPhysicalCD = top.posixPhysicalCD
		posixPhysicalCDUnknown = top.posixPhysicalCDUnknown
		dirStack = top.dirStack
		dirRequiresAndChain = top.dirRequiresAndChain
		physCDRequiresAndChain = top.physCDRequiresAndChain
		envRequiresAndChain = top.envRequiresAndChain
	}
	recordBranchSwitch := func(repoKey string, repoOK bool) {
		if onBranchSwitch != nil {
			onBranchSwitch(repoKey, repoOK)
		}
		for idx := range asyncStack {
			if repoOK {
				if asyncStack[idx].touchedBranchRepos == nil {
					asyncStack[idx].touchedBranchRepos = map[string]bool{}
				}
				asyncStack[idx].touchedBranchRepos[repoKey] = true
			} else {
				asyncStack[idx].touchedUnknownBranch = true
			}
		}
	}

	caseInsensitive := runtime.GOOS == "windows" || dialect == DialectPowerShell || dialect == DialectCmd

	applyEnv := func(idx, gd, wt *string, name, val string) {
		switch name {
		case "GIT_INDEX_FILE":
			*idx = val
		case "GIT_DIR":
			*gd = val
		case "GIT_WORK_TREE":
			*wt = val
		}
	}

	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  msg,
		}
	}

	segments, splitCode, splitErr := splitSegmentsForDialectWithCompat(cmdLine, dialect, autoCompat)
	if splitCode != DenialNone {
		return failUnsupported(splitCode, splitErr)
	}

	var asyncListStart, asyncListEnd []int
	var finalPipeStart, finalPipeEnd []int
	if dialect == DialectPOSIX && len(segments) > 0 {
		asyncListStart = make([]int, len(segments))
		asyncListEnd = make([]int, len(segments))
		finalPipeStart = make([]int, len(segments))
		finalPipeEnd = make([]int, len(segments))
		listStart := map[int]int{}
		var groupStack []posixGroupFrame
		for segIdx, seg := range segments {
			workSeg := strings.TrimSpace(seg.text)
			if workSeg == "" {
				continue
			}
			d := len(groupStack)
			isNewList := false
			if _, ok := listStart[d]; !ok {
				isNewList = true
			} else if segIdx > 0 {
				prevNext := segments[segIdx-1].nextSep
				if prevNext == ";" || prevNext == "&" {
					isNewList = true
				}
			}
			if isNewList {
				listStart[d] = segIdx
			}
			_, nextStack, opened, closed, _ := stripPOSIXGroupDelimiters(workSeg, groupStack, segIdx, seg.prevSep == "|")
			for i := range opened {
				listStart[d+i+1] = segIdx
			}
			groupStack = nextStack
			if seg.nextSep != "&" && seg.nextSep != "|" {
				for _, cf := range closed {
					if cf.openedByPipe && cf.kind != posixGroupParen {
						finalPipeStart[cf.openSegIdx]++
						finalPipeEnd[segIdx]++
					}
				}
			}
			if seg.nextSep == "&" {
				startIdx, ok := listStart[len(groupStack)]
				if !ok {
					startIdx = segIdx
				}
				asyncListStart[startIdx]++
				asyncListEnd[segIdx]++
			} else if seg.nextSep == "|" && len(closed) > 0 {
				outerClosed := closed[len(closed)-1]
				if outerClosed.kind != posixGroupParen {
					asyncListStart[outerClosed.openSegIdx]++
					asyncListEnd[segIdx]++
				}
			}
		}
	}

	scanCmdSubs := func(toks []shellToken) (forbidden *ParseResult, unsupported *ParseResult) {
		for _, t := range toks {
			for _, cs := range t.cmdSubs {
				if substDepth >= maxSubstDepth {
					u := failUnsupported(DenialSyntaxWrapperDepth, "command substitution nesting exceeded limit")
					return nil, &u
				}
				subDialect := dialect
				if cs.isBacktick {
					subDialect = DialectPOSIX
				}
				subRes := parseCommandRecursive(
					cs.body,
					curDir,
					sessionIndex,
					sessionGitDir,
					sessionWorkTree,
					sessionBranchHints,
					unknownBranchTainted,
					mutatedRepos,
					unknownRepoMutated,
					repoKeyCache,
					sessionEnv,
					sessionIgnoreEnv,
					"",
					subDialect,
					autoCompat,
					sessionOverrideToken,
					depth,
					substDepth+1,
					false,
					false,
					false,
					posixPhysicalCD && !posixPhysicalCDUnknown,
					recordBranchSwitch,
				)
				if subRes.ForbiddenCmd != "" {
					return &subRes, nil
				}
				if subRes.Status == ParseUnsupported {
					return nil, &subRes
				}
				targets = append(targets, subRes.Targets...)
			}
		}
		return nil, nil
	}

	for segIdx, seg := range segments {
		if seg.prevSep != "" && seg.prevSep != "&&" {
			for k, h := range sessionBranchHints {
				if h.requiresAndChain && !h.detached && !isProtectedTrunkBranch(h.branch) {
					sessionBranchHints[k] = branchHintState{detached: true}
				}
			}
			if dirRequiresAndChain {
				unknownDirTainted = true
				dirRequiresAndChain = false
			}
			if physCDRequiresAndChain {
				posixPhysicalCDUnknown = true
				physCDRequiresAndChain = false
			}
			if envRequiresAndChain {
				sessionDynUnknownEnv = true
				envRequiresAndChain = false
			}
		}
		pipedInto := seg.prevSep == "|" || (segIdx == 0 && inheritedPipedInto)
		isPOSIXLeftPipe := dialect == DialectPOSIX && seg.nextSep == "|"
		isPOSIXFinalPipeStage := dialect == DialectPOSIX && pipedInto && !isPOSIXLeftPipe

		workSeg := strings.TrimSpace(seg.text)
		if workSeg == "" {
			continue
		}
		if segIdx < len(asyncListStart) {
			for k := 0; k < asyncListStart[segIdx]; k++ {
				asyncStack = append(asyncStack, captureShellFrame())
			}
		}
		if segIdx < len(finalPipeStart) {
			finalPipeCompoundDepth += finalPipeStart[segIdx]
		}
		trailingParens := 0
		if dialect == DialectPOSIX {
			var opened []posixGroupKind
			var closed []posixGroupFrame
			var caseScanPrefixes []string
			workSeg, posixGroupStack, opened, closed, caseScanPrefixes = stripPOSIXGroupDelimiters(workSeg, posixGroupStack, segIdx, seg.prevSep == "|")
			for _, okKind := range opened {
				switch okKind {
				case posixGroupParen:
					subshellStack = append(subshellStack, captureShellFrame())
				case posixGroupIf, posixGroupLoop, posixGroupCase:
					condCompoundDepth++
				}
			}
			for _, cf := range closed {
				switch cf.kind {
				case posixGroupParen:
					trailingParens++
				case posixGroupIf, posixGroupLoop, posixGroupCase:
					condCompoundDepth--
				}
			}
			for _, cp := range caseScanPrefixes {
				cpToks, cpCode, cpErr := tokenizeSegmentForDialect(cp, dialect, autoCompat)
				if cpCode != DenialNone {
					return failUnsupported(cpCode, cpErr)
				}
				if forb, unsup := scanCmdSubs(cpToks); forb != nil {
					return *forb
				} else if unsup != nil {
					return *unsup
				}
			}
		} else {
			for {
				if dialect == DialectCmd {
					workSeg = stripCmdEchoPrefix(workSeg)
				}
				if strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") && !strings.HasPrefix(workSeg, "@(") {
					subshellStack = append(subshellStack, captureShellFrame())
					workSeg = strings.TrimSpace(workSeg[1:])
					continue
				}
				break
			}
			for strings.HasSuffix(workSeg, ")") {
				if strings.Count(workSeg, `"`)%2 != 0 || strings.Count(workSeg, `'`)%2 != 0 {
					break
				}
				if trailingParens >= len(subshellStack) {
					break
				}
				trailingParens++
				workSeg = strings.TrimSpace(workSeg[:len(workSeg)-1])
			}
		}
		popSubshells := func() {
			for k := 0; k < trailingParens && len(subshellStack) > 0; k++ {
				top := subshellStack[len(subshellStack)-1]
				subshellStack = subshellStack[:len(subshellStack)-1]
				restoreShellFrame(top)
			}
		}
		popAsyncFrames := func() {
			if segIdx >= len(asyncListEnd) {
				return
			}
			for k := 0; k < asyncListEnd[segIdx] && len(asyncStack) > 0; k++ {
				top := asyncStack[len(asyncStack)-1]
				asyncStack = asyncStack[:len(asyncStack)-1]
				restoreShellFrame(top)
				if top.touchedUnknownBranch {
					*unknownBranchTainted = true
					clear(sessionBranchHints)
				} else {
					for repoKey := range top.touchedBranchRepos {
						sessionBranchHints[repoKey] = branchHintState{detached: true}
					}
				}
			}
		}
		finishSegment := func() {
			popSubshells()
			if segIdx < len(finalPipeEnd) {
				finalPipeCompoundDepth -= finalPipeEnd[segIdx]
			}
			popAsyncFrames()
		}
		if dialect == DialectCmd {
			workSeg = stripCmdEchoPrefix(workSeg)
		}
		if workSeg == "" {
			finishSegment()
			continue
		}

		// Tokenize segment cleanly before standalone env checks so command substitutions & unclosed quotes are never missed.
		tokens, tokCode, tokErr := tokenizeSegmentForDialect(workSeg, dialect, autoCompat)
		if tokCode != DenialNone {
			return failUnsupported(tokCode, tokErr)
		}

		if updates, ok := parseStandaloneEnvUpdatesForDialect(workSeg, dialect, autoCompat); ok {
			if forb, unsup := scanCmdSubs(tokens); forb != nil {
				return *forb
			} else if unsup != nil {
				return *unsup
			}
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			isConditionalScope := condCompoundDepth > 0 || seg.prevSep == "||"
			isFinalPipe := isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0
			for _, u := range updates {
				if u.dynamicUnknown {
					sessionDynUnknownEnv = true
					sessionOverrideToken = ""
					continue
				}
				ci := caseInsensitive || u.caseInsensitive
				key := canonicalTrackedEnvKeyWithCase(u.name, ci)
				isGitOrCfg := canonicalGitEnvKeyWithCase(key, ci) != "" || canonicalGitConfigEnvKeyWithCase(key, ci) != ""
				isOverrideTok := canonicalOverrideTokenEnvKeyWithCase(key, ci) != ""
				if isFinalPipe || isConditionalScope {
					if isGitOrCfg {
						sessionDynUnknownEnv = true
						if key != "" {
							sessionEnv[key] = trackedEnvValue{set: true, dynamic: true}
						}
					} else if key != "" {
						sessionEnv[key] = trackedEnvValue{set: true, dynamic: true}
					}
					if isOverrideTok {
						sessionOverrideToken = ""
					}
					continue
				}
				if canon := canonicalGitEnvKeyWithCase(key, ci); canon != "" {
					if u.set {
						applyEnv(&sessionIndex, &sessionGitDir, &sessionWorkTree, canon, u.val)
					} else {
						applyEnv(&sessionIndex, &sessionGitDir, &sessionWorkTree, canon, "")
					}
				}
				if isOverrideTok {
					if u.set && !u.dynamic {
						sessionOverrideToken = strings.TrimSpace(u.val)
					} else {
						sessionOverrideToken = ""
					}
				}
				if key != "" {
					if u.set {
						sessionEnv[key] = trackedEnvValue{val: u.val, set: true, dynamic: u.dynamic}
					} else {
						sessionEnv[key] = trackedEnvValue{set: false}
					}
				}
				if isGitOrCfg {
					if seg.prevSep == "&&" {
						envRequiresAndChain = true
					} else if !sessionDynUnknownEnv {
						envRequiresAndChain = false
					}
				}
			}
			finishSegment()
			continue
		}

		if len(tokens) == 0 {
			finishSegment()
			continue
		}

		if dialect == DialectPowerShell || autoCompat {
			if rhsStr, isSafe, isAssign := isPowerShellScalarAssign(tokens); isAssign {
				if dialect != DialectPowerShell {
					if forb, unsup := scanCmdSubs(tokens); forb != nil {
						return *forb
					} else if unsup != nil {
						return *unsup
					}
				}
				if !isSafe && rhsStr != "" {
					if depth >= maxWrapperDepth {
						return failUnsupported(DenialSyntaxWrapperDepth, "wrapper depth exceeded during assignment evaluation")
					}
					subRes := parseCommandRecursive(
						rhsStr,
						curDir,
						sessionIndex,
						sessionGitDir,
						sessionWorkTree,
						sessionBranchHints,
						unknownBranchTainted,
						mutatedRepos,
						unknownRepoMutated,
						repoKeyCache,
						sessionEnv,
						sessionIgnoreEnv,
						"",
						DialectPowerShell,
						autoCompat,
						sessionOverrideToken,
						depth+1,
						substDepth,
						false,
						false,
						false,
						false,
						recordBranchSwitch,
					)
					if subRes.ForbiddenCmd != "" || subRes.Status == ParseUnsupported {
						return subRes
					}
					targets = append(targets, subRes.Targets...)
					finishSegment()
					continue
				}
				if dialect == DialectPowerShell {
					if forb, unsup := scanCmdSubs(tokens); forb != nil {
						return *forb
					} else if unsup != nil {
						return *unsup
					}
				}
				finishSegment()
				continue
			}
		}

		// Scan all active command substitutions $(...), @(...), `...` in this segment.
		if forb, unsup := scanCmdSubs(tokens); forb != nil {
			return *forb
		} else if unsup != nil {
			return *unsup
		}

		firstLow := strings.ToLower(tokens[0].val)
		if dialect == DialectPOSIX && !tokens[0].quoted && firstLow == "set" {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			p1, u1 := parsePOSIXSetPhysicalCD(tokens, false, false)
			p2, u2 := parsePOSIXSetPhysicalCD(tokens, true, false)
			touchedPhys := p1 || !p2 || u1 || u2
			if touchedPhys {
				nextPhys, nextUnk := parsePOSIXSetPhysicalCD(tokens, posixPhysicalCD, posixPhysicalCDUnknown)
				if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 {
					if nextPhys != posixPhysicalCD || nextUnk {
						posixPhysicalCDUnknown = true
					}
				} else if condCompoundDepth > 0 || seg.prevSep == "||" {
					posixPhysicalCDUnknown = true
				} else {
					posixPhysicalCD, posixPhysicalCDUnknown = nextPhys, nextUnk
					if seg.prevSep == "&&" {
						physCDRequiresAndChain = true
					} else if !posixPhysicalCDUnknown {
						physCDRequiresAndChain = false
					}
				}
			}
			finishSegment()
			continue
		}
		isCDCmd := !tokens[0].quoted && (firstLow == "cd" || firstLow == "set-location" || firstLow == "sl" || firstLow == "chdir")
		isPushdCmd := !tokens[0].quoted && (firstLow == "pushd" || firstLow == "push-location")
		if isCDCmd || isPushdCmd {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 || condCompoundDepth > 0 || seg.prevSep == "||" {
				unknownDirTainted = true
				finishSegment()
				continue
			}
			if isPushdCmd {
				dirStack = append(dirStack, dirStackEntry{dir: curDir, tainted: unknownDirTainted})
			}
			mode, targetTok, tainted := parseCDFlagsAndTarget(tokens, dialect, autoCompat)
			isPSDirBuiltin := firstLow == "set-location" || firstLow == "sl" || firstLow == "push-location" ||
				dialect == DialectPowerShell || dialect == DialectCmd
			if !isPSDirBuiltin && mode == cdModeDefault && posixPhysicalCDUnknown {
				unknownDirTainted = true
			} else if tainted {
				unknownDirTainted = true
			} else if targetTok != nil {
				if unknownDirTainted && !filepath.IsAbs(targetTok.val) && !isWindowsDriveAbs(targetTok.val) {
					// Relative cd from an unknown working directory stays unknown.
					unknownDirTainted = true
				} else {
					usePhysical := isPSDirBuiltin || mode == cdModePhysical || (mode == cdModeDefault && posixPhysicalCD)
					if usePhysical {
						curDir = resolvePhysicalDirStep(curDir, targetTok.val)
					} else {
						curDir = resolveLogicalDirStep(curDir, targetTok.val)
					}
					unknownDirTainted = false
					if seg.prevSep == "&&" {
						dirRequiresAndChain = true
					} else {
						dirRequiresAndChain = false
					}
				}
			}
			finishSegment()
			continue
		}
		if !tokens[0].quoted && (firstLow == "popd" || firstLow == "pop-location") {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 || condCompoundDepth > 0 || seg.prevSep == "||" {
				unknownDirTainted = true
				finishSegment()
				continue
			}
			if unknownDirTainted {
				finishSegment()
				continue
			}
			if len(dirStack) > 0 {
				top := dirStack[len(dirStack)-1]
				dirStack = dirStack[:len(dirStack)-1]
				curDir = top.dir
				unknownDirTainted = top.tainted
			}
			if seg.prevSep == "&&" {
				dirRequiresAndChain = true
			} else if !unknownDirTainted {
				dirRequiresAndChain = false
			}
			finishSegment()
			continue
		}

		segInheritedInputRedir := false
		if segIdx == 0 {
			segInheritedInputRedir = inheritedInputRedir
		}
		segInitDynGitErr := ""
		if segIdx == 0 {
			segInitDynGitErr = initDynGitErr
		}
		evRes := evaluateCommandTokens(
			tokens,
			curDir,
			sessionIndex,
			sessionGitDir,
			sessionWorkTree,
			sessionBranchHints,
			unknownBranchTainted,
			mutatedRepos,
			unknownRepoMutated,
			repoKeyCache,
			sessionEnv,
			sessionIgnoreEnv,
			segInitDynGitErr,
			dialect,
			autoCompat,
			sessionOverrideToken,
			depth,
			substDepth,
			pipedInto,
			segInheritedInputRedir,
			cmdDelayedExp,
			sessionDynUnknownEnv,
			unknownDirTainted,
			seg.prevSep,
			recordBranchSwitch,
		)
		if evRes.ForbiddenCmd != "" || evRes.Status == ParseUnsupported {
			return evRes
		}
		targets = append(targets, evRes.Targets...)
		finishSegment()
	}
	if len(subshellStack) > 0 || len(posixGroupStack) > 0 {
		return failUnsupported(DenialSyntaxUnclosedQuote, "unclosed '(' subshell or compound block in command")
	}
	if len(targets) > 0 {
		return ParseResult{
			Status:  ParseOKGated,
			Dialect: dialect,
			Targets: targets,
		}
	}
	return ParseResult{
		Status:  ParseOKNonGated,
		Dialect: dialect,
	}
}

func checkDynamicConfigOverrideToken(tok shellToken, kv string, dialect ShellDialect) string {
	if !isTokenDynamic(tok, dialect) {
		return ""
	}
	if eq := strings.IndexByte(kv, '='); eq >= 0 {
		keyPart := kv[:eq]
		lowKey := strings.ToLower(strings.TrimSpace(keyPart))
		if valueHasDynamicExpansion(keyPart) ||
			isContextAffectingGitConfigKey(lowKey) ||
			isIncludePathConfigKey(lowKey) ||
			strings.HasPrefix(lowKey, "push.") ||
			strings.HasPrefix(lowKey, "remote.") ||
			strings.HasPrefix(lowKey, "branch.") {
			return fmt.Sprintf("CrossVerify gate: dynamic git -c override %q cannot be resolved statically; failing closed.", kv)
		}
		return ""
	}
	return fmt.Sprintf("CrossVerify gate: dynamic git -c override %q cannot be resolved statically; failing closed.", kv)
}

func hasContextConfigOverride(overrides []string) bool {
	for _, ov := range overrides {
		eq := strings.IndexByte(ov, '=')
		if eq <= 0 {
			continue
		}
		lowKey := strings.ToLower(strings.TrimSpace(ov[:eq]))
		if isContextAffectingGitConfigKey(lowKey) || isIncludePathConfigKey(lowKey) {
			return true
		}
	}
	return false
}

func evaluateCommandTokens(
	tokens []shellToken,
	curDir, sessionIndex, sessionGitDir, sessionWorkTree string,
	sessionBranchHints map[string]branchHintState,
	unknownBranchTainted *bool,
	mutatedRepos map[string]bool,
	unknownRepoMutated *bool,
	repoKeyCache map[string]string,
	sessionEnv map[string]trackedEnvValue,
	sessionIgnoreEnv bool,
	initDynGitErr string,
	dialect ShellDialect,
	autoCompat bool,
	sessionOverrideToken string,
	depth int,
	substDepth int,
	pipedInto bool,
	inheritedInputRedir bool,
	cmdDelayedExp bool,
	sessionDynUnknownEnv bool,
	unknownDirTainted bool,
	prevSep string,
	onBranchSwitch func(repoKey string, repoOK bool),
) ParseResult {
	caseInsensitive := runtime.GOOS == "windows" || dialect == DialectPowerShell || dialect == DialectCmd
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  msg,
		}
	}

	segHasInputRedir := inheritedInputRedir
	for _, t := range tokens {
		if t.hasInputRedir {
			segHasInputRedir = true
			break
		}
	}

	i, segIndex, segGitDir, segWorkTree, segOverrideToken, segEnv, segIgnoreEnv, segDynGitErr := scanLeadingEnvAndCallWithTokens(
		tokens, dialect, autoCompat, sessionIndex, sessionGitDir, sessionWorkTree, sessionOverrideToken, sessionEnv, sessionIgnoreEnv,
	)
	if segDynGitErr == "" && initDynGitErr != "" {
		segDynGitErr = initDynGitErr
	}
	if i >= len(tokens) {
		// Bare call operator '&' or '.' with no command
		if len(tokens) > 0 && !tokens[0].quoted && (tokens[0].val == "&" || tokens[0].val == ".") {
			return failUnsupported(DenialUnsupportedSyntax, fmt.Sprintf("missing target after call operator %q", tokens[0].val))
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
	}

	cmdTok := tokens[i]
	exe := exeBaseName(cmdTok.val)

	// Detect piped or input-redirected shell execution (e.g. `... | sh`, `bash < script`, `sh <<EOF`)
	if !cmdTok.isBlock && !isTokenDynamic(cmdTok, dialect) && isShellExeName(exe) && (pipedInto || segHasInputRedir) {
		return failUnsupported(DenialSyntaxPipeToShell, fmt.Sprintf("piped or redirected shell execution via %q is not supported; failing closed", exe))
	}

	w := unwrapWrapperOrSubshell(
		tokens[i:],
		dialect,
		autoCompat,
		curDir,
		segEnv,
		segIndex,
		segGitDir,
		segWorkTree,
		segOverrideToken,
		segIgnoreEnv,
		segDynGitErr,
	)
	if w.isWrapper {
		if depth >= maxWrapperDepth {
			return failUnsupported(DenialSyntaxWrapperDepth, fmt.Sprintf("shell wrapper nesting exceeded maximum depth (%d)", maxWrapperDepth))
		}
		if w.failCode != DenialNone {
			return failUnsupported(w.failCode, w.failErr)
		}
		if w.noCommand {
			return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
		}
		passPipe := pipedInto && !isShellExeName(exe) && exe != "start-process" && exe != "saps" && exe != "start"
		passInputRedir := segHasInputRedir && !isShellExeName(exe) && exe != "start-process" && exe != "saps" && exe != "start"
		childAutoCompat := autoCompat && w.childDialect == dialect
		taintIfOpaqueStateChanged := func(
			touchedBranch bool,
			resUnknownBranch, prevUnknownBranch bool,
			resUnknownMutated, prevUnknownMutated bool,
			resHints, prevHints map[string]branchHintState,
			resMutated, prevMutated map[string]bool,
		) {
			if touchedBranch ||
				resUnknownBranch != prevUnknownBranch ||
				resUnknownMutated != prevUnknownMutated ||
				!branchHintsEqual(resHints, prevHints) ||
				!boolMapsEqual(resMutated, prevMutated) {
				*unknownBranchTainted = true
				clear(sessionBranchHints)
				*unknownRepoMutated = true
				if onBranchSwitch != nil {
					onBranchSwitch("", false)
				}
			}
		}

		if len(w.childTokens) > 0 {
			childUnknownDir := unknownDirTainted && w.childDir == curDir
			childDynUnknown := sessionDynUnknownEnv && !w.childIgnoreEnv
			childBranchHints := sessionBranchHints
			childUnknownBranchPtr := unknownBranchTainted
			childMutatedRepos := mutatedRepos
			childUnknownMutatedPtr := unknownRepoMutated
			childOnBranchSwitch := onBranchSwitch
			var childUnknownBranch bool
			var childUnknownMutated bool
			opaqueTouchedBranch := false
			if w.childOpaqueGitContext {
				childBranchHints = cloneBranchHints(sessionBranchHints)
				childUnknownBranch = *unknownBranchTainted
				childUnknownBranchPtr = &childUnknownBranch
				childMutatedRepos = cloneBoolMap(mutatedRepos)
				childUnknownMutated = *unknownRepoMutated
				childUnknownMutatedPtr = &childUnknownMutated
				childOnBranchSwitch = func(repoKey string, repoOK bool) {
					opaqueTouchedBranch = true
				}
			}
			childRes := evaluateCommandTokens(
				w.childTokens,
				w.childDir,
				w.childIndex,
				w.childGitDir,
				w.childWorkTree,
				childBranchHints,
				childUnknownBranchPtr,
				childMutatedRepos,
				childUnknownMutatedPtr,
				repoKeyCache,
				w.childEnv,
				w.childIgnoreEnv,
				w.childDynEnvErr,
				w.childDialect,
				childAutoCompat,
				w.childOverrideToken,
				depth+1,
				substDepth,
				passPipe,
				passInputRedir,
				w.childCmdDelayed,
				childDynUnknown,
				childUnknownDir,
				"",
				childOnBranchSwitch,
			)
			if childRes.ForbiddenCmd != "" || childRes.Status == ParseUnsupported {
				return childRes
			}
			if w.childOpaqueGitContext {
				if childRes.Status == ParseOKGated {
					return failUnsupported(DenialSyntaxOpaqueExec, "sudo alters account/home Git configuration context; failing closed on gated Git command")
				}
				taintIfOpaqueStateChanged(
					opaqueTouchedBranch,
					childUnknownBranch, *unknownBranchTainted,
					childUnknownMutated, *unknownRepoMutated,
					childBranchHints, sessionBranchHints,
					childMutatedRepos, mutatedRepos,
				)
			}
			return childRes
		}

		variants := make([]string, 0, 1+len(w.altChildScripts))
		variants = append(variants, w.childScript)
		variants = append(variants, w.altChildScripts...)

		baseHints := cloneBranchHints(sessionBranchHints)
		baseUnknownBranch := *unknownBranchTainted
		baseMutated := cloneBoolMap(mutatedRepos)
		baseUnknownMutated := *unknownRepoMutated

		mergedHints := cloneBranchHints(baseHints)
		mergedUnknownBranch := baseUnknownBranch
		mergedMutated := cloneBoolMap(baseMutated)
		mergedUnknownMutated := baseUnknownMutated
		deletedFromBase := make(map[string]bool)
		anyVariantBecameUnknown := false
		opaqueTouchedBranch := false
		vOnBranchSwitch := onBranchSwitch
		if w.childOpaqueGitContext {
			vOnBranchSwitch = func(repoKey string, repoOK bool) {
				opaqueTouchedBranch = true
			}
		}

		var combinedTargets []commitTarget
		var firstUnsupported *ParseResult

		for _, script := range variants {
			vHints := cloneBranchHints(baseHints)
			vUnknownBranch := baseUnknownBranch
			vMutated := cloneBoolMap(baseMutated)
			vUnknownMutated := baseUnknownMutated

			vRes := parseCommandRecursive(
				script,
				w.childDir,
				w.childIndex,
				w.childGitDir,
				w.childWorkTree,
				vHints,
				&vUnknownBranch,
				vMutated,
				&vUnknownMutated,
				repoKeyCache,
				w.childEnv,
				w.childIgnoreEnv,
				w.childDynEnvErr,
				w.childDialect,
				childAutoCompat,
				w.childOverrideToken,
				depth+1,
				substDepth,
				passPipe,
				passInputRedir,
				w.childCmdDelayed,
				false,
				vOnBranchSwitch,
			)
			if vRes.ForbiddenCmd != "" {
				return vRes
			}
			if vRes.Status == ParseUnsupported {
				if firstUnsupported == nil {
					u := vRes
					firstUnsupported = &u
				}
				continue
			}
			if vRes.Status == ParseOKGated {
				for _, at := range vRes.Targets {
					merged := false
					for idx := range combinedTargets {
						ct := &combinedTargets[idx]
						if sameTargetCore(*ct, at) {
							merged = true
							break
						}
						if ct.action == "commit" && at.action == "commit" {
							tmp := at
							tmp.partialPathspecs = ct.partialPathspecs
							if sameTargetCore(*ct, tmp) {
								ct.partialPathspecs = ct.partialPathspecs || at.partialPathspecs
								merged = true
								break
							}
						}
					}
					if !merged {
						combinedTargets = append(combinedTargets, at)
					}
				}
			}
			if len(variants) == 1 {
				mergedHints = vHints
				mergedUnknownBranch = vUnknownBranch
				mergedMutated = vMutated
				mergedUnknownMutated = vUnknownMutated
			} else {
				variantBecameUnknown := !baseUnknownBranch && vUnknownBranch
				if variantBecameUnknown {
					anyVariantBecameUnknown = true
				}
				mergedUnknownBranch = mergedUnknownBranch || vUnknownBranch
				mergedUnknownMutated = mergedUnknownMutated || vUnknownMutated
				for k, v := range vMutated {
					if v {
						mergedMutated[k] = true
					}
				}
				for k := range baseHints {
					if _, ok := vHints[k]; !ok {
						deletedFromBase[k] = true
						if prev, exists := mergedHints[k]; exists && prev == baseHints[k] {
							delete(mergedHints, k)
						} else if exists {
							mergedHints[k] = branchHintState{detached: true}
						}
					}
				}
				if variantBecameUnknown {
					for k, prev := range mergedHints {
						if _, ok := vHints[k]; !ok {
							if baseVal, hadBase := baseHints[k]; hadBase && prev == baseVal {
								delete(mergedHints, k)
							} else {
								mergedHints[k] = branchHintState{detached: true}
							}
						}
					}
				}
				for k, v := range vHints {
					baseVal, hadBase := baseHints[k]
					if hadBase && v == baseVal {
						continue
					}
					if hadBase && deletedFromBase[k] {
						mergedHints[k] = branchHintState{detached: true}
						continue
					}
					if !hadBase && anyVariantBecameUnknown {
						mergedHints[k] = branchHintState{detached: true}
						continue
					}
					if prev, exists := mergedHints[k]; exists && (!hadBase || prev != baseVal) && prev != v {
						mergedHints[k] = branchHintState{detached: true}
					} else {
						mergedHints[k] = v
					}
				}
			}
		}

		if w.childOpaqueGitContext {
			if firstUnsupported != nil {
				return *firstUnsupported
			}
			if len(combinedTargets) > 0 {
				return failUnsupported(DenialSyntaxOpaqueExec, "sudo alters account/home Git configuration context; failing closed on gated Git command")
			}
			taintIfOpaqueStateChanged(
				opaqueTouchedBranch,
				mergedUnknownBranch, baseUnknownBranch,
				mergedUnknownMutated, baseUnknownMutated,
				mergedHints, baseHints,
				mergedMutated, baseMutated,
			)
			return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
		}

		for k := range sessionBranchHints {
			delete(sessionBranchHints, k)
		}
		for k, v := range mergedHints {
			sessionBranchHints[k] = v
		}
		*unknownBranchTainted = mergedUnknownBranch
		for k := range mutatedRepos {
			delete(mutatedRepos, k)
		}
		for k, v := range mergedMutated {
			mutatedRepos[k] = v
		}
		*unknownRepoMutated = mergedUnknownMutated

		if firstUnsupported != nil {
			return *firstUnsupported
		}
		if len(combinedTargets) > 0 {
			return ParseResult{
				Status:  ParseOKGated,
				Dialect: dialect,
				Targets: combinedTargets,
			}
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
	}

	// Opaque execution commands
	if !cmdTok.quoted && (exe == "eval" || exe == "invoke-expression" || exe == "iex" || exe == "invoke-command" || exe == "icm") {
		return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("opaque dynamic execution command %q is not supported; failing closed", exe))
	}

	// Dynamic executable check
	if isTokenDynamic(cmdTok, dialect) || (cmdDelayedExp && hasBangVarPattern(cmdTok.val)) {
		return failUnsupported(DenialSyntaxDynamicExec, fmt.Sprintf("dynamic executable %q cannot be statically verified; failing closed", cmdTok.val))
	}

	// Block `crossverify approve` and `crossverify override` (and dynamic subcommands / unknown leading flags)
	if exe == "crossverify" || exe == "crossverify.exe" {
		sawUnknownFlag := false
		foundSub := false
		for j := i + 1; j < len(tokens); j++ {
			argTok := tokens[j]
			if strings.HasPrefix(argTok.val, "-") {
				if argTok.val == "-h" || argTok.val == "--help" || argTok.val == "-v" || argTok.val == "--version" {
					continue
				}
				sawUnknownFlag = true
				continue
			}
			if isTokenDynamic(argTok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(argTok.val, "@") && !argTok.quoted) {
				return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify subcommand %q cannot be verified; failing closed", argTok.val))
			}
			if strings.EqualFold(argTok.val, "approve") {
				return ParseResult{
					Status:          ParseOKGated,
					Dialect:         dialect,
					ForbiddenCmd:    "crossverify approve",
					UnsupportedCode: DenialSelfApprovalForbidden,
				}
			}
			if strings.EqualFold(argTok.val, "override") {
				return ParseResult{
					Status:          ParseOKGated,
					Dialect:         dialect,
					ForbiddenCmd:    "crossverify override",
					UnsupportedCode: DenialSelfApprovalForbidden,
				}
			}
			if sawUnknownFlag {
				// Keep scanning remainder in case `approve`/`override` followed a value-bearing unknown flag like `--unknown val approve`.
				for k := j + 1; k < len(tokens); k++ {
					if strings.EqualFold(tokens[k].val, "approve") {
						return ParseResult{
							Status:          ParseOKGated,
							Dialect:         dialect,
							ForbiddenCmd:    "crossverify approve",
							UnsupportedCode: DenialSelfApprovalForbidden,
						}
					}
					if strings.EqualFold(tokens[k].val, "override") {
						return ParseResult{
							Status:          ParseOKGated,
							Dialect:         dialect,
							ForbiddenCmd:    "crossverify override",
							UnsupportedCode: DenialSelfApprovalForbidden,
						}
					}
				}
				return failUnsupported(DenialUnsupportedSyntax, "crossverify invocation with unknown flags before subcommand; failing closed")
			}
			foundSub = true
			break
		}
		if sawUnknownFlag && !foundSub {
			return failUnsupported(DenialUnsupportedSyntax, "crossverify invocation with unknown flags; failing closed")
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
	}

	if exe != "git" && exe != "git.exe" {
		return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
	}

	i++
	segDir := curDir
	var gitCSteps []string
	explicitWorkTree := segWorkTree
	explicitGitDir := segGitDir
	var cfgOverrides []string
	configEnvErr := segDynGitErr
	if configEnvErr == "" {
		configEnvErr = segEnvHasDynamicGitEnv(segEnv, caseInsensitive)
	}
	if configEnvErr == "" && sessionDynUnknownEnv {
		configEnvErr = "CrossVerify gate: dynamic environment mutation cannot be resolved statically; failing closed."
	}
	if configEnvErr == "" && unknownDirTainted {
		configEnvErr = "CrossVerify gate: working directory changed dynamically; failing closed."
	}

	var targets []commitTarget
	for i < len(tokens) {
		tok := tokens[i]
		if tok.val == "-C" && i+1 < len(tokens) {
			if isTokenDynamic(tokens[i+1], dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic git -C path cannot be verified statically; failing closed."
				}
			} else {
				gitCSteps = append(gitCSteps, tokens[i+1].val)
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "-C") && len(tok.val) > 2 {
			val := tok.val[2:]
			if isTokenDynamic(tok, dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic git -C path cannot be verified statically; failing closed."
				}
			} else {
				gitCSteps = append(gitCSteps, val)
			}
			i++
			continue
		}
		if tok.val == "--work-tree" && i+1 < len(tokens) {
			if isTokenDynamic(tokens[i+1], dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic --work-tree cannot be verified statically; failing closed."
				}
			} else {
				explicitWorkTree = tokens[i+1].val
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "--work-tree=") {
			if isTokenDynamic(tok, dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic --work-tree= cannot be verified statically; failing closed."
				}
			} else {
				explicitWorkTree = tok.val[len("--work-tree="):]
			}
			i++
			continue
		}
		if tok.val == "--git-dir" && i+1 < len(tokens) {
			if isTokenDynamic(tokens[i+1], dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic --git-dir cannot be verified statically; failing closed."
				}
			} else {
				explicitGitDir = tokens[i+1].val
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "--git-dir=") {
			if isTokenDynamic(tok, dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic --git-dir= cannot be verified statically; failing closed."
				}
			} else {
				explicitGitDir = tok.val[len("--git-dir="):]
			}
			i++
			continue
		}
		if tok.val == "-c" && i+1 < len(tokens) {
			kvTok := tokens[i+1]
			kv := kvTok.val
			if checkAliasConfigOverride(kv) {
				return failUnsupported(DenialSyntaxDynamicAlias, fmt.Sprintf("git -c %q defines dynamic alias; failing closed", kv))
			}
			if dynErr := checkDynamicConfigOverrideToken(kvTok, kv, dialect); dynErr != "" {
				if configEnvErr == "" {
					configEnvErr = dynErr
				}
			} else {
				ov, ok, cerr := normalizePushConfigOverride(kv)
				if cerr != "" && configEnvErr == "" {
					configEnvErr = cerr
				} else if ok {
					cfgOverrides = append(cfgOverrides, ov)
				}
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "-c") && len(tok.val) > 2 {
			kv := tok.val[2:]
			if checkAliasConfigOverride(kv) {
				return failUnsupported(DenialSyntaxDynamicAlias, fmt.Sprintf("git -c %q defines dynamic alias; failing closed", kv))
			}
			if dynErr := checkDynamicConfigOverrideToken(tok, kv, dialect); dynErr != "" {
				if configEnvErr == "" {
					configEnvErr = dynErr
				}
			} else {
				ov, ok, cerr := normalizePushConfigOverride(kv)
				if cerr != "" && configEnvErr == "" {
					configEnvErr = cerr
				} else if ok {
					cfgOverrides = append(cfgOverrides, ov)
				}
			}
			i++
			continue
		}
		if tok.val == "--config-env" {
			if i+1 >= len(tokens) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: malformed --config-env option; failing closed."
				}
				i++
				continue
			}
			spec := tokens[i+1].val
			if checkAliasConfigOverride(spec) {
				return failUnsupported(DenialSyntaxDynamicAlias, fmt.Sprintf("git --config-env %q defines dynamic alias; failing closed", spec))
			}
			ov, ok, cerr := resolveConfigEnvSpec(spec, segEnv, segIgnoreEnv, caseInsensitive)
			if cerr != "" && configEnvErr == "" {
				configEnvErr = cerr
			} else if ok {
				cfgOverrides = append(cfgOverrides, ov)
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "--config-env=") {
			spec := tok.val[len("--config-env="):]
			if checkAliasConfigOverride(spec) {
				return failUnsupported(DenialSyntaxDynamicAlias, fmt.Sprintf("git --config-env=%q defines dynamic alias; failing closed", spec))
			}
			ov, ok, cerr := resolveConfigEnvSpec(spec, segEnv, segIgnoreEnv, caseInsensitive)
			if cerr != "" && configEnvErr == "" {
				configEnvErr = cerr
			} else if ok {
				cfgOverrides = append(cfgOverrides, ov)
			}
			i++
			continue
		}
		if (tok.val == "--namespace" || tok.val == "--super-prefix") && i+1 < len(tokens) {
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "-") {
			i++
			continue
		}

		// First positional token is the Git subcommand!
		if isTokenDynamic(tok, dialect) ||
			(cmdDelayedExp && hasBangVarPattern(tok.val)) ||
			((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted) {
			return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic git subcommand %q cannot be statically verified; failing closed", tok.val))
		}
		if segEnvHasAliasConfig(segEnv) {
			return failUnsupported(DenialSyntaxDynamicAlias, "git alias override via GIT_CONFIG_* environment variable; failing closed")
		}

		getKeys := func() (string, bool, string, bool) {
			return resolveRepoKeys(segDir, gitCSteps, explicitGitDir, explicitWorkTree, repoKeyCache)
		}

		subArgVals := tokenSliceValues(tokens[i+1:])

		if strings.EqualFold(tok.val, "checkout") || strings.EqualFold(tok.val, "switch") {
			if configEnvErr != "" || hasContextConfigOverride(cfgOverrides) {
				*unknownBranchTainted = true
				*unknownRepoMutated = true
				clear(sessionBranchHints)
				if onBranchSwitch != nil {
					onBranchSwitch("", false)
				}
				break
			}
			repoKey, repoOK, mutKey, mutOK := getKeys()
			isSwitch := strings.EqualFold(tok.val, "switch")
			isCheckout := !isSwitch
			sawDetach := false
			sawCreate := false
			sawDashDash := false
			sawPathspecAfterDashDash := false
			sawPathOnlyFlag := false
			sawMergeFlag := false
			sawPrevBranchRef := false
			createBranch := ""
			var positional []string
			for j := i + 1; j < len(tokens); j++ {
				arg := tokens[j].val
				if arg == "--" {
					sawDashDash = true
					if j+1 < len(tokens) {
						sawPathspecAfterDashDash = true
					}
					break
				}
				if arg == "-" {
					sawPrevBranchRef = true
					positional = append(positional, arg)
					continue
				}
				if isCheckout && (arg == "-p" || arg == "--patch" || arg == "--ours" || arg == "--theirs" ||
					arg == "--pathspec-from-file" || strings.HasPrefix(arg, "--pathspec-from-file=")) {
					sawPathOnlyFlag = true
					if arg == "--pathspec-from-file" && j+1 < len(tokens) {
						j++
					}
					continue
				}
				if arg == "--merge" {
					sawMergeFlag = true
					continue
				}
				if arg == "--conflict" {
					sawMergeFlag = true
					if j+1 < len(tokens) {
						j++
					}
					continue
				}
				if strings.HasPrefix(arg, "--conflict=") {
					sawMergeFlag = true
					continue
				}
				if isSwitch && arg == "--pathspec-from-file" {
					sawPathOnlyFlag = true
					if j+1 < len(tokens) {
						j++
					}
					continue
				}
				if isSwitch && strings.HasPrefix(arg, "--pathspec-from-file=") {
					sawPathOnlyFlag = true
					continue
				}
				if arg == "--detach" {
					sawDetach = true
					continue
				}
				if arg == "--orphan" || (isSwitch && (arg == "--create" || arg == "--force-create")) {
					sawCreate = true
					if j+1 < len(tokens) {
						createBranch = tokens[j+1].val
						j++
					}
					continue
				}
				if strings.HasPrefix(arg, "--orphan=") {
					sawCreate = true
					createBranch = arg[len("--orphan="):]
					continue
				}
				if isSwitch && strings.HasPrefix(arg, "--create=") {
					sawCreate = true
					createBranch = arg[len("--create="):]
					continue
				}
				if isSwitch && strings.HasPrefix(arg, "--force-create=") {
					sawCreate = true
					createBranch = arg[len("--force-create="):]
					continue
				}
				if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 {
					flags := arg[1:]
					for k := 0; k < len(flags); k++ {
						ch := flags[k]
						if ch == 'm' {
							sawMergeFlag = true
							continue
						}
						if isCheckout {
							if ch == 'p' {
								sawPathOnlyFlag = true
								continue
							}
							if ch == 'b' || ch == 'B' {
								sawCreate = true
								if rest := flags[k+1:]; rest != "" {
									createBranch = rest
								} else if j+1 < len(tokens) {
									createBranch = tokens[j+1].val
									j++
								}
								break
							}
						} else {
							if ch == 'd' {
								sawDetach = true
								continue
							}
							if ch == 'c' || ch == 'C' {
								sawCreate = true
								if rest := flags[k+1:]; rest != "" {
									createBranch = rest
								} else if j+1 < len(tokens) {
									createBranch = tokens[j+1].val
									j++
								}
								break
							}
						}
					}
					continue
				}
				if strings.HasPrefix(arg, "-") {
					continue
				}
				positional = append(positional, arg)
			}

			isPurePathCheckout := isCheckout && !sawCreate && !sawDetach && (sawPathspecAfterDashDash || sawPathOnlyFlag || len(positional) >= 2)
			canChangeHead := isSwitch || (isCheckout && !isPurePathCheckout)
			if canChangeHead {
				if mutOK {
					mutatedRepos[mutKey] = true
				} else {
					*unknownRepoMutated = true
				}
			}
			if !repoOK {
				*unknownBranchTainted = true
				clear(sessionBranchHints)
				if onBranchSwitch != nil {
					onBranchSwitch("", false)
				}
				break
			}
			if onBranchSwitch != nil && canChangeHead {
				onBranchSwitch(repoKey, true)
			}
			if sawDetach {
				sessionBranchHints[repoKey] = branchHintState{detached: true}
				break
			}

			isBranchSwitch := false
			candBranch := ""
			if sawCreate {
				candBranch = createBranch
				isBranchSwitch = candBranch != "" && !sawDashDash && !sawPathOnlyFlag && len(positional) <= 1
			} else if !sawDashDash && !sawPathOnlyFlag && len(positional) == 1 {
				candBranch = positional[0]
				isBranchSwitch = candBranch != ""
			}

			if candBranch == "-" || (isSwitch && sawPrevBranchRef && !sawCreate) || (sawMergeFlag && !isPurePathCheckout) || (sawDashDash && !sawPathspecAfterDashDash && !isPurePathCheckout) {
				sessionBranchHints[repoKey] = branchHintState{detached: true}
				break
			}
			if isBranchSwitch {
				if prevSep == "||" {
					prev, hasPrev := sessionBranchHints[repoKey]
					if !hasPrev || prev.detached || prev.branch != candBranch {
						sessionBranchHints[repoKey] = branchHintState{detached: true}
						break
					}
				}
				sessionBranchHints[repoKey] = branchHintState{
					branch:           candBranch,
					created:          sawCreate,
					requiresAndChain: true,
				}
			} else if sawCreate {
				sessionBranchHints[repoKey] = branchHintState{detached: true}
			}
			break
		}
		if strings.EqualFold(tok.val, "commit") || strings.EqualFold(tok.val, "push") || strings.EqualFold(tok.val, "merge") {
			action := strings.ToLower(tok.val)
			if action == "merge" {
				isAbort := false
				for _, a := range subArgVals {
					if a == "--abort" || a == "--quit" {
						isAbort = true
						break
					}
				}
				if isAbort {
					break
				}
			}
			repoKey, repoOK, mutKey, mutOK := getKeys()
			gitCfgEnvOverrides, gitCfgEnvUnset, gitCfgEnvErr := extractGitConfigEnvState(segEnv, caseInsensitive)
			effectiveCfgErr := configEnvErr
			if effectiveCfgErr == "" {
				effectiveCfgErr = gitCfgEnvErr
			}
			var pSpec pushTargetSpec
			var targetRefs []string
			mutatedBeforePush := false
			if action == "push" {
				pSpec = parsePushSourceRefs(subArgVals)
				if effectiveCfgErr != "" && pSpec.invalidErr == "" {
					pSpec.invalidErr = effectiveCfgErr
				}
				targetRefs = pSpec.sourceRefs
				repoTainted := *unknownRepoMutated || (mutOK && mutatedRepos[mutKey]) || (!mutOK && len(mutatedRepos) > 0)
				if repoTainted && !pSpec.deleteOnly {
					mutatedBeforePush = true
				}
			} else if action == "merge" {
				targetRefs = parseMergeSourceRefs(subArgVals)
			}
			var hintState branchHintState
			if repoOK {
				var hasHint bool
				hintState, hasHint = sessionBranchHints[repoKey]
				if !hasHint && *unknownBranchTainted {
					hintState.detached = true
				}
			} else if *unknownBranchTainted {
				hintState.detached = true
			}
			targets = append(targets, commitTarget{
				action:              action,
				workDir:             segDir,
				gitCSteps:           append([]string(nil), gitCSteps...),
				gitDir:              explicitGitDir,
				workTree:            explicitWorkTree,
				indexFile:           segIndex,
				branchHint:          hintState.branch,
				branchHintCreated:   hintState.created,
				branchHintDetached:  hintState.detached,
				mutatedBeforePush:   mutatedBeforePush,
				partialPathspecs:    action == "commit" && hasPartialCommitArgs(subArgVals),
				overrideToken:       segOverrideToken,
				targetRefs:          targetRefs,
				pushSpec:            pSpec,
				pushDeleteOnly:      pSpec.deleteOnly,
				configOverrides:     cfgOverrides,
				configEnvOverrides:  gitCfgEnvOverrides,
				configEnvUnset:      gitCfgEnvUnset,
				configEnvIgnoreProc: segIgnoreEnv,
				configEnvErr:        effectiveCfgErr,
			})
			if action == "commit" || action == "merge" {
				if mutOK {
					mutatedRepos[mutKey] = true
				} else {
					*unknownRepoMutated = true
				}
			}
			break
		}
		if isMutatingGitSubcommand(tok.val, subArgVals) {
			_, _, mutKey, mutOK := getKeys()
			if mutOK {
				mutatedRepos[mutKey] = true
			} else {
				*unknownRepoMutated = true
			}
		}
		break
	}

	if len(targets) > 0 {
		return ParseResult{
			Status:  ParseOKGated,
			Dialect: dialect,
			Targets: targets,
		}
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
}
