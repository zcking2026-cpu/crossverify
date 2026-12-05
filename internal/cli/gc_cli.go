package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/session"
)

func printGCUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify gc [flags]

Run 4-root pinned session garbage collection and crash-safe archival of expired unpinned sessions.

Flags:
      --max-age <duration>      Maximum age before unpinned sessions are archived/deleted (e.g. 30d, 7d, 24h; default 30d)
      --dry-run                 Preview GC actions without modifying files on disk
      --archive[=true|false]    Archive expired unpinned sessions to archive/ bundles instead of deleting (default true)
      --sessions-dir <path>     Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)
      --json                    Output indented JSON of GCReport
  -h, --help                    Show this help message
`)
}

// parseGCDuration parses either a positive standard Go duration ("24h", "30m", "1s")
// or a positive day-suffixed duration ("30d", "7d", "1.5d"). Rejects <= 0, NaN/Inf,
// overflow, and malformed values.
func parseGCDuration(s string) (time.Duration, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, errors.New("duration is empty")
	}

	if strings.HasSuffix(trimmed, "d") || strings.HasSuffix(trimmed, "D") {
		numStr := trimmed[:len(trimmed)-1]
		if numStr == "" || strings.ContainsAny(numStr, " \t\r\n_xX") {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		days, err := strconv.ParseFloat(numStr, 64)
		if err != nil || math.IsNaN(days) || math.IsInf(days, 0) {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		if days <= 0 {
			return 0, fmt.Errorf("duration %q must be positive", s)
		}
		const dayNanos = float64(24 * time.Hour)
		ns := days * dayNanos
		if math.IsNaN(ns) || math.IsInf(ns, 0) || ns >= float64(math.MaxInt64) {
			return 0, fmt.Errorf("duration %q overflows maximum supported duration", s)
		}
		dur := time.Duration(math.Round(ns))
		if dur <= 0 {
			return 0, fmt.Errorf("duration %q must be positive", s)
		}
		return dur, nil
	}

	dur, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", s, err)
	}
	if dur <= 0 {
		return 0, fmt.Errorf("duration %q must be positive", s)
	}
	return dur, nil
}

func runGC(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	maxAgeFlag := fs.String("max-age", "30d", "Maximum age before unpinned sessions are archived/deleted")
	dryRunFlag := fs.Bool("dry-run", false, "Preview GC actions without modifying files on disk")
	archiveFlag := fs.Bool("archive", true, "Archive expired unpinned sessions instead of deleting")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override")
	asJSON := fs.Bool("json", false, "Output indented JSON of GCReport")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printGCUsage(stdout)
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "gc error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "gc error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var maxAgeVisited, sessionsDirVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "max-age":
			maxAgeVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		}
	})

	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "gc error: --sessions-dir must not be empty\n")
		return 2
	}
	if maxAgeVisited && strings.TrimSpace(*maxAgeFlag) == "" {
		writeRedactedErr(stderr, "gc error: --max-age must not be empty\n")
		return 2
	}

	maxAge := session.DefaultGCSessionMaxAge
	if maxAgeVisited {
		parsed, err := parseGCDuration(*maxAgeFlag)
		if err != nil {
			writeRedactedErrf(stderr, "gc error: invalid --max-age: %v\n", err)
			return 2
		}
		maxAge = parsed
	}

	sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	opPath, err := config.OperatorConfigPath()
	if err != nil {
		writeRedactedErrf(stderr, "gc error: resolve operator config path: %v\n", err)
		return 1
	}
	opts := session.GCOptions{
		MaxAge:           maxAge,
		PolicyConfigPath: opPath,
		DryRun:           *dryRunFlag,
		Archive:          *archiveFlag,
	}

	report, err := session.RunSessionGC(sessDir, opts)
	if err != nil {
		writeRedactedErrf(stderr, "gc error: %v\n", err)
		return 1
	}

	if err := printGCReport(stdout, report, sessDir, maxAge, *archiveFlag, *asJSON); err != nil {
		writeRedactedErrf(stderr, "gc error: encode report: %v\n", err)
		return 1
	}
	return 0
}

func redactGCReportForCLI(report *session.GCReport) *session.GCReport {
	if report == nil {
		return nil
	}
	cp := *report
	if report.Pinned != nil {
		cp.Pinned = make([]session.GCPinReason, len(report.Pinned))
		for i, p := range report.Pinned {
			cp.Pinned[i] = session.GCPinReason{
				AuditID: redactCLIString(p.AuditID),
				Reasons: redactStringSlice(p.Reasons),
			}
		}
	}
	cp.Archived = redactStringSlice(report.Archived)
	cp.Deleted = redactStringSlice(report.Deleted)
	cp.Warnings = redactStringSlice(report.Warnings)
	return &cp
}

type pinReasonCount struct {
	reason string
	count  int
}

func topGCPinReasons(pinned []session.GCPinReason, limit int) []pinReasonCount {
	if len(pinned) == 0 || limit <= 0 {
		return nil
	}
	counts := make(map[string]int)
	for _, p := range pinned {
		for _, r := range p.Reasons {
			counts[r]++
		}
	}
	out := make([]pinReasonCount, 0, len(counts))
	for r, c := range counts {
		out = append(out, pinReasonCount{reason: r, count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].reason < out[j].reason
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func formatGCDurationSummary(d time.Duration) string {
	const day = 24 * time.Hour
	if d >= day && d%day == 0 {
		return fmt.Sprintf("%dd", d/day)
	}
	return d.String()
}

func printGCReport(w io.Writer, report *session.GCReport, sessDir string, maxAge time.Duration, archive bool, asJSON bool) error {
	if w == nil || report == nil {
		return nil
	}
	safe := redactGCReportForCLI(report)
	if asJSON {
		b, err := json.MarshalIndent(safe, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	}

	header := "CrossVerify Session GC"
	if safe.DryRun {
		header += " [DRY-RUN]"
	}
	mode := "archive"
	if !archive {
		mode = "delete"
	}
	writeRedactedf(w, "%s\n", header)
	writeRedactedf(w, "  Sessions dir:     %s\n", sessDir)
	writeRedactedf(w, "  Max age:          %s | Mode: %s\n", formatGCDurationSummary(maxAge), mode)
	writeRedactedf(w, "  Sessions scanned: %d\n", safe.Scanned)
	writeRedactedf(w, "  Archived:         %d\n", len(safe.Archived))
	writeRedactedf(w, "  Deleted:          %d\n", len(safe.Deleted))

	if len(safe.Pinned) == 0 {
		writeRedacted(w, "  Pinned:           0\n")
	} else {
		topReasons := topGCPinReasons(safe.Pinned, 5)
		parts := make([]string, 0, len(topReasons))
		for _, rc := range topReasons {
			parts = append(parts, fmt.Sprintf("%s=%d", rc.reason, rc.count))
		}
		writeRedactedf(w, "  Pinned:           %d (top reasons: %s)\n", len(safe.Pinned), strings.Join(parts, ", "))
	}

	writeRedactedf(w, "  Orphans cleaned:  %d\n", safe.CleanedTmpFiles)
	writeRedactedf(w, "  Receipts retired: %d\n", safe.RetiredReceipts)

	if len(safe.Warnings) > 0 {
		writeRedactedf(w, "  Warnings (%d):\n", len(safe.Warnings))
		for _, warn := range safe.Warnings {
			writeRedactedf(w, "    - %s\n", warn)
		}
	}
	return nil
}
