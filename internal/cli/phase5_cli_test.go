package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/eval"
	"crossverify/internal/persistence"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

func isolateCLIGCOperatorEnv(t *testing.T) string {
	t.Helper()
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")
	t.Setenv("CROSSVERIFY_CONFIG", "")
	opHome := t.TempDir()
	t.Setenv("APPDATA", opHome)
	t.Setenv("USERPROFILE", opHome)
	t.Setenv("XDG_CONFIG_HOME", opHome)
	t.Setenv("HOME", opHome)
	return opHome
}

func savePhase5CLIGCSessionFixture(
	t *testing.T,
	store *session.Store,
	auditID string,
	status types.JobStatus,
	verdict types.Verdict,
	updatedAt time.Time,
) *persistence.Session {
	t.Helper()
	sess := &persistence.Session{
		AuditID:       auditID,
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        status,
		OwnerPID:      os.Getpid(),
		HostFamily:    "google",
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: filepath.Join(t.TempDir(), "repo"),
		LatestVerdict: verdict,
		Reviewers:     map[string]*persistence.ReviewerState{},
		CreatedAt:     updatedAt,
		UpdatedAt:     updatedAt,
	}
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save(%s): %v", auditID, err)
	}
	return sess
}

func snapshotCLIDirTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	snap := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			snap["dir:"+filepath.ToSlash(rel)] = nil
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		snap["file:"+filepath.ToSlash(rel)] = raw
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", root, err)
	}
	return snap
}

func repoBenchmarksDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "testdata", "benchmarks"))
	if err != nil {
		t.Fatalf("resolve testdata/benchmarks: %v", err)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("expected benchmarks directory at %s (err=%v)", dir, err)
	}
	return dir
}

func TestCLIHelpDocumentsGCAndEval(t *testing.T) {
	ctx := context.Background()
	nonexistentSess := filepath.Join(t.TempDir(), "nonexistent_sessions")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", nonexistentSess)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "nonexistent_config.yaml"))

	var out, errOut bytes.Buffer
	code := Run(ctx, []string{"--help"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("--help failed: code=%d stderr=%q", code, errOut.String())
	}
	helpText := out.String()
	for _, want := range []string{"crossverify gc", "crossverify eval"} {
		if !strings.Contains(helpText, want) {
			t.Fatalf("--help missing %q:\n%s", want, helpText)
		}
	}

	// Subcommand help pages exit 0 without creating any session files.
	for _, args := range [][]string{
		{"gc", "--help"},
		{"gc", "-h"},
		{"eval", "--help"},
		{"eval", "-h"},
	} {
		out.Reset()
		errOut.Reset()
		code = Run(ctx, args, strings.NewReader(""), &out, &errOut)
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%v failed: code=%d stdout=%q stderr=%q", args, code, out.String(), errOut.String())
		}
	}

	if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
		t.Fatalf("help commands must not create sessions dir %s (stat err=%v)", nonexistentSess, err)
	}
}

func TestPhase5ParseGCDuration(t *testing.T) {
	validCases := []struct {
		raw  string
		want time.Duration
	}{
		{raw: "30d", want: 30 * 24 * time.Hour},
		{raw: "7d", want: 7 * 24 * time.Hour},
		{raw: "1.5d", want: 36 * time.Hour},
		{raw: "24h", want: 24 * time.Hour},
		{raw: "30m", want: 30 * time.Minute},
		{raw: "1s", want: time.Second},
		{raw: " 2d ", want: 48 * time.Hour},
	}
	for _, tc := range validCases {
		got, err := parseGCDuration(tc.raw)
		if err != nil {
			t.Fatalf("parseGCDuration(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("parseGCDuration(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"0d",
		"-5d",
		"-1d",
		"0s",
		"-1h",
		"abc",
		"d",
		"30 d",
		"30dd",
		"NaNd",
		"Infd",
		"+Infd",
		"-Infd",
		"1_0d",
		"1e20d",
	}
	for _, raw := range invalidCases {
		if got, err := parseGCDuration(raw); err == nil {
			t.Errorf("parseGCDuration(%q) = %v, want error", raw, got)
		}
	}
}

func TestPhase5CLIGCDryRunArchiveDeleteAndValidation(t *testing.T) {
	isolateCLIGCOperatorEnv(t)
	ctx := context.Background()

	// 1. --dry-run produces valid JSON and makes zero disk modifications.
	t.Run("dry_run_zero_modifications", func(t *testing.T) {
		sessDir := filepath.Join(t.TempDir(), "sessions")
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		oldTime := time.Now().UTC().Add(-2 * time.Hour)
		savePhase5CLIGCSessionFixture(t, store, "aud_gc_expired_dry", types.JobCompleted, types.VerdictFail, oldTime)
		savePhase5CLIGCSessionFixture(t, store, "aud_gc_running_dry", types.JobRunning, "", oldTime)

		before := snapshotCLIDirTree(t, sessDir)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"gc", "--dry-run", "--max-age", "1s", "--json", "--sessions-dir", sessDir}, strings.NewReader(""), &out, &errOut)
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("gc --dry-run failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}

		var report session.GCReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal gc --dry-run JSON: %v\nraw:\n%s", err, out.String())
		}
		if !report.DryRun {
			t.Fatalf("expected report.DryRun=true, got %+v", report)
		}
		if report.Scanned != 2 {
			t.Fatalf("expected scanned=2, got %+v", report)
		}
		if len(report.Archived) != 1 || report.Archived[0] != "aud_gc_expired_dry" {
			t.Fatalf("expected would-archive [aud_gc_expired_dry], got %+v", report.Archived)
		}
		if len(report.Pinned) != 1 || report.Pinned[0].AuditID != "aud_gc_running_dry" {
			t.Fatalf("expected pinned [aud_gc_running_dry], got %+v", report.Pinned)
		}

		after := snapshotCLIDirTree(t, sessDir)
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("gc --dry-run modified disk state")
		}

		// Human-readable dry-run output includes dry-run badge and summary lines.
		out.Reset()
		errOut.Reset()
		code = Run(ctx, []string{"gc", "--dry-run", "--max-age", "1s", "--sessions-dir", sessDir}, strings.NewReader(""), &out, &errOut)
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("gc --dry-run human failed: code=%d stderr=%q", code, errOut.String())
		}
		human := out.String()
		for _, want := range []string{"[DRY-RUN]", "Sessions scanned: 2", "Archived:         1", "Pinned:           1", "root1:session_status_running"} {
			if !strings.Contains(human, want) {
				t.Fatalf("human gc output missing %q:\n%s", want, human)
			}
		}
	})

	// 2. --archive=true archives expired unpinned session and keeps running/pinned session intact.
	t.Run("archive_true", func(t *testing.T) {
		sessDir := filepath.Join(t.TempDir(), "sessions")
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		oldTime := time.Now().UTC().Add(-2 * time.Hour)
		savePhase5CLIGCSessionFixture(t, store, "aud_gc_expired_arc", types.JobCompleted, types.VerdictFail, oldTime)
		savePhase5CLIGCSessionFixture(t, store, "aud_gc_pinned_arc", types.JobRunning, "", oldTime)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"gc", "--max-age", "1s", "--archive=true", "--json", "--sessions-dir", sessDir}, strings.NewReader(""), &out, &errOut)
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("gc --archive=true failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}

		var report session.GCReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal gc --archive=true JSON: %v\nraw:\n%s", err, out.String())
		}
		if report.DryRun {
			t.Fatalf("expected DryRun=false, got true")
		}
		if len(report.Archived) != 1 || report.Archived[0] != "aud_gc_expired_arc" {
			t.Fatalf("expected archived=[aud_gc_expired_arc], got %+v", report.Archived)
		}
		if len(report.Deleted) != 0 {
			t.Fatalf("expected deleted=[], got %+v", report.Deleted)
		}
		if len(report.Pinned) != 1 || report.Pinned[0].AuditID != "aud_gc_pinned_arc" {
			t.Fatalf("expected pinned=[aud_gc_pinned_arc], got %+v", report.Pinned)
		}

		// Live file for archived audit removed; archive bundle loads and verifies cleanly.
		if _, err := os.Stat(filepath.Join(sessDir, "aud_gc_expired_arc.json")); !os.IsNotExist(err) {
			t.Fatalf("expected live archived session file removed, stat err=%v", err)
		}
		if _, err := session.LoadArchivedAuditBundle(sessDir, "aud_gc_expired_arc"); err != nil {
			t.Fatalf("LoadArchivedAuditBundle failed: %v", err)
		}
		// Pinned session remains intact live on disk.
		if _, err := os.Stat(filepath.Join(sessDir, "aud_gc_pinned_arc.json")); err != nil {
			t.Fatalf("expected pinned session intact on disk, stat err=%v", err)
		}
	})

	// 3. --archive=false deletes expired unpinned session without creating an archive bundle.
	t.Run("archive_false_deletes_without_bundle", func(t *testing.T) {
		sessDir := filepath.Join(t.TempDir(), "sessions")
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		oldTime := time.Now().UTC().Add(-2 * time.Hour)
		savePhase5CLIGCSessionFixture(t, store, "aud_gc_expired_del", types.JobCompleted, types.VerdictFail, oldTime)
		savePhase5CLIGCSessionFixture(t, store, "aud_gc_pinned_del", types.JobRunning, "", oldTime)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"gc", "--max-age", "1s", "--archive=false", "--json", "--sessions-dir", sessDir}, strings.NewReader(""), &out, &errOut)
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("gc --archive=false failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}

		var report session.GCReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal gc --archive=false JSON: %v\nraw:\n%s", err, out.String())
		}
		if len(report.Deleted) != 1 || report.Deleted[0] != "aud_gc_expired_del" {
			t.Fatalf("expected deleted=[aud_gc_expired_del], got %+v", report.Deleted)
		}
		if len(report.Archived) != 0 {
			t.Fatalf("expected archived=[], got %+v", report.Archived)
		}
		if _, err := os.Stat(filepath.Join(sessDir, "aud_gc_expired_del.json")); !os.IsNotExist(err) {
			t.Fatalf("expected deleted session removed, stat err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(sessDir, "archive", "aud_gc_expired_del.bundle.json")); !os.IsNotExist(err) {
			t.Fatalf("expected no archive bundle for --archive=false, stat err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(sessDir, "aud_gc_pinned_del.json")); err != nil {
			t.Fatalf("expected pinned session intact on disk, stat err=%v", err)
		}
	})

	// 4. Default CROSSVERIFY_SESSIONS_DIR resolution and RunSessionGC fatal error (exit 1).
	t.Run("env_sessions_dir_and_fatal_error_exit_1", func(t *testing.T) {
		envSessDir := filepath.Join(t.TempDir(), "env_sessions_not_created")
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", envSessDir)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"gc", "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("gc with env sessions dir failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		var report session.GCReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal env gc JSON: %v", err)
		}
		if report.Scanned != 0 {
			t.Fatalf("expected scanned=0 on nonexistent dir, got %d", report.Scanned)
		}
		if _, err := os.Stat(envSessDir); !os.IsNotExist(err) {
			t.Fatalf("gc must not create nonexistent sessions dir %s (stat err=%v)", envSessDir, err)
		}

		// Point --sessions-dir at a regular file so RunSessionGC fails cleanly with exit 1.
		notADir := filepath.Join(t.TempDir(), "file_not_dir")
		if err := os.WriteFile(notADir, []byte("not a directory"), 0o600); err != nil {
			t.Fatalf("write file_not_dir: %v", err)
		}
		out.Reset()
		errOut.Reset()
		code = Run(ctx, []string{"gc", "--sessions-dir", notADir}, strings.NewReader(""), &out, &errOut)
		if code != 1 || errOut.Len() == 0 {
			t.Fatalf("expected exit 1 + stderr on invalid sessions dir file, got code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
	})

	// 5. Invalid flags / durations return exit 2 cleanly.
	t.Run("validation_errors_exit_2", func(t *testing.T) {
		badCases := [][]string{
			{"gc", "--max-age", "-1d"},
			{"gc", "--max-age", "0d"},
			{"gc", "--max-age", "bogus"},
			{"gc", "--max-age", ""},
			{"gc", "--sessions-dir", ""},
			{"gc", "--unknown-flag"},
			{"gc", "extra-positional"},
		}
		for _, args := range badCases {
			var out, errOut bytes.Buffer
			code := Run(ctx, args, strings.NewReader(""), &out, &errOut)
			if code != 2 {
				t.Errorf("args=%v got exit %d, want 2 (stdout=%q stderr=%q)", args, code, out.String(), errOut.String())
			}
			if errOut.Len() == 0 {
				t.Errorf("args=%v expected stderr diagnostic", args)
			}
		}
	})
}

func TestPhase5CLIGCCustomSessionsDirRetainsAuthOlderThan480mUnderOperatorPolicy(t *testing.T) {
	isolateCLIGCOperatorEnv(t)
	ctx := context.Background()

	opPath, err := config.OperatorConfigPath()
	if err != nil {
		t.Fatalf("config.OperatorConfigPath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
		t.Fatalf("MkdirAll operator config dir: %v", err)
	}
	opYAML := "git_policy:\n  mode: protected\n  pass_ttl_minutes: 1440\n"
	if err := os.WriteFile(opPath, []byte(opYAML), 0o600); err != nil {
		t.Fatalf("write operator config.yaml: %v", err)
	}

	customSessDir := filepath.Join(t.TempDir(), "custom_sessions")
	store, err := session.NewStore(customSessDir)
	if err != nil {
		t.Fatalf("NewStore(customSessDir): %v", err)
	}

	now := time.Now().UTC()
	nineHoursAgo := now.Add(-9 * time.Hour)        // 540m > 480m default, <= 1440m operator policy
	twentyFiveHoursAgo := now.Add(-25 * time.Hour) // 1500m > 1440m operator policy
	gitCtx := &types.TrustedGitContext{
		Available:         true,
		InventoryComplete: true,
		HeadFullSHA:       strings.Repeat("a", 40),
		HeadTreeSHA:       strings.Repeat("b", 40),
	}

	sess9h := savePhase5CLIGCSessionFixture(t, store, "aud_cli_gc_pass_9h", types.JobCompleted, types.VerdictPass, nineHoursAgo)
	session.BindPassSnapshot(sess9h, gitCtx, "v2.0", "ev_cli_gc_9h", nineHoursAgo)
	if err := store.Save(sess9h); err != nil {
		t.Fatalf("Save sess9h: %v", err)
	}

	sess25h := savePhase5CLIGCSessionFixture(t, store, "aud_cli_gc_pass_25h", types.JobCompleted, types.VerdictPass, twentyFiveHoursAgo)
	session.BindPassSnapshot(sess25h, gitCtx, "v2.0", "ev_cli_gc_25h", twentyFiveHoursAgo)
	if err := store.Save(sess25h); err != nil {
		t.Fatalf("Save sess25h: %v", err)
	}

	var out, errOut bytes.Buffer
	code := Run(ctx, []string{"gc", "--sessions-dir", customSessDir, "--max-age", "1h", "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("gc with custom --sessions-dir failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	var report session.GCReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal gc JSON: %v\nraw:\n%s", err, out.String())
	}
	if report.Scanned != 2 {
		t.Fatalf("expected scanned=2, got %+v", report)
	}
	if len(report.Warnings) != 0 {
		t.Fatalf("expected zero warnings with valid operator config, got %+v", report.Warnings)
	}
	if len(report.Pinned) != 1 || report.Pinned[0].AuditID != "aud_cli_gc_pass_9h" {
		t.Fatalf("expected pinned=[aud_cli_gc_pass_9h], got %+v", report.Pinned)
	}
	foundRoot2Pin := false
	for _, r := range report.Pinned[0].Reasons {
		if r == "root2:unexpired_pass_binding" {
			foundRoot2Pin = true
			break
		}
	}
	if !foundRoot2Pin {
		t.Fatalf("expected root2:unexpired_pass_binding pin reason for aud_cli_gc_pass_9h, got %+v", report.Pinned[0].Reasons)
	}
	if len(report.Archived) != 1 || report.Archived[0] != "aud_cli_gc_pass_25h" {
		t.Fatalf("expected archived=[aud_cli_gc_pass_25h], got %+v", report.Archived)
	}
	if len(report.Deleted) != 0 {
		t.Fatalf("expected deleted=[], got %+v", report.Deleted)
	}

	// 9-hour-old PASS session remains live on disk; 25-hour-old session is archived.
	if _, err := os.Stat(filepath.Join(customSessDir, "aud_cli_gc_pass_9h.json")); err != nil {
		t.Fatalf("expected 9h PASS session retained live on disk, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(customSessDir, "aud_cli_gc_pass_25h.json")); !os.IsNotExist(err) {
		t.Fatalf("expected 25h PASS session archived off live disk, stat err=%v", err)
	}
	if _, err := session.LoadArchivedAuditBundle(customSessDir, "aud_cli_gc_pass_25h"); err != nil {
		t.Fatalf("LoadArchivedAuditBundle(aud_cli_gc_pass_25h): %v", err)
	}

	// Unresolvable OperatorConfigPath must fail closed (exit 1) without mutating sessions.
	t.Run("unresolvable_operator_config_path_fails_closed", func(t *testing.T) {
		t.Setenv("APPDATA", "")
		t.Setenv("USERPROFILE", "")
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("HOME", "")

		var failOut, failErr bytes.Buffer
		failCode := Run(ctx, []string{"gc", "--sessions-dir", customSessDir, "--max-age", "1s", "--json"}, strings.NewReader(""), &failOut, &failErr)
		if failCode != 1 {
			t.Fatalf("expected exit 1 when OperatorConfigPath cannot be resolved, got %d (stdout=%q stderr=%q)", failCode, failOut.String(), failErr.String())
		}
		if !strings.Contains(failErr.String(), "resolve operator config path") {
			t.Fatalf("expected operator config path error on stderr, got %q", failErr.String())
		}
		if _, err := os.Stat(filepath.Join(customSessDir, "aud_cli_gc_pass_9h.json")); err != nil {
			t.Fatalf("fail-closed gc must not mutate live session on disk, stat err=%v", err)
		}
	})
}

func TestPhase5CLIEvalOfflineReplayAnd12DJSON(t *testing.T) {
	ctx := context.Background()
	benchDir := repoBenchmarksDir(t)

	// 1. --phase5=false --json returns exit 0 with valid BenchmarkReport JSON.
	t.Run("phase5_false_replay_json", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"eval", "--benchmarks-dir", benchDir, "--phase5=false", "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("eval --phase5=false --json failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		var report eval.BenchmarkReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal replay BenchmarkReport JSON: %v\nraw:\n%s", err, out.String())
		}
		if !report.ReleaseGate.Passed {
			t.Fatalf("expected replay release gate passed, got %+v", report.ReleaseGate)
		}
		if len(report.PerArchetype) < 7 {
			t.Fatalf("expected >= 7 archetypes, got %d", len(report.PerArchetype))
		}

		// Verify human-readable replay formatter renders cleanly.
		var human bytes.Buffer
		if err := printReplayEvalReport(&human, report, benchDir, false); err != nil {
			t.Fatalf("printReplayEvalReport human: %v", err)
		}
		for _, want := range []string{"CrossVerify Deterministic Replay Evaluation", "Release Gate: PASS", "Config C (Full 10X):"} {
			if !strings.Contains(human.String(), want) {
				t.Fatalf("human replay output missing %q:\n%s", want, human.String())
			}
		}
	})

	// 2. --phase5=true --json returns exit 0 with 12 covered dimensions and gate.passed == true.
	t.Run("phase5_true_12d_json", func(t *testing.T) {
		t.Parallel()
		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"eval", "--benchmarks-dir", benchDir, "--phase5=true", "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("eval --phase5=true --json failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
		}
		var report eval.Phase5BenchmarkReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal Phase5BenchmarkReport JSON: %v\nraw:\n%s", err, out.String())
		}
		if len(report.Metrics.DimensionsCovered) != 12 {
			t.Fatalf("expected 12 covered dimensions, got %d (%v)", len(report.Metrics.DimensionsCovered), report.Metrics.DimensionsCovered)
		}
		if !report.Gate.Passed {
			t.Fatalf("expected phase5 gate.passed == true, got %+v", report.Gate)
		}
		if report.Independent == nil {
			t.Fatalf("expected non-nil independent intelligence report in Phase 5 JSON output")
		}
		wantProjectIDs := []string{
			"01_go_invoice_service",
			"02_ts_taskflow_api",
			"03_py_pipeline_worker",
			"04_go_multi_module_order_platform",
			"05_polyglot_workspace_analytics",
			"06_live_crossverify_core_packages",
			"07_live_crossverify_intel_collab_packages",
			"08_ext_go_chi",
			"09_ext_ts_hono",
			"10_ext_py_starlette",
		}
		gotProjectIDs := make(map[string]bool, len(report.Independent.Projects))
		totalArchEmitted := 0
		totalArchValid := 0
		for _, p := range report.Independent.Projects {
			gotProjectIDs[p.ProjectID] = true
			totalArchEmitted += p.ArchitectureInsightsEmitted
			totalArchValid += p.ArchitectureInsightsValid
			wantProjPrec := 0.0
			if p.ArchitectureInsightsEmitted > 0 {
				wantProjPrec = float64(p.ArchitectureInsightsValid) / float64(p.ArchitectureInsightsEmitted)
			}
			if math.Abs(p.ArchitectureInsightPrecision-wantProjPrec) > 1e-9 {
				t.Fatalf("project %s: ArchitectureInsightPrecision=%.6f, want %.6f (%d/%d)",
					p.ProjectID, p.ArchitectureInsightPrecision, wantProjPrec, p.ArchitectureInsightsValid, p.ArchitectureInsightsEmitted)
			}
			if p.ArchitectureInsightsValid > 0 && p.ArchitectureInsightPrecision <= 0 {
				t.Fatalf("project %s: expected ArchitectureInsightPrecision > 0 when valid=%d, got %.6f",
					p.ProjectID, p.ArchitectureInsightsValid, p.ArchitectureInsightPrecision)
			}
		}
		if totalArchEmitted <= 0 {
			t.Fatalf("expected total emitted architecture insights > 0 across projects, got %d", totalArchEmitted)
		}
		wantAggArchPrec := float64(totalArchValid) / float64(totalArchEmitted)
		if math.Abs(report.Independent.ArchitectureInsightPrecision-wantAggArchPrec) > 1e-9 {
			t.Fatalf("aggregate ArchitectureInsightPrecision=%.6f, want %.6f (%d/%d)",
				report.Independent.ArchitectureInsightPrecision, wantAggArchPrec, totalArchValid, totalArchEmitted)
		}
		for _, wantID := range wantProjectIDs {
			if !gotProjectIDs[wantID] {
				t.Fatalf("expected independent report to include project %q, got %v", wantID, gotProjectIDs)
			}
		}
		if len(report.Independent.Limitations) < 4 {
			t.Fatalf("expected >= 4 measurement Limitations in Phase 5 JSON independent report, got %+v", report.Independent.Limitations)
		}
		joinedLims := strings.ToLower(strings.Join(report.Independent.Limitations, "\n"))
		for _, wantLim := range []string{"static-only", "synthetic", "internal go package", "line numbers", "connect()", "replace"} {
			if !strings.Contains(joinedLims, wantLim) {
				t.Fatalf("expected independent JSON Limitations to mention %q, got:\n%s", wantLim, joinedLims)
			}
		}
		if !strings.Contains(report.Independent.GateCoverage, "Phase 5 Release Gate") || !strings.Contains(strings.ToLower(report.Independent.GateCoverage), "separately") {
			t.Fatalf("expected independent JSON GateCoverage to explain separation from Phase 5 Release Gate, got %q", report.Independent.GateCoverage)
		}
		if report.Independent.CuratedFixtures == nil || report.Independent.CuratedFixtures.ProjectCount != 5 || len(report.Independent.CuratedFixtures.ProjectIDs) != 5 {
			t.Fatalf("expected CuratedFixtures with 5 projects in Phase 5 JSON, got %+v", report.Independent.CuratedFixtures)
		}
		if report.Independent.ExternalRepos == nil || report.Independent.ExternalRepos.ProjectCount != 3 || len(report.Independent.ExternalRepos.ProjectIDs) != 3 {
			t.Fatalf("expected ExternalRepos with 3 projects in Phase 5 JSON, got %+v", report.Independent.ExternalRepos)
		}
		if report.Independent.LiveInternalRepos == nil || report.Independent.LiveInternalRepos.ProjectCount != 2 || len(report.Independent.LiveInternalRepos.ProjectIDs) != 2 {
			t.Fatalf("expected LiveInternalRepos with 2 projects in Phase 5 JSON, got %+v", report.Independent.LiveInternalRepos)
		}
		if report.Independent.ModelAssisted == nil || report.Independent.ModelAssisted.Executed || report.Independent.ModelAssisted.RegressionPairedApplicable {
			t.Fatalf("expected offline ModelAssisted Executed=false and RegressionPairedApplicable=false, got %+v", report.Independent.ModelAssisted)
		}
		if report.Independent.HumanEvaluation == nil || report.Independent.HumanEvaluation.Executed || report.Independent.HumanEvaluation.Status != "not_conducted" {
			t.Fatalf("expected HumanEvaluation Executed=false Status=not_conducted in Phase 5 JSON, got %+v", report.Independent.HumanEvaluation)
		}
		if !strings.Contains(out.String(), `"regression_paired_applicable": false`) {
			t.Fatalf("expected Phase 5 JSON to explicitly emit regression_paired_applicable: false")
		}

		// Verify human-readable Phase 5 formatter includes 12/12, subsystem metrics, independent suite, separated cohorts, disclosures, limitations, and labeled gate scope.
		var human bytes.Buffer
		if err := printPhase5EvalReport(&human, &report, benchDir, false); err != nil {
			t.Fatalf("printPhase5EvalReport human: %v", err)
		}
		for _, want := range []string{
			"Dimensions:       12/12 covered",
			"Discovery:",
			"Impact:",
			"Conflicts:",
			"Stale evidence:",
			"Independent Real-World Intelligence Benchmark (10 project(s)):",
			"Arch prec:",
			"CuratedFixtures",
			"(5 project(s)):",
			"ExternalRepos",
			"(3 project(s)):",
			"LiveInternalRepos",
			"(2 project(s)):",
			"ModelAssisted:",
			"regression_paired_applicable=false",
			"HumanEvaluation:",
			"executed=false status=not_conducted",
			"Limitations:",
			"Phase 5 Release Gate: PASS",
			"separately from the independent",
			"[PASS] all_12_dimensions_covered",
		} {
			if !strings.Contains(human.String(), want) {
				t.Fatalf("human phase5 output missing %q:\n%s", want, human.String())
			}
		}
	})
}

func TestPhase5CLIEvalLiveFailClosedAndFlagValidation(t *testing.T) {
	ctx := context.Background()

	// 1. --live with missing/empty config fails closed (exit 1, mentions live credentials/config, no fake stdout).
	t.Run("live_missing_config_fails_closed", func(t *testing.T) {
		emptyCfg := filepath.Join(t.TempDir(), "missing_config.yaml")
		t.Setenv("CROSSVERIFY_CONFIG", emptyCfg)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"eval", "--live", "--budget-usd", "1.0"}, strings.NewReader(""), &out, &errOut)
		if code != 1 {
			t.Fatalf("expected exit 1 on --live with missing config, got %d (stdout=%q stderr=%q)", code, out.String(), errOut.String())
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout on fail-closed --live (must not fake results), got %q", out.String())
		}
		lowerErr := strings.ToLower(errOut.String())
		if !strings.Contains(lowerErr, "credential") || !strings.Contains(lowerErr, "config") {
			t.Fatalf("expected stderr to mention live credentials and config, got %q", errOut.String())
		}
	})

	// 2. --live with an empty config file (no models/credentials) fails closed.
	t.Run("live_empty_config_file_fails_closed", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "empty_config.yaml")
		if err := os.WriteFile(cfgPath, []byte("models: []\n"), 0o600); err != nil {
			t.Fatalf("write empty config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"eval", "--live", "--budget-usd", "1.0", "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 1 {
			t.Fatalf("expected exit 1 on --live with empty config, got %d (stdout=%q stderr=%q)", code, out.String(), errOut.String())
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout on fail-closed --live --json, got %q", out.String())
		}
		lowerErr := strings.ToLower(errOut.String())
		if !strings.Contains(lowerErr, "credential") || !strings.Contains(lowerErr, "--budget-usd") {
			t.Fatalf("expected stderr to mention live credentials and --budget-usd, got %q", errOut.String())
		}
	})

	// 3. --live with configured models/credentials still fails closed (never synthesizes fake live metrics).
	t.Run("live_configured_models_fails_closed_without_fake_metrics", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "live_config.yaml")
		cfgYAML := `providers:
  openai:
    type: openai_compat
    base_url: "https://api.openai.com/v1"
    api_key: "sk-test-placeholder"
models:
  - alias: openai-gpt
    family: openai
    provider: openai
    model: "gpt-5.4"
`
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write live config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"eval", "--live", "--budget-usd", "1.0", "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 1 {
			t.Fatalf("expected exit 1 on --live without enabled live runner, got %d (stdout=%q stderr=%q)", code, out.String(), errOut.String())
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout on fail-closed --live (no fake metrics), got %q", out.String())
		}
		if !strings.Contains(strings.ToLower(errOut.String()), "not enabled") {
			t.Fatalf("expected stderr to explain live execution not enabled, got %q", errOut.String())
		}
	})

	// 3b. CROSSVERIFY_ENABLE_LIVE_BENCHMARK=1 env var MUST NOT authorize live calls; ONLY explicit --enable-live-runner may.
	t.Run("live_env_var_does_not_enable_live_runner", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{}"}}]}`))
		}))
		defer srv.Close()

		cfgPath := filepath.Join(t.TempDir(), "local_live_config.yaml")
		cfgYAML := fmt.Sprintf(`providers:
  mock:
    type: openai_compat
    base_url: %q
    api_key: "sk-test-local-live"
models:
  - alias: mock-gpt
    family: openai
    provider: mock
    model: "gpt-mock"
    pricing:
      input_per_1m: 0.5
      output_per_1m: 0.5
      fixed_per_call_usd: 0.01
`, srv.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write local live config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
		t.Setenv("CROSSVERIFY_ENABLE_LIVE_BENCHMARK", "1")
		benchDir := repoBenchmarksDir(t)

		// Help output must not advertise CROSSVERIFY_ENABLE_LIVE_BENCHMARK.
		var helpOut, helpErr bytes.Buffer
		if code := Run(ctx, []string{"eval", "--help"}, strings.NewReader(""), &helpOut, &helpErr); code != 0 {
			t.Fatalf("eval --help failed: code=%d stderr=%q", code, helpErr.String())
		}
		if strings.Contains(helpOut.String(), "CROSSVERIFY_ENABLE_LIVE_BENCHMARK") {
			t.Fatalf("eval --help must not mention CROSSVERIFY_ENABLE_LIVE_BENCHMARK:\n%s", helpOut.String())
		}

		// (a) Omitted --enable-live-runner with CROSSVERIFY_ENABLE_LIVE_BENCHMARK=1 -> nonzero exit, ZERO HTTP requests.
		var outA, errA bytes.Buffer
		codeA := Run(ctx, []string{"eval", "--live", "--budget-usd", "1.0", "--benchmarks-dir", benchDir, "--json"}, strings.NewReader(""), &outA, &errA)
		if codeA == 0 {
			t.Fatalf("expected nonzero exit when --enable-live-runner is omitted despite CROSSVERIFY_ENABLE_LIVE_BENCHMARK=1 (stdout=%q stderr=%q)", outA.String(), errA.String())
		}
		if outA.Len() != 0 {
			t.Fatalf("expected empty stdout when live runner is not enabled, got %q", outA.String())
		}
		if !strings.Contains(strings.ToLower(errA.String()), "not enabled") {
			t.Fatalf("expected stderr to state live execution not enabled, got %q", errA.String())
		}
		if strings.Contains(errA.String(), "CROSSVERIFY_ENABLE_LIVE_BENCHMARK") {
			t.Fatalf("stderr must not suggest CROSSVERIFY_ENABLE_LIVE_BENCHMARK: %q", errA.String())
		}
		if calls.Load() != 0 {
			t.Fatalf("expected ZERO provider HTTP requests when --enable-live-runner is omitted, got %d", calls.Load())
		}

		// (b) Explicit --enable-live-runner=false with CROSSVERIFY_ENABLE_LIVE_BENCHMARK=1 -> nonzero exit, ZERO HTTP requests.
		var outB, errB bytes.Buffer
		codeB := Run(ctx, []string{"eval", "--live", "--enable-live-runner=false", "--budget-usd", "1.0", "--benchmarks-dir", benchDir, "--json"}, strings.NewReader(""), &outB, &errB)
		if codeB == 0 {
			t.Fatalf("expected nonzero exit when --enable-live-runner=false despite CROSSVERIFY_ENABLE_LIVE_BENCHMARK=1 (stdout=%q stderr=%q)", outB.String(), errB.String())
		}
		if outB.Len() != 0 {
			t.Fatalf("expected empty stdout when --enable-live-runner=false, got %q", outB.String())
		}
		if !strings.Contains(strings.ToLower(errB.String()), "not enabled") {
			t.Fatalf("expected stderr to state live execution not enabled, got %q", errB.String())
		}
		if calls.Load() != 0 {
			t.Fatalf("expected ZERO provider HTTP requests when --enable-live-runner=false, got %d", calls.Load())
		}
	})

	// 3c. Human-readable CLI output includes bound_violated and uncertain cost when ModelAssisted executed.
	t.Run("live_cli_prints_bound_violated_and_uncertain_cost", func(t *testing.T) {
		tmpRoot := t.TempDir()
		indDir := filepath.Join(tmpRoot, "ind")
		orcDir := filepath.Join(tmpRoot, "ind_oracles")
		pDir := filepath.Join(indDir, "p1_cli_bound", "pkg")
		if err := os.MkdirAll(pDir, 0o755); err != nil {
			t.Fatalf("mkdir pDir: %v", err)
		}
		if err := os.MkdirAll(orcDir, 0o755); err != nil {
			t.Fatalf("mkdir orcDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(indDir, "p1_cli_bound", "go.mod"), []byte("module example.com/p1\n\ngo 1.22\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pDir, "svc.go"), []byte("package pkg\n\nfunc Run() error { return nil }\n"), 0o600); err != nil {
			t.Fatalf("write svc.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(orcDir, "p1_cli_bound.json"), []byte(`{"project_id":"p1_cli_bound","language":"go","description":"CLI bound test"}`), 0o600); err != nil {
			t.Fatalf("write oracle: %v", err)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-cli","choices":[{"index":0,"message":{"role":"assistant","content":"{\"opportunities\":[],\"evolution_risks\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2000000,"completion_tokens":1000000,"total_tokens":3000000}}`))
		}))
		defer srv.Close()

		cfgPath := filepath.Join(t.TempDir(), "cli_bound_config.yaml")
		cfgYAML := fmt.Sprintf(`providers:
  mock:
    type: openai_compat
    base_url: %q
    api_key: "sk-test-cli-bound"
models:
  - alias: mock-gpt
    family: openai
    provider: mock
    model: "gpt-mock"
    pricing:
      input_per_1m: 1.0
      output_per_1m: 1.0
      fixed_per_call_usd: 0.01
`, srv.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"eval", "--live", "--enable-live-runner", "--budget-usd", "0.50", "--benchmarks-dir", indDir}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("expected exit 0 on structured bound-violated live report, got %d (stdout=%q stderr=%q)", code, out.String(), errOut.String())
		}
		for _, want := range []string{
			"stop=provider_billing_bound_violated",
			"bound_violated=true",
			"regression_paired_applicable=false",
			"cost=$3.0100",
			"uncertain=$0.0000",
			"BoundViolation:",
			"CuratedFixtures",
			"ExternalRepos",
			"LiveInternalRepos",
			"HumanEvaluation: executed=false status=not_conducted",
		} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("expected live CLI output to contain %q, got:\n%s", want, out.String())
			}
		}
	})

	// 4. Invalid --budget-usd, missing --benchmarks-dir, unknown flags, positional args exit 2.
	t.Run("budget_and_flag_validation_exit_2", func(t *testing.T) {
		badCases := [][]string{
			{"eval", "--budget-usd", "0"},
			{"eval", "--budget-usd", "-5"},
			{"eval", "--budget-usd", "NaN"},
			{"eval", "--budget-usd", "Inf"},
			{"eval", "--budget-usd", "-Inf"},
			{"eval", "--live", "--budget-usd", "0"},
			{"eval", "--live", "--budget-usd", "-5"},
			{"eval", "--benchmarks-dir", ""},
			{"eval", "--benchmarks-dir", filepath.Join(t.TempDir(), "does_not_exist")},
			{"eval", "--unknown-flag"},
			{"eval", "extra-positional"},
		}
		for _, args := range badCases {
			var out, errOut bytes.Buffer
			code := Run(ctx, args, strings.NewReader(""), &out, &errOut)
			if code != 2 {
				t.Errorf("args=%v got exit %d, want 2 (stdout=%q stderr=%q)", args, code, out.String(), errOut.String())
			}
			if errOut.Len() == 0 {
				t.Errorf("args=%v expected stderr diagnostic", args)
			}
		}
	})
}

func TestPhase7CLIEvalSeparatedCohortsTextAndLiveJSON(t *testing.T) {
	ctx := context.Background()
	benchDir := repoBenchmarksDir(t)

	// 1. Offline Phase 5 text renderer displays all 3 real separated static cohorts + ModelAssisted + HumanEvaluation.
	t.Run("offline_phase5_text_renders_separated_cohorts", func(t *testing.T) {
		repoRoot := filepath.Dir(filepath.Dir(benchDir))
		indDir := filepath.Join(filepath.Dir(benchDir), "benchmarks_independent")
		indRep, err := eval.RunIndependentIntelligenceBenchmark(ctx, indDir, repoRoot)
		if err != nil {
			t.Fatalf("RunIndependentIntelligenceBenchmark: %v", err)
		}
		var out bytes.Buffer
		phase5Rep := &eval.Phase5BenchmarkReport{
			EvaluationMode: "phase5_12d_quality",
			Metrics:        eval.Phase5QualityMetrics{DimensionsCovered: eval.AllEngineeringDimensions()},
			Gate:           eval.Phase5ReleaseGateDecision{Passed: true},
			Independent:    indRep,
		}
		if err := printPhase5EvalReport(&out, phase5Rep, benchDir, false); err != nil {
			t.Fatalf("printPhase5EvalReport: %v", err)
		}
		text := out.String()
		for _, want := range []string{
			"Separated Static Cohorts (disjoint):",
			"CuratedFixtures    (5 project(s)):",
			"ExternalRepos      (3 project(s)):",
			"LiveInternalRepos  (2 project(s)):",
			"omission=n/a",
			"ModelAssisted:    executed=false skip_reason=offline_static_only_mode regression_paired_applicable=false",
			"HumanEvaluation:  executed=false status=not_conducted",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("offline eval text missing %q:\n%s", want, text)
			}
		}
	})

	// 2. Live --json mode emits separated cohorts, paired deltas, regression_paired_applicable=false, and HumanEvaluation.
	t.Run("live_json_emits_separated_cohorts_and_disclosures", func(t *testing.T) {
		tmpRoot := t.TempDir()
		indDir := filepath.Join(tmpRoot, "ind")
		orcDir := filepath.Join(tmpRoot, "ind_oracles")
		pDir := filepath.Join(indDir, "p1_live_json", "pkg")
		if err := os.MkdirAll(pDir, 0o755); err != nil {
			t.Fatalf("mkdir pDir: %v", err)
		}
		if err := os.MkdirAll(orcDir, 0o755); err != nil {
			t.Fatalf("mkdir orcDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(indDir, "p1_live_json", "go.mod"), []byte("module example.com/p1\n\ngo 1.22\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pDir, "svc.go"), []byte("package pkg\n\nfunc Run() error { return nil }\n"), 0o600); err != nil {
			t.Fatalf("write svc.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(orcDir, "p1_live_json.json"), []byte(`{"project_id":"p1_live_json","language":"go","description":"CLI live JSON cohort test"}`), 0o600); err != nil {
			t.Fatalf("write oracle: %v", err)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-live-json","choices":[{"index":0,"message":{"role":"assistant","content":"{\"opportunities\":[],\"evolution_risks\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":500,"completion_tokens":20,"total_tokens":520}}`))
		}))
		defer srv.Close()

		cfgPath := filepath.Join(t.TempDir(), "live_json_config.yaml")
		cfgYAML := fmt.Sprintf(`providers:
  mock:
    type: openai_compat
    base_url: %q
    api_key: "sk-test-live-json"
models:
  - alias: mock-gpt
    family: openai
    provider: mock
    model: "gpt-mock"
    pricing:
      input_per_1m: 0.5
      output_per_1m: 0.5
      fixed_per_call_usd: 0.01
`, srv.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

		var out, errOut bytes.Buffer
		code := Run(ctx, []string{"eval", "--live", "--enable-live-runner", "--budget-usd", "0.50", "--benchmarks-dir", indDir, "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("expected exit 0 on live --json, got %d (stdout=%q stderr=%q)", code, out.String(), errOut.String())
		}
		var rep eval.IndependentIntelligenceReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal live JSON report: %v\nraw:\n%s", err, out.String())
		}
		if rep.CuratedFixtures == nil || rep.CuratedFixtures.ProjectCount != 1 || rep.ExternalRepos == nil || rep.ExternalRepos.ProjectCount != 0 || rep.LiveInternalRepos == nil || rep.LiveInternalRepos.ProjectCount != 0 {
			t.Fatalf("unexpected live JSON cohorts: curated=%+v external=%+v live=%+v", rep.CuratedFixtures, rep.ExternalRepos, rep.LiveInternalRepos)
		}
		if rep.ModelAssisted == nil || !rep.ModelAssisted.Executed || rep.ModelAssisted.RegressionPairedApplicable {
			t.Fatalf("expected live ModelAssisted Executed=true RegressionPairedApplicable=false, got %+v", rep.ModelAssisted)
		}
		if rep.ModelAssisted.RegressionPairedNote != eval.RegressionPairedStaticOnlyNote {
			t.Fatalf("expected RegressionPairedNote=%q, got %q", eval.RegressionPairedStaticOnlyNote, rep.ModelAssisted.RegressionPairedNote)
		}
		if rep.HumanEvaluation == nil || rep.HumanEvaluation.Executed || rep.HumanEvaluation.Status != "not_conducted" {
			t.Fatalf("expected HumanEvaluation Executed=false Status=not_conducted, got %+v", rep.HumanEvaluation)
		}
	})
}
