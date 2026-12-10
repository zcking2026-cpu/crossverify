package sandbox

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"crossverify/internal/types"
)

// TestExecRawOutputObserverHelper is an in-process helper entrypoint invoked by
// TestRunVerifyCommandConfinedRawOutputObserver to emit >64KB output with a middle
// marker and a secret token that must be redacted before reaching RawOutputObserver.
func TestExecRawOutputObserverHelper(t *testing.T) {
	if os.Getenv("CROSSVERIFY_EXEC_OBSERVER_HELPER") != "1" {
		return
	}
	fmt.Print("HEAD_START_MARKER\n")
	fmt.Print(strings.Repeat("head-padding-line-0123456789abcdef\n", 1000))
	fmt.Print("MIDDLE_MARKER_JSON_EVENT\n")
	fmt.Print("MID_SECRET=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n")
	fmt.Print(strings.Repeat("tail-padding-line-0123456789abcdef\n", 1000))
	fmt.Print("TAIL_END_MARKER\n")
	os.Exit(0)
}

func TestRunVerifyCommandConfinedRawOutputObserver(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	ws := t.TempDir()
	stagingDir := t.TempDir()
	stagingTmpDir := t.TempDir()

	sb, err := New(ws, map[string]types.VerifyCommand{
		"big_cmd": {
			Cmd:            []string{exe, "-test.run=^TestExecRawOutputObserverHelper$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	t.Setenv("CROSSVERIFY_EXEC_OBSERVER_HELPER", "1")

	var (
		observedRaw string
		callCount   int
	)
	res, warns, err := sb.RunVerifyCommandConfined(context.Background(), "big_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		AllowUnconfined:      true,
		RequireExecutionSafe: true,
		RawOutputObserver: func(rawOutput string) {
			callCount++
			observedRaw = rawOutput
		},
	})
	if err != nil {
		t.Fatalf("RunVerifyCommandConfined: %v", err)
	}
	if res.Status != "executed" || res.ExitCode != 0 {
		t.Fatalf("expected executed exit=0, got status=%s exit=%d reason=%q", res.Status, res.ExitCode, res.Reason)
	}
	if len(warns) != 1 {
		t.Fatalf("expected 1 unconfined warning, got %v", warns)
	}
	if callCount != 1 {
		t.Fatalf("expected RawOutputObserver to be invoked exactly once, got %d", callCount)
	}

	// RawOutputObserver MUST receive complete uncapped secret-redacted output.
	if len(observedRaw) <= 64*1024 {
		t.Fatalf("expected uncapped observed output > 64KB, got %d bytes", len(observedRaw))
	}
	for _, want := range []string{"HEAD_START_MARKER", "MIDDLE_MARKER_JSON_EVENT", "MID_SECRET=" + RedactionMarker, "TAIL_END_MARKER"} {
		if !strings.Contains(observedRaw, want) {
			t.Fatalf("observed raw output missing expected substring %q", want)
		}
	}
	if strings.Contains(observedRaw, "sk-proj-abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatalf("RawOutputObserver received unredacted secret")
	}

	// VerifyExecResult.Output MUST remain strictly capped at ~MaxOutputBytes head+tail.
	if len(res.Output) > MaxOutputBytes+128 {
		t.Fatalf("VerifyExecResult.Output exceeded cap: %d > %d+128", len(res.Output), MaxOutputBytes)
	}
	if !strings.Contains(res.Output, "output truncated to 32KB head+tail") {
		t.Fatalf("expected truncation marker in VerifyExecResult.Output")
	}
	if strings.Contains(res.Output, "MIDDLE_MARKER_JSON_EVENT") {
		t.Fatalf("expected middle marker to be truncated from VerifyExecResult.Output")
	}
	if strings.Contains(res.Output, "sk-proj-abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatalf("VerifyExecResult.Output leaked unredacted secret")
	}

	// Nil RawOutputObserver remains backward-compatible.
	resNil, _, err := sb.RunVerifyCommandConfined(context.Background(), "big_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		AllowUnconfined:      true,
		RequireExecutionSafe: true,
	})
	if err != nil || resNil.Status != "executed" || resNil.ExitCode != 0 {
		t.Fatalf("nil RawOutputObserver failed: res=%+v err=%v", resNil, err)
	}
	if len(resNil.Output) > MaxOutputBytes+128 || !strings.Contains(resNil.Output, "output truncated to 32KB head+tail") {
		t.Fatalf("expected capped output with nil RawOutputObserver, got len=%d", len(resNil.Output))
	}
}

func TestSanitizeVerifyEnvStripsHookAuthSecret(t *testing.T) {
	t.Parallel()
	rawEnv := []string{
		"PATH=/usr/bin",
		"CROSSVERIFY_HOST_FAMILY=google",
		"CROSSVERIFY_HOOK_AUTH_SECRET=supersecret",
		"crossverify_hook_auth_secret=lower-supersecret",
		"CROSSVERIFY_OVERRIDE_TOKEN=ovr_abc123",
		"CROSSVERIFY_CALLER_SESSION_ID=sess_launcher_upper",
		"crossverify_caller_session_id=sess_launcher_lower",
	}

	sanitized := SanitizeVerifyEnv(rawEnv)
	for _, kv := range sanitized {
		if strings.HasPrefix(strings.ToUpper(kv), "CROSSVERIFY_HOOK_AUTH_SECRET=") {
			t.Fatalf("SanitizeVerifyEnv failed to strip CROSSVERIFY_HOOK_AUTH_SECRET: %v", sanitized)
		}
		if strings.HasPrefix(strings.ToUpper(kv), "CROSSVERIFY_OVERRIDE_TOKEN=") {
			t.Fatalf("SanitizeVerifyEnv failed to strip CROSSVERIFY_OVERRIDE_TOKEN: %v", sanitized)
		}
		if strings.HasPrefix(strings.ToUpper(kv), "CROSSVERIFY_CALLER_SESSION_ID=") {
			t.Fatalf("SanitizeVerifyEnv failed to strip CROSSVERIFY_CALLER_SESSION_ID: %v", sanitized)
		}
	}
	wantKept := map[string]bool{
		"PATH=/usr/bin":                  false,
		"CROSSVERIFY_HOST_FAMILY=google": false,
	}
	for _, kv := range sanitized {
		if _, ok := wantKept[kv]; ok {
			wantKept[kv] = true
		}
	}
	for kv, seen := range wantKept {
		if !seen {
			t.Fatalf("SanitizeVerifyEnv dropped benign env entry %q: got %v", kv, sanitized)
		}
	}

	confined := buildConfinedVerifyEnv(rawEnv, "/tmp/staging")
	for _, kv := range confined {
		if strings.HasPrefix(strings.ToUpper(kv), "CROSSVERIFY_HOOK_AUTH_SECRET=") {
			t.Fatalf("buildConfinedVerifyEnv failed to strip CROSSVERIFY_HOOK_AUTH_SECRET: %v", confined)
		}
		if strings.HasPrefix(strings.ToUpper(kv), "CROSSVERIFY_CALLER_SESSION_ID=") {
			t.Fatalf("buildConfinedVerifyEnv failed to strip CROSSVERIFY_CALLER_SESSION_ID: %v", confined)
		}
	}
}
