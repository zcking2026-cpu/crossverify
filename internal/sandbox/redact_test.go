package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestRedactSecretsAllPatternsAndPlaceholders(t *testing.T) {
	t.Parallel()
	sentinels := []struct {
		name     string
		input    string
		sentinel string
	}{
		{
			name:     "openai_key",
			input:    `const k = "sk-proj-sentinelOpenAIKey1234567890"`,
			sentinel: "sk-proj-sentinelOpenAIKey1234567890",
		},
		{
			name:     "anthropic_key",
			input:    `key: sk-ant-api03-sentinelAnthropicKey987654321`,
			sentinel: "sk-ant-api03-sentinelAnthropicKey987654321",
		},
		{
			name:     "github_ghp",
			input:    `ghp_sentinelGitHubPersonalToken123456`,
			sentinel: "ghp_sentinelGitHubPersonalToken123456",
		},
		{
			name:     "github_gho",
			input:    `gho_sentinelOAuthToken1234567890`,
			sentinel: "gho_sentinelOAuthToken1234567890",
		},
		{
			name:     "github_ghu",
			input:    `ghu_sentinelUserToken1234567890`,
			sentinel: "ghu_sentinelUserToken1234567890",
		},
		{
			name:     "github_ghs",
			input:    `ghs_sentinelServerToken1234567890`,
			sentinel: "ghs_sentinelServerToken1234567890",
		},
		{
			name:     "github_ghr",
			input:    `ghr_sentinelRefreshToken1234567890`,
			sentinel: "ghr_sentinelRefreshToken1234567890",
		},
		{
			name:     "github_pat",
			input:    `github_pat_11ABCDEFG_sentinelFineGrainedToken999`,
			sentinel: "github_pat_11ABCDEFG_sentinelFineGrainedToken999",
		},
		{
			name:     "aws_access_key",
			input:    `aws_id = "AKIAIOSFODNN7EXAMPLE"`,
			sentinel: "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:     "google_api_key",
			input:    `gkey = "AIzaSySentinelGoogleApiKey_1234567890"`,
			sentinel: "AIzaSySentinelGoogleApiKey_1234567890",
		},
		{
			name:     "slack_bot_token",
			input:    `slack = "xoxb-123456789012-1234567890123-sentinelSlack"`,
			sentinel: "xoxb-123456789012-1234567890123-sentinelSlack",
		},
		{
			name:     "slack_user_token",
			input:    `slack = "xoxp-9999999999-8888888888-sentinelUser"`,
			sentinel: "xoxp-9999999999-8888888888-sentinelUser",
		},
		{
			name:     "auth_bearer_header",
			input:    `Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.sentinelPayload.sig`,
			sentinel: "eyJhbGciOiJIUzI1NiJ9.sentinelPayload.sig",
		},
		{
			name:     "auth_bearer_json",
			input:    `{"Authorization": "Bearer sentinelBearerJSONToken12345"}`,
			sentinel: "sentinelBearerJSONToken12345",
		},
		{
			name:     "crossverify_ovr_token",
			input:    `token=ovr_sentinelOverride123456`,
			sentinel: "ovr_sentinelOverride123456",
		},
		{
			name:     "crossverify_ovr_dotted_token",
			input:    `ovr_0123456789abcdef.fedcba9876543210`,
			sentinel: "ovr_0123456789abcdef.fedcba9876543210",
		},
		{
			name:     "crossverify_override_env",
			input:    `CROSSVERIFY_OVERRIDE_TOKEN=sentinel_env_override_val git push`,
			sentinel: "sentinel_env_override_val",
		},
		{
			name:     "cred_api_key_quoted",
			input:    `api_key = "sentinelApiKeyValue999"`,
			sentinel: "sentinelApiKeyValue999",
		},
		{
			name:     "cred_apikey_colon",
			input:    `apikey: sentinelApikeyColon888`,
			sentinel: "sentinelApikeyColon888",
		},
		{
			name:     "cred_secret_key",
			input:    `"secret_key": "sentinelSecretKey777"`,
			sentinel: "sentinelSecretKey777",
		},
		{
			name:     "cred_secret",
			input:    `jwt_secret = "sentinelJwtSecret666"`,
			sentinel: "sentinelJwtSecret666",
		},
		{
			name:     "cred_access_token",
			input:    `access_token: "sentinelAccessToken555"`,
			sentinel: "sentinelAccessToken555",
		},
		{
			name:     "cred_auth_token",
			input:    `auth_token = sentinelAuthToken444`,
			sentinel: "sentinelAuthToken444",
		},
		{
			name:     "cred_password",
			input:    `db_password = "sentinelPassword333"`,
			sentinel: "sentinelPassword333",
		},
		{
			name:     "cred_passwd",
			input:    `passwd: sentinelPasswd222`,
			sentinel: "sentinelPasswd222",
		},
		{
			name:     "cred_private_key",
			input:    `private_key = "sentinelPrivateKey111"`,
			sentinel: "sentinelPrivateKey111",
		},
	}

	for _, tc := range sentinels {
		t.Run(tc.name, func(t *testing.T) {
			red, count := RedactSecrets(tc.input)
			if count < 1 {
				t.Fatalf("expected redaction count >= 1 for %s, got 0 (out=%q)", tc.name, red)
			}
			if strings.Contains(red, tc.sentinel) {
				t.Fatalf("sentinel %q leaked in redacted output: %q", tc.sentinel, red)
			}
			if !strings.Contains(red, RedactionMarker) {
				t.Fatalf("expected RedactionMarker %q in output: %q", RedactionMarker, red)
			}
			// Idempotency: redacting already-redacted text must make zero further changes.
			red2, count2 := RedactSecrets(red)
			if count2 != 0 || red2 != red {
				t.Fatalf("expected idempotent redaction, got count=%d red2=%q vs red=%q", count2, red2, red)
			}
		})
	}

	// Placeholders and short/non-secret expressions must NOT be redacted.
	preserved := []string{
		`api_key: ${OPENAI_API_KEY}`,
		`api_key: "${OPENAI_API_KEY}"`,
		`password = "$DB_PASSWORD"`,
		`Authorization: Bearer ${API_TOKEN}`,
		`secret_key = "short7"`,
		`token = "sk-short"`,
		`api_key := os.Getenv("MY_KEY")`,
		`APIKey: cfg.APIKey`,
	}
	for _, line := range preserved {
		red, count := RedactSecrets(line)
		if count != 0 || red != line {
			t.Fatalf("expected non-secret/placeholder %q to remain unchanged, got count=%d red=%q", line, count, red)
		}
	}
}

func TestRedactLinesWithRangesPEMAndContiguousMerging(t *testing.T) {
	t.Parallel()
	raw := strings.Join([]string{
		"package auth",
		"const AppName = \"demo\"",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEpAIBAAKCAQEAsentinelPEMBodyLine1",
		"MIIEpAIBAAKCAQEAsentinelPEMBodyLine2",
		"-----END RSA PRIVATE KEY-----",
		"var EnvPlaceholder = \"${MY_API_KEY}\"",
		"api_key = \"sk-sentinelInlineKey1234567890\"",
		"func Healthy() bool { return true }",
	}, "\n") + "\n"

	red, vis, redRanges, count := RedactLinesWithRanges(raw, 10)
	if count < 5 {
		t.Fatalf("expected at least 5 redactions (4 PEM lines + 1 API key), got %d", count)
	}
	for _, leak := range []string{
		"BEGIN RSA PRIVATE KEY",
		"sentinelPEMBodyLine1",
		"sentinelPEMBodyLine2",
		"END RSA PRIVATE KEY",
		"sk-sentinelInlineKey1234567890",
	} {
		if strings.Contains(red, leak) {
			t.Fatalf("secret %q leaked in RedactLinesWithRanges output:\n%s", leak, red)
		}
	}
	if !strings.Contains(red, "${MY_API_KEY}") {
		t.Fatalf("expected ${MY_API_KEY} placeholder to remain visible:\n%s", red)
	}

	wantVis := []types.LineRange{
		{StartLine: 10, EndLine: 11},
		{StartLine: 16, EndLine: 16},
		{StartLine: 18, EndLine: 18},
	}
	wantRed := []types.LineRange{
		{StartLine: 12, EndLine: 15},
		{StartLine: 17, EndLine: 17},
	}
	if !slices.Equal(vis, wantVis) {
		t.Fatalf("visible ranges = %+v, want %+v", vis, wantVis)
	}
	if !slices.Equal(redRanges, wantRed) {
		t.Fatalf("redacted ranges = %+v, want %+v", redRanges, wantRed)
	}
}

func TestExpandedDefaultDenyPatterns(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	sensitiveFiles := []string{
		"id_ed25519",
		"id_ed25519.pub",
		"id_ecdsa",
		"cert.p12",
		"bundle.pfx",
		"keystore.jks",
		".npmrc",
		".pypirc",
		".netrc",
		"prod-kubeconfig.yaml",
		"terraform.tfstate",
		"terraform.tfstate.backup",
		"override_auth.json",
	}
	for _, name := range sensitiveFiles {
		if err := os.WriteFile(filepath.Join(ws, name), []byte("SENSITIVE=1\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, name := range sensitiveFiles {
		if !sb.IsSensitivePath(name) {
			t.Fatalf("expected IsSensitivePath(%q) = true", name)
		}
		if _, _, err := sb.ReadFile(name, 1, 10); err == nil {
			t.Fatalf("expected ReadFile(%q) to be denied by defaultDenyPatterns", name)
		}
	}
}

func TestDualPlaneEgressRedactionAcrossToolsAndEnvSanitization(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx := context.Background()
	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "tester")
	runGit("config", "user.email", "tester@example.com")

	sentinelOpenAI := "sk-proj-DualPlaneSentinelOpenAI1234567890"
	sentinelGitHub := "ghp_DualPlaneSentinelGitHubToken987654"
	sentinelAWS := "AKIAIOSFODNN7SENTINL"
	sentinelPEMBody := "MIIEpAIBAAKCAQEADualPlaneSentinelPEMBodyLine"
	sentinelCommitMsg := "ghp_CommitLogSentinelToken12345678"
	sentinelExecOut := redactProbeSentinelExecOut
	sentinelEnvOpenAI := "sk-proj-ChildEnvSentinelOpenAI111122223333"
	sentinelEnvOverride := "ovr_ChildEnvSentinelOverride123456"

	initialApp := strings.Join([]string{
		"package app",
		"const Name = \"v1\"",
		"const Key = \"" + sentinelOpenAI + "\"",
		"const EnvRef = \"${OPENAI_API_KEY}\"",
		"const PEM = `",
		"-----BEGIN RSA PRIVATE KEY-----",
		sentinelPEMBody,
		"-----END RSA PRIVATE KEY-----",
		"`",
		"func Version() int { return 1 }",
	}, "\n") + "\n"

	appPath := filepath.Join(ws, "app.go")
	if err := os.WriteFile(appPath, []byte(initialApp), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "initial commit with "+sentinelCommitMsg)

	// Update working tree with additional sentinels + a visible line change.
	updatedApp := strings.Join([]string{
		"package app",
		"const Name = \"v2\"",
		"const Key = \"" + sentinelOpenAI + "\"",
		"const EnvRef = \"${OPENAI_API_KEY}\"",
		"const PEM = `",
		"-----BEGIN RSA PRIVATE KEY-----",
		sentinelPEMBody,
		"-----END RSA PRIVATE KEY-----",
		"`",
		"const GH = \"" + sentinelGitHub + "\"",
		"const AWS = \"" + sentinelAWS + "\"",
		"func Version() int { return 2 }",
	}, "\n") + "\n"
	if err := os.WriteFile(appPath, []byte(updatedApp), 0o600); err != nil {
		t.Fatalf("write updated app.go: %v", err)
	}

	rawSum := sha256.Sum256([]byte(updatedApp))
	wantRawSHA := hex.EncodeToString(rawSum[:])

	// Prepare verify command that prints a secret and checks whether secret env vars were stripped.
	// Use the compiled test binary helper instead of spawning PowerShell/CLR on Windows, which can
	// exceed 15s cold-start under heavy parallel CI runner load.
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	verifyCmd := []string{testBin, "-test.run=^TestDualPlaneEgressRedactionHelperProcess$"}

	t.Setenv("CROSSVERIFY_REDACT_PROBE_HELPER", "1")
	t.Setenv("OPENAI_API_KEY", sentinelEnvOpenAI)
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", sentinelEnvOverride)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-sentinel-99999999")
	t.Setenv("CROSSVERIFY_SAFE_TEST_VAR", "safe-preserved-value")

	sb, err := New(ws, map[string]types.VerifyCommand{
		"probe": {Cmd: verifyCmd, TimeoutSeconds: 30},
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	allSentinels := []string{
		sentinelOpenAI,
		sentinelGitHub,
		sentinelAWS,
		sentinelPEMBody,
		sentinelCommitMsg,
		sentinelExecOut,
		sentinelEnvOpenAI,
		sentinelEnvOverride,
	}
	assertNoLeaks := func(label, text string) {
		t.Helper()
		for _, s := range allSentinels {
			if strings.Contains(text, s) {
				t.Fatalf("%s leaked raw sentinel %q in:\n%s", label, s, text)
			}
		}
	}

	// 1. ReadFile + ExecuteToolWithEvidence: Plane 2 redacted, Plane 1 raw SHA intact, ranges accurate.
	readOut, readEvs, err := sb.ExecuteToolWithEvidence(ctx, "read_file", `{"path":"app.go"}`)
	if err != nil {
		t.Fatalf("read_file: %v", err)
	}
	assertNoLeaks("read_file", readOut)
	if !strings.Contains(readOut, "${OPENAI_API_KEY}") {
		t.Fatalf("read_file should preserve ${OPENAI_API_KEY} placeholder:\n%s", readOut)
	}
	if len(readEvs) != 1 {
		t.Fatalf("expected 1 FileEvidence from read_file, got %+v", readEvs)
	}
	ev := readEvs[0]
	if ev.ContentSHA256 != wantRawSHA || ev.SourceContentSHA256 != wantRawSHA {
		t.Fatalf("Plane 1 raw SHA mismatch: ContentSHA256=%q SourceContentSHA256=%q want=%q",
			ev.ContentSHA256, ev.SourceContentSHA256, wantRawSHA)
	}
	if ev.ContentLFSHA256 != wantRawSHA || ev.SourceLFSHA256 != wantRawSHA {
		t.Fatalf("Plane 1 LF SHA mismatch: ContentLFSHA256=%q SourceLFSHA256=%q want=%q",
			ev.ContentLFSHA256, ev.SourceLFSHA256, wantRawSHA)
	}
	wantVis := []types.LineRange{
		{StartLine: 1, EndLine: 2},
		{StartLine: 4, EndLine: 5},
		{StartLine: 9, EndLine: 9},
		{StartLine: 12, EndLine: 12},
	}
	wantRed := []types.LineRange{
		{StartLine: 3, EndLine: 3},
		{StartLine: 6, EndLine: 8},
		{StartLine: 10, EndLine: 11},
	}
	if !slices.Equal(ev.VisibleLineRanges, wantVis) {
		t.Fatalf("VisibleLineRanges = %+v, want %+v", ev.VisibleLineRanges, wantVis)
	}
	if !slices.Equal(ev.RedactedLineRanges, wantRed) {
		t.Fatalf("RedactedLineRanges = %+v, want %+v", ev.RedactedLineRanges, wantRed)
	}

	// Mid-PEM partial read (starting at line 7 inside PEM block) must STILL redact line 7.
	midOut, midEvs, err := sb.ExecuteToolWithEvidence(ctx, "read_file", `{"path":"app.go","start_line":7,"end_line":9}`)
	if err != nil {
		t.Fatalf("read_file mid-PEM: %v", err)
	}
	assertNoLeaks("read_file mid-PEM", midOut)
	if len(midEvs) != 1 || !slices.Equal(midEvs[0].RedactedLineRanges, []types.LineRange{{StartLine: 7, EndLine: 8}}) {
		t.Fatalf("mid-PEM RedactedLineRanges = %+v, want [{7 8}]", midEvs)
	}

	// 2. GrepSearch: matched lines (including PEM body and keys) must not leak sentinels.
	matches, _, err := sb.GrepSearch("const|Sentinel", "", "", 50)
	if err != nil {
		t.Fatalf("GrepSearch: %v", err)
	}
	if len(matches) == 0 {
		t.Fatalf("expected non-empty grep matches")
	}
	for _, m := range matches {
		assertNoLeaks("GrepSearch", m.Text)
	}

	// 3. GitDiff: output redacted; working-tree FileEvidence preserves Plane 1 raw SHA and RedactedLineRanges.
	diffOut, diffEvs, err := sb.ExecuteToolWithEvidence(ctx, "git_diff", `{"base":"uncommitted"}`)
	if err != nil {
		t.Fatalf("git_diff: %v", err)
	}
	assertNoLeaks("git_diff", diffOut)
	if len(diffEvs) == 0 {
		t.Fatalf("expected FileEvidence from git_diff")
	}
	foundDiffSHA := false
	foundDiffRedacted := false
	for _, dev := range diffEvs {
		if dev.Path == "app.go" && dev.ContentSHA256 == wantRawSHA && dev.SourceContentSHA256 == wantRawSHA {
			foundDiffSHA = true
		}
		if dev.Path == "app.go" && len(dev.RedactedLineRanges) > 0 {
			foundDiffRedacted = true
		}
	}
	if !foundDiffSHA || !foundDiffRedacted {
		t.Fatalf("expected git_diff FileEvidence with raw SHA and RedactedLineRanges, got %+v", diffEvs)
	}

	// 4. GitShow (file & commit) and GitLog: zero sentinel leaks.
	showFile, err := sb.GitShow(ctx, "HEAD", "app.go")
	if err != nil || !showFile.Available {
		t.Fatalf("GitShow file: res=%+v err=%v", showFile, err)
	}
	assertNoLeaks("GitShow(file)", showFile.Output)

	showCommit, err := sb.GitShow(ctx, "HEAD", "")
	if err != nil || !showCommit.Available {
		t.Fatalf("GitShow commit: res=%+v err=%v", showCommit, err)
	}
	assertNoLeaks("GitShow(commit)", showCommit.Output)

	logRes, err := sb.GitLog(ctx, 5, "")
	if err != nil || !logRes.Available {
		t.Fatalf("GitLog: res=%+v err=%v", logRes, err)
	}
	assertNoLeaks("GitLog", logRes.Output)

	// 5. RunVerifyCommand: strips secret env vars from child AND scrubs stdout/stderr.
	execRes, err := sb.RunVerifyCommand(ctx, "probe")
	if err != nil || execRes.Status != "executed" || execRes.ExitCode != 0 {
		t.Fatalf("RunVerifyCommand failed: res=%+v err=%v", execRes, err)
	}
	assertNoLeaks("RunVerifyCommand", execRes.Output)
	if !strings.Contains(execRes.Output, "OUT="+RedactionMarker) {
		t.Fatalf("expected redacted stdout sentinel in RunVerifyCommand output:\n%s", execRes.Output)
	}
	for _, stripped := range []string{"ENV_OAI=\n", "ENV_OVR=\n", "ENV_AWS=\n"} {
		normOut := strings.ReplaceAll(execRes.Output, "\r\n", "\n")
		if !strings.Contains(normOut, stripped) {
			t.Fatalf("expected secret env var to be empty/stripped (%q) in child output:\n%s", stripped, normOut)
		}
	}
	if !strings.Contains(execRes.Output, "ENV_SAFE=safe-preserved-value") {
		t.Fatalf("expected non-secret env var to remain intact in child output:\n%s", execRes.Output)
	}
}

const redactProbeSentinelExecOut = "sk-ant-api03-VerifyCmdStdoutSentinel987654"

func TestDualPlaneEgressRedactionHelperProcess(t *testing.T) {
	if os.Getenv("CROSSVERIFY_REDACT_PROBE_HELPER") != "1" {
		return
	}
	fmt.Printf("OUT=%s\nENV_OAI=%s\nENV_OVR=%s\nENV_AWS=%s\nENV_SAFE=%s\n",
		redactProbeSentinelExecOut,
		os.Getenv("OPENAI_API_KEY"),
		os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN"),
		os.Getenv("AWS_SECRET_ACCESS_KEY"),
		os.Getenv("CROSSVERIFY_SAFE_TEST_VAR"),
	)
	os.Exit(0)
}

func TestSanitizeVerifyEnvPatterns(t *testing.T) {
	t.Parallel()
	rawEnv := []string{
		"PATH=/usr/bin",
		"GOPATH=/go",
		"CUSTOM_API_KEY=secret1",
		"MY_SECRET_VALUE=secret2",
		"SERVICE_TOKEN=secret3",
		"AWS_ACCESS_KEY_ID=secret4",
		"OPENAI_API_KEY=secret5",
		"ANTHROPIC_API_KEY=secret6",
		"GEMINI_API_KEY=secret7",
		"GOOGLE_API_KEY=secret8",
		"GITHUB_TOKEN=secret9",
		"GH_TOKEN=secret10",
		"MAGPIE_API_KEY=secret11",
		"CROSSVERIFY_OVERRIDE_TOKEN=secret12",
		"PRIVATE_KEY_PEM=secret13",
		"SSH_PRIVATE_KEY=secret14",
		"SAFE_BUILD_FLAG=1",
	}
	sanitized := SanitizeVerifyEnv(rawEnv)
	want := []string{"PATH=/usr/bin", "GOPATH=/go", "SAFE_BUILD_FLAG=1"}
	if !slices.Equal(sanitized, want) {
		t.Fatalf("SanitizeVerifyEnv() = %v, want %v", sanitized, want)
	}
}

func TestGitStatusMasksSensitiveFilenames(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx := context.Background()
	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "tester")
	runGit("config", "user.email", "tester@example.com")

	_ = os.WriteFile(filepath.Join(ws, "visible.go"), []byte("package main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, ".npmrc"), []byte("//registry.npmjs.org/:_authToken=secret\n"), 0o600)
	runGit("add", "visible.go", ".npmrc")
	runGit("commit", "-m", "init")

	// Modify visible.go, rename .npmrc -> .pypirc, and add untracked sensitive files.
	_ = os.WriteFile(filepath.Join(ws, "visible.go"), []byte("package main\n// edited\n"), 0o600)
	runGit("mv", ".npmrc", ".pypirc")
	_ = os.WriteFile(filepath.Join(ws, "id_ed25519"), []byte("key\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "override_auth.json"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "prod.tfstate"), []byte("{}\n"), 0o600)

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	st, err := sb.GitStatus(ctx)
	if err != nil || !st.Available {
		t.Fatalf("GitStatus failed: res=%+v err=%v", st, err)
	}
	for _, forbidden := range []string{".npmrc", ".pypirc", "id_ed25519", "override_auth.json", "prod.tfstate"} {
		if strings.Contains(st.Output, forbidden) {
			t.Fatalf("GitStatus leaked sensitive filename %q in:\n%s", forbidden, st.Output)
		}
	}
	if !strings.Contains(st.Output, "[sensitive file omitted]") {
		t.Fatalf("expected [sensitive file omitted] placeholder in GitStatus output:\n%s", st.Output)
	}
	if !strings.Contains(st.Output, "visible.go") {
		t.Fatalf("expected non-sensitive visible.go in GitStatus output:\n%s", st.Output)
	}
}

func TestExtractDiffStagedPathsAndDigestsRedactionTruncationAndMetadata(t *testing.T) {
	t.Parallel()
	// (a) Staged file with 1 visible changed line + 1 redacted changed line -> EXCLUDED!
	mixedRedacted := strings.Join([]string{
		"diff --git a/mixed_secret.go b/mixed_secret.go",
		"index 111..222 100644",
		"--- a/mixed_secret.go",
		"+++ b/mixed_secret.go",
		"@@ -1,3 +1,3 @@",
		" package cfg",
		"-const A = 1",
		"+const A = 2",
		"-const Key = \"old\"",
		"+const Key = \"[REDACTED_SECRET]\"",
		"",
	}, "\n")
	if got := ExtractDiffStagedPaths(mixedRedacted, ""); len(got) != 0 {
		t.Fatalf("(a) mixed visible+redacted staged file MUST be excluded from ExtractDiffStagedPaths, got %v", got)
	}
	if got := ExtractDiffStagedDigests(mixedRedacted, ""); len(got) != 0 {
		t.Fatalf("(a) mixed visible+redacted staged file MUST be excluded from ExtractDiffStagedDigests, got %+v", got)
	}

	// (b) Truncated trailing file section -> EXCLUDED, while earlier complete section IS INCLUDED!
	truncatedTrailing := strings.Join([]string{
		"diff --git a/complete_first.go b/complete_first.go",
		"index 111..222 100644",
		"--- a/complete_first.go",
		"+++ b/complete_first.go",
		"@@ -1 +1 @@",
		"-old",
		"+new",
		"diff --git a/truncated_second.go b/truncated_second.go",
		"index 333..444 100644",
		"--- a/truncated_second.go",
		"+++ b/truncated_second.go",
		"@@ -1,50 +1,50 @@",
		"-line1",
		"+line1_new",
		"... [truncated; pass specific paths to git_diff] ...",
		"",
	}, "\n")
	gotTruncPaths := ExtractDiffStagedPaths(truncatedTrailing, "")
	if !slices.Equal(gotTruncPaths, []string{"complete_first.go"}) {
		t.Fatalf("(b) expected only [complete_first.go] (excluding truncated_second.go), got %v", gotTruncPaths)
	}
	gotTruncDigests := ExtractDiffStagedDigests(truncatedTrailing, "")
	if len(gotTruncDigests) != 1 || gotTruncDigests[0].Path != "complete_first.go" {
		t.Fatalf("(b) expected only complete_first.go digest (excluding truncated_second.go), got %+v", gotTruncDigests)
	}

	// Single truncated section alone -> empty!
	onlyTruncated := strings.Join([]string{
		"diff --git a/cut.go b/cut.go",
		"index 111..222 100644",
		"--- a/cut.go",
		"+++ b/cut.go",
		"@@ -1,20 +1,20 @@",
		"-a",
		"+b",
		"... [truncated; grace-turn output cap reached] ...",
		"",
	}, "\n")
	if got := ExtractDiffStagedPaths(onlyTruncated, ""); len(got) != 0 {
		t.Fatalf("(b) single truncated section must be excluded, got %v", got)
	}

	// (c) Genuine metadata-only staged changes (pure rename, mode change, empty new/deleted, binary) -> INCLUDED!
	metadataOnly := strings.Join([]string{
		"diff --git a/old_name.go b/new_name.go",
		"similarity index 100%",
		"rename from old_name.go",
		"rename to new_name.go",
		"diff --git a/script.sh b/script.sh",
		"old mode 100644",
		"new mode 100755",
		"diff --git a/empty_added.txt b/empty_added.txt",
		"new file mode 100644",
		"index 0000000..e69de29",
		"diff --git a/empty_removed.txt b/empty_removed.txt",
		"deleted file mode 100644",
		"index e69de29..0000000",
		"diff --git a/logo.png b/logo.png",
		"index 111..222 100644",
		"Binary files a/logo.png and b/logo.png differ",
		"diff --git a/header_only_stub.go b/header_only_stub.go",
		"index 555..666 100644",
		"--- a/header_only_stub.go",
		"+++ b/header_only_stub.go",
		"",
	}, "\n")
	gotMetaPaths := ExtractDiffStagedPaths(metadataOnly, "")
	wantMetaPaths := []string{"new_name.go", "old_name.go", "script.sh", "empty_added.txt", "empty_removed.txt", "logo.png"}
	if !slices.Equal(gotMetaPaths, wantMetaPaths) {
		t.Fatalf("(c) metadata-only staged paths = %v, want %v", gotMetaPaths, wantMetaPaths)
	}
	gotMetaDigests := ExtractDiffStagedDigests(metadataOnly, "")
	if len(gotMetaDigests) != len(wantMetaPaths) {
		t.Fatalf("(c) metadata-only staged digests count = %d, want %d (%+v)", len(gotMetaDigests), len(wantMetaPaths), gotMetaDigests)
	}

	// (d) Normal unredacted, untruncated staged file -> INCLUDED!
	normalStaged := strings.Join([]string{
		"diff --git a/normal.go b/normal.go",
		"index 111..222 100644",
		"--- a/normal.go",
		"+++ b/normal.go",
		"@@ -1,2 +1,2 @@",
		" package normal",
		"-func X() int { return 1 }",
		"+func X() int { return 2 }",
		"",
	}, "\n")
	if got := ExtractDiffStagedPaths(normalStaged, ""); !slices.Equal(got, []string{"normal.go"}) {
		t.Fatalf("(d) normal unredacted staged file should be included, got %v", got)
	}
	if got := ExtractDiffStagedDigests(normalStaged, ""); len(got) != 1 || got[0].Path != "normal.go" {
		t.Fatalf("(d) normal unredacted staged digest should be included, got %+v", got)
	}

	// (e) End-to-end real GitDiff(base="staged"): staged secret file excluded, sibling clean file included.
	if _, err := exec.LookPath("git"); err != nil {
		return
	}
	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "tester")
	runGit("config", "user.email", "tester@example.com")
	_ = os.WriteFile(filepath.Join(ws, "clean.go"), []byte("package p\nconst V = 1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "with_key.go"), []byte("package p\nconst V = 1\nconst K = \"none\"\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	_ = os.WriteFile(filepath.Join(ws, "clean.go"), []byte("package p\nconst V = 2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "with_key.go"), []byte("package p\nconst V = 2\nconst K = \"sk-proj-StagedSentinel1234567890\"\n"), 0o600)
	runGit("add", "clean.go", "with_key.go")

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := sb.GitDiff(context.Background(), "staged", nil)
	if err != nil || !res.Available {
		t.Fatalf("GitDiff staged: res=%+v err=%v", res, err)
	}
	if strings.Contains(res.Output, "sk-proj-StagedSentinel1234567890") {
		t.Fatalf("GitDiff staged leaked secret:\n%s", res.Output)
	}
	stagedPaths := ExtractDiffStagedPaths(res.Output, ws)
	if !slices.Equal(stagedPaths, []string{"clean.go"}) {
		t.Fatalf("end-to-end ExtractDiffStagedPaths = %v, want [clean.go] (with_key.go must be excluded)", stagedPaths)
	}
}
