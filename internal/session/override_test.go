package session

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"crossverify/internal/types"
)

func TestDefaultOverrideAuthPathIgnoresAllEnvOverrides(t *testing.T) {
	decoy := t.TempDir()
	t.Setenv("HOME", decoy)
	t.Setenv("XDG_CONFIG_HOME", decoy)
	t.Setenv("APPDATA", decoy)
	t.Setenv("USERPROFILE", decoy)
	t.Setenv("CROSSVERIFY_CONFIG_DIR", decoy)
	t.Setenv("CROSSVERIFY_OVERRIDE_AUTH", filepath.Join(decoy, "override_auth.json"))

	got, err := DefaultOverrideAuthPath()
	if err != nil {
		t.Fatalf("DefaultOverrideAuthPath failed: %v", err)
	}
	if strings.Contains(strings.ToLower(got), strings.ToLower(decoy)) {
		t.Fatalf("DefaultOverrideAuthPath MUST ignore env vars, got %q (decoy=%q)", got, decoy)
	}
	if !filepath.IsAbs(got) {
		t.Fatalf("DefaultOverrideAuthPath must return absolute path, got %q", got)
	}
	if filepath.Base(got) != "override_auth.json" {
		t.Fatalf("DefaultOverrideAuthPath unexpected filename %q", got)
	}
	if runtime.GOOS == "windows" {
		wantSuffix := filepath.Join("AppData", "Roaming", "crossverify", "override_auth.json")
		if !strings.HasSuffix(strings.ToLower(got), strings.ToLower(wantSuffix)) {
			t.Fatalf("Windows DefaultOverrideAuthPath = %q, want suffix %q", got, wantSuffix)
		}
	} else {
		wantSuffix := filepath.Join(".config", "crossverify", "override_auth.json")
		if !strings.HasSuffix(got, wantSuffix) {
			t.Fatalf("Unix DefaultOverrideAuthPath = %q, want suffix %q", got, wantSuffix)
		}
	}
}

func TestParseDarwinDSCacheDir(t *testing.T) {
	out := "name: alice\nuid: 501\ngid: 20\ndir: /Users/alice\nshell: /bin/zsh\n"
	dir, err := parseDarwinDSCacheDir(out)
	if err != nil || dir != "/Users/alice" {
		t.Fatalf("parseDarwinDSCacheDir valid got (%q, %v)", dir, err)
	}
	if _, err := parseDarwinDSCacheDir("name: alice\nuid: 501\n"); err == nil {
		t.Fatalf("expected error on missing dir:")
	}
	if _, err := parseDarwinDSCacheDir("dir: relative/path\n"); err == nil {
		t.Fatalf("expected error on relative dir:")
	}
}

func TestHumanOverrideAuthInitRotateVerifyAndFailClosed(t *testing.T) {
	authPath := filepath.Join(t.TempDir(), "nested", "override_auth.json")
	t0 := time.Now().UTC().Truncate(time.Second)

	// Reject short or blank passphrase.
	for _, badPass := range []string{"", "short", "1234567", "        "} {
		if err := InitHumanOverrideAuth(authPath, badPass, t0); err == nil {
			t.Fatalf("InitHumanOverrideAuth(%q) expected error", badPass)
		}
	}

	const pass1 = "correct-horse-battery-1"
	if err := InitHumanOverrideAuth(authPath, pass1, t0); err != nil {
		t.Fatalf("InitHumanOverrideAuth failed: %v", err)
	}

	rawBytes, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read auth file: %v", err)
	}
	if strings.Contains(string(rawBytes), pass1) {
		t.Fatalf("override_auth.json MUST NEVER store plaintext passphrase")
	}

	// Refuses overwrite when already initialized.
	if err := InitHumanOverrideAuth(authPath, "another-long-passphrase", t0); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second InitHumanOverrideAuth expected os.ErrExist, got %v", err)
	}

	fp1, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil || len(fp1) != 64 {
		t.Fatalf("LoadOverrideAuthFingerprint = (%q, %v), want 64-hex", fp1, err)
	}
	if gotFP, err := VerifyHumanOverridePassphrase(authPath, pass1); err != nil || gotFP != fp1 {
		t.Fatalf("VerifyHumanOverridePassphrase valid = (%q, %v), want %q", gotFP, err, fp1)
	}
	if _, err := VerifyHumanOverridePassphrase(authPath, "wrong-passphrase-1"); err == nil {
		t.Fatalf("VerifyHumanOverridePassphrase expected error on wrong passphrase")
	}

	// Rotate rejects wrong old passphrase and short new passphrase.
	if err := RotateHumanOverrideAuth(authPath, "wrong-old", "new-valid-passphrase-2", t0); err == nil {
		t.Fatalf("RotateHumanOverrideAuth with wrong old passphrase expected error")
	}
	if err := RotateHumanOverrideAuth(authPath, pass1, "tiny", t0); err == nil {
		t.Fatalf("RotateHumanOverrideAuth with short new passphrase expected error")
	}

	const pass2 = "rotated-horse-battery-2"
	if err := RotateHumanOverrideAuth(authPath, pass1, pass2, t0.Add(time.Minute)); err != nil {
		t.Fatalf("RotateHumanOverrideAuth failed: %v", err)
	}
	fp2, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil || fp2 == fp1 {
		t.Fatalf("expected rotated fingerprint != fp1 (%s), got (%q, %v)", fp1, fp2, err)
	}
	if _, err := VerifyHumanOverridePassphrase(authPath, pass1); err == nil {
		t.Fatalf("old passphrase must fail after rotation")
	}
	if gotFP2, err := VerifyHumanOverridePassphrase(authPath, pass2); err != nil || gotFP2 != fp2 {
		t.Fatalf("new passphrase verification failed: (%q, %v)", gotFP2, err)
	}

	// Corrupt / weak-iteration auth files fail closed.
	corruptPath := filepath.Join(t.TempDir(), "corrupt_auth.json")
	_ = os.WriteFile(corruptPath, []byte(`{"schema_version":1,"algorithm":"pbkdf2-sha256","iterations":1000,"salt_hex":"`+strings.Repeat("ab", 32)+`","hash_hex":"`+strings.Repeat("cd", 32)+`"}`), 0o600)
	if _, err := LoadOverrideAuthFingerprint(corruptPath); err == nil {
		t.Fatalf("expected weak-iterations override_auth.json to fail closed")
	}
	if _, err := LoadOverrideAuthFingerprint(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatalf("expected missing override_auth.json to fail closed")
	}
}

func TestStoreHumanOverrideLifecycleAndInvariants(t *testing.T) {
	sessDir := t.TempDir()
	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	const pass = "super-secret-human-pass"
	if err := InitHumanOverrideAuth(authPath, pass, now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}

	commitHash := strings.Repeat("a", 40)
	treeHash := strings.Repeat("b", 40)

	validCommitRec := func() *types.HumanOverride {
		return &types.HumanOverride{
			WorkspacePath:       "/tmp/repo",
			GitDir:              "/tmp/repo/.git",
			Action:              "commit",
			Reason:              "emergency hotfix approved",
			AuthFingerprint:     fp,
			CreatedByTTY:        true,
			HumanSecretVerified: true,
			CreatedAt:           now,
			ExpiresAt:           now.Add(DefaultOverrideTTL),
			CommitBinding: &types.PassBinding{
				HeadSHA:             commitHash,
				TreeSHA:             treeHash,
				FileHashesTracked:   true,
				DeletedFilesTracked: true,
			},
		}
	}

	// Reject invalid invariants.
	badCases := []struct {
		name   string
		mutate func(*types.HumanOverride)
	}{
		{"wildcard_all_action", func(r *types.HumanOverride) { r.Action = "all" }},
		{"empty_action", func(r *types.HumanOverride) { r.Action = "" }},
		{"non_tty", func(r *types.HumanOverride) { r.CreatedByTTY = false }},
		{"secret_not_verified", func(r *types.HumanOverride) { r.HumanSecretVerified = false }},
		{"empty_reason", func(r *types.HumanOverride) { r.Reason = "   " }},
		{"empty_auth_fp", func(r *types.HumanOverride) { r.AuthFingerprint = "" }},
		{"empty_workspace", func(r *types.HumanOverride) { r.WorkspacePath = "" }},
		{"empty_git_dir", func(r *types.HumanOverride) { r.GitDir = "" }},
		{"ttl_exceeds_max", func(r *types.HumanOverride) { r.ExpiresAt = now.Add(MaxOverrideTTL + time.Second) }},
		{"ttl_not_after", func(r *types.HumanOverride) { r.ExpiresAt = now }},
		{"commit_nil_binding", func(r *types.HumanOverride) { r.CommitBinding = nil }},
		{"commit_git_unavail", func(r *types.HumanOverride) { r.CommitBinding.GitUnavailable = true }},
		{"commit_with_refs", func(r *types.HumanOverride) {
			r.AuthorizedRefs = []types.AuthorizedRefSnapshot{{Ref: "refs/heads/main", CommitSHA: commitHash, TreeSHA: treeHash}}
		}},
		{"push_without_refs", func(r *types.HumanOverride) {
			r.Action = "push"
			r.CommitBinding = nil
		}},
		{"push_with_commit_binding", func(r *types.HumanOverride) {
			r.Action = "push"
			r.AuthorizedRefs = []types.AuthorizedRefSnapshot{{Ref: "refs/heads/main", CommitSHA: commitHash, TreeSHA: treeHash}}
		}},
		{"push_bad_sha", func(r *types.HumanOverride) {
			r.Action = "push"
			r.CommitBinding = nil
			r.AuthorizedRefs = []types.AuthorizedRefSnapshot{{Ref: "refs/heads/main", CommitSHA: "bad", TreeSHA: treeHash}}
		}},
	}
	for _, tc := range badCases {
		r := validCommitRec()
		tc.mutate(r)
		if _, err := store.CreateHumanOverride(r); err == nil {
			t.Fatalf("CreateHumanOverride(%s) expected rejection, got nil", tc.name)
		}
	}

	// Create valid commit override; ensure raw token is NOT stored on disk and ListSessions ignores overrides/.
	rec := validCommitRec()
	rawTok, err := store.CreateHumanOverride(rec)
	if err != nil {
		t.Fatalf("CreateHumanOverride valid commit: %v", err)
	}
	ovrID, secret, ok := strings.Cut(rawTok, ".")
	if !ok || !strings.HasPrefix(ovrID, "ovr_") || len(secret) != 64 {
		t.Fatalf("unexpected rawToken format %q", rawTok)
	}
	onDisk, err := os.ReadFile(filepath.Join(sessDir, "overrides", ovrID+".json"))
	if err != nil {
		t.Fatalf("read override JSON: %v", err)
	}
	if strings.Contains(string(onDisk), secret) || strings.Contains(string(onDisk), rawTok) {
		t.Fatalf("override JSON MUST NOT store raw secret/token on disk")
	}
	wantSum := sha256.Sum256([]byte(rawTok))
	if !strings.Contains(string(onDisk), hex.EncodeToString(wantSum[:])) {
		t.Fatalf("override JSON missing sha256 token digest")
	}
	if sessions, err := store.ListSessions(); err != nil || len(sessions) != 0 {
		t.Fatalf("ListSessions should ignore overrides/, got len=%d err=%v", len(sessions), err)
	}

	// Verify valid token.
	gotRec, err := store.VerifyHumanOverrideToken(rawTok, authPath, now.Add(time.Minute))
	if err != nil || gotRec.OverrideID != ovrID {
		t.Fatalf("VerifyHumanOverrideToken valid = (%+v, %v)", gotRec, err)
	}

	// Forged secret -> ErrOverrideInvalid.
	if _, err := store.VerifyHumanOverrideToken(ovrID+"."+strings.Repeat("0", 64), authPath, now); !errors.Is(err, ErrOverrideInvalid) {
		t.Fatalf("forged token expected ErrOverrideInvalid, got %v", err)
	}
	if _, err := store.VerifyHumanOverrideToken("badformat", authPath, now); !errors.Is(err, ErrOverrideInvalid) {
		t.Fatalf("malformed token expected ErrOverrideInvalid, got %v", err)
	}

	// Expired -> ErrOverrideExpired.
	if _, err := store.VerifyHumanOverrideToken(rawTok, authPath, now.Add(DefaultOverrideTTL+time.Second)); !errors.Is(err, ErrOverrideExpired) {
		t.Fatalf("expired token expected ErrOverrideExpired, got %v", err)
	}

	// Rotated authPath -> ErrOverrideAuthMismatch.
	if err := RotateHumanOverrideAuth(authPath, pass, "new-rotated-passphrase", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RotateHumanOverrideAuth: %v", err)
	}
	if _, err := store.VerifyHumanOverrideToken(rawTok, authPath, now.Add(3*time.Minute)); !errors.Is(err, ErrOverrideAuthMismatch) {
		t.Fatalf("rotated auth expected ErrOverrideAuthMismatch, got %v", err)
	}

	// Revoked -> ErrOverrideRevoked.
	if err := store.RevokeHumanOverride(ovrID, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("RevokeHumanOverride: %v", err)
	}
	if _, err := store.VerifyHumanOverrideToken(rawTok, authPath, now.Add(5*time.Minute)); !errors.Is(err, ErrOverrideRevoked) {
		t.Fatalf("revoked token expected ErrOverrideRevoked, got %v", err)
	}
}
