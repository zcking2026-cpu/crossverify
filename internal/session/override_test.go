package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

const testSeedOverrideAuthPassphrase = "crossverify-session-test-seed-passphrase"

var (
	sessionSeedOverrideAuthOnce  sync.Once
	sessionSeedOverrideAuthBytes []byte
	sessionSeedOverrideAuthErr   error
)

// seedSessionOverrideAuthFile copies a real 600k-iteration PBKDF2 override_auth.json
// generated lazily once per test binary into a private 0600 destination file.
func seedSessionOverrideAuthFile(t *testing.T, dstPath string) {
	t.Helper()
	sessionSeedOverrideAuthOnce.Do(func() {
		tmpDir, err := os.MkdirTemp("", "crossverify-session-auth-seed-*")
		if err != nil {
			sessionSeedOverrideAuthErr = err
			return
		}
		defer os.RemoveAll(tmpDir)
		seedPath := filepath.Join(tmpDir, "override_auth.json")
		seedNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := InitHumanOverrideAuth(seedPath, testSeedOverrideAuthPassphrase, seedNow); err != nil {
			sessionSeedOverrideAuthErr = err
			return
		}
		data, err := os.ReadFile(seedPath)
		if err != nil {
			sessionSeedOverrideAuthErr = err
			return
		}
		sessionSeedOverrideAuthBytes = data
	})
	if sessionSeedOverrideAuthErr != nil {
		t.Fatalf("seedSessionOverrideAuthFile: %v", sessionSeedOverrideAuthErr)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		t.Fatalf("mkdir override auth dir: %v", err)
	}
	if err := os.WriteFile(dstPath, sessionSeedOverrideAuthBytes, 0o600); err != nil {
		t.Fatalf("write override auth seed to %s: %v", dstPath, err)
	}
}

func TestDefaultOverrideAuthPathIgnoresAllEnvOverrides(t *testing.T) {
	decoy := t.TempDir()
	t.Setenv("HOME", decoy)
	t.Setenv("USER", "attacker")
	t.Setenv("LOGNAME", "attacker")
	t.Setenv("USERNAME", "attacker")
	t.Setenv("XDG_CONFIG_HOME", decoy)
	t.Setenv("APPDATA", decoy)
	t.Setenv("USERPROFILE", decoy)
	t.Setenv("CROSSVERIFY_CONFIG_DIR", decoy)
	t.Setenv("CROSSVERIFY_OVERRIDE_AUTH", filepath.Join(decoy, "override_auth.json"))

	homeDir, err := resolveOSHomeDir()
	if err != nil {
		t.Fatalf("resolveOSHomeDir failed: %v", err)
	}
	if strings.Contains(strings.ToLower(homeDir), strings.ToLower(decoy)) {
		t.Fatalf("resolveOSHomeDir MUST ignore env vars, got %q (decoy=%q)", homeDir, decoy)
	}
	if !filepath.IsAbs(homeDir) {
		t.Fatalf("resolveOSHomeDir must return absolute path, got %q", homeDir)
	}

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

func TestParseAndLookupPasswdHomeByUID(t *testing.T) {
	attackerDir := t.TempDir()
	t.Setenv("HOME", attackerDir)
	t.Setenv("USER", "attacker")

	longGecos := strings.Repeat("x", 70*1024)
	passwdContent := strings.Join([]string{
		"# comment line",
		"",
		"   ",
		"+::::::",
		"-ghost:x:1000:1000::/home/ghost:/bin/sh",
		":x:1000:1000::/home/emptyname:/bin/sh",
		"badcols:x:1000:1000::/home/badcols",
		"baduid:x:notanint:1000::/home/baduid:/bin/sh",
		"badgid:x:1000:notanint::/home/badgid:/bin/sh",
		"root:x:0:0:root:/root:/bin/bash",
		"alice:x:1000:1000:Alice Smith,Room 1:/home/alice:/bin/bash",
		"bob:x:2000:2000:Bob:/home/bob:",
		"spaced:x:2001:2001:Spaced:/home/bob smith:/bin/sh",
		"longline:x:2002:2002:" + longGecos + ":/home/longuser:/bin/sh",
		"relhome:x:3000:3000:Rel:relative/home:/bin/sh",
		"emptyhome:x:3001:3001:Empty::/bin/sh",
		"blankhome:x:3002:3002:Blank:   :/bin/sh",
	}, "\n") // intentionally no trailing newline on final line

	passwdPath := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwdPath, []byte(passwdContent), 0o600); err != nil {
		t.Fatalf("write passwd fixture: %v", err)
	}

	validCases := []struct {
		uid  int
		want string
	}{
		{0, "/root"},
		{1000, "/home/alice"},
		{2000, "/home/bob"},
		{2001, "/home/bob smith"},
		{2002, "/home/longuser"},
	}
	for _, tc := range validCases {
		got, err := lookupPasswdHomeByUID(passwdPath, tc.uid)
		if err != nil {
			t.Fatalf("lookupPasswdHomeByUID(%d) unexpected error: %v", tc.uid, err)
		}
		if got != tc.want {
			t.Fatalf("lookupPasswdHomeByUID(%d) = %q, want %q", tc.uid, got, tc.want)
		}
	}

	// Relative/empty/blank home directories in passwd must fail closed (and NOT be treated as not-found).
	for _, badUID := range []int{3000, 3001, 3002} {
		got, err := lookupPasswdHomeByUID(passwdPath, badUID)
		if err == nil {
			t.Fatalf("lookupPasswdHomeByUID(%d) expected error, got %q", badUID, got)
		}
		if errors.Is(err, errPasswdUIDNotFound) {
			t.Fatalf("lookupPasswdHomeByUID(%d) invalid home should not return errPasswdUIDNotFound: %v", badUID, err)
		}
		if got == attackerDir {
			t.Fatalf("lookupPasswdHomeByUID(%d) leaked attacker HOME %q", badUID, got)
		}
	}

	// Unmapped UID returns errPasswdUIDNotFound and never falls back to $HOME.
	if got, err := lookupPasswdHomeByUID(passwdPath, 999999999); !errors.Is(err, errPasswdUIDNotFound) || got != "" {
		t.Fatalf("lookupPasswdHomeByUID(999999999) = (%q, %v), want errPasswdUIDNotFound", got, err)
	}

	// Negative UID fails closed.
	if got, err := lookupPasswdHomeByUID(passwdPath, -1); err == nil || got != "" {
		t.Fatalf("lookupPasswdHomeByUID(-1) = (%q, %v), want error", got, err)
	}
}

func TestResolveUnixAccountHomeDirUnmappedUIDFailsClosed(t *testing.T) {
	attackerDir := t.TempDir()
	t.Setenv("HOME", attackerDir)
	t.Setenv("USER", "attacker")

	// Real unmapped UID lookup must fail closed and never return attacker HOME/USER.
	got, err := resolveUnixAccountHomeDir(999999999)
	if err == nil {
		t.Fatalf("resolveUnixAccountHomeDir(999999999) MUST fail closed, got %q", got)
	}
	if strings.Contains(strings.ToLower(got), strings.ToLower(attackerDir)) {
		t.Fatalf("resolveUnixAccountHomeDir(999999999) leaked attacker HOME %q", got)
	}

	// On real Unix (non-Windows, non-Darwin), current UID lookup must also ignore attacker HOME/USER.
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		curHome, curErr := resolveUnixAccountHomeDir(os.Getuid())
		if curErr != nil {
			t.Fatalf("resolveUnixAccountHomeDir(os.Getuid()=%d) failed: %v", os.Getuid(), curErr)
		}
		if !strings.HasPrefix(curHome, "/") {
			t.Fatalf("resolveUnixAccountHomeDir(os.Getuid()) = %q, want absolute Unix path", curHome)
		}
		if strings.Contains(curHome, attackerDir) {
			t.Fatalf("resolveUnixAccountHomeDir(os.Getuid()) MUST ignore HOME env, got %q", curHome)
		}
	}

	// Exercise passwd + NSS getent fallback semantics cleanly across all OSes.
	passwdPath := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwdPath, []byte("alice:x:1000:1000::/home/alice:/bin/sh\nbad:x:3000:3000::relative:/bin/sh\n"), 0o600); err != nil {
		t.Fatalf("write passwd: %v", err)
	}

	// Present in passwd -> returns passwd home without invoking getent.
	getentCalled := false
	home, err := resolveUnixAccountHomeDirWith(passwdPath, 1000, func(int) (string, error) {
		getentCalled = true
		return "/home/from-getent", nil
	})
	if err != nil || home != "/home/alice" || getentCalled {
		t.Fatalf("passwd hit got (%q, %v, getentCalled=%v), want (/home/alice, nil, false)", home, err, getentCalled)
	}

	// Present in passwd with invalid/relative home -> fails closed WITHOUT invoking getent.
	getentCalled = false
	if home, err := resolveUnixAccountHomeDirWith(passwdPath, 3000, func(int) (string, error) {
		getentCalled = true
		return "/home/override", nil
	}); err == nil || home != "" || getentCalled {
		t.Fatalf("invalid passwd home got (%q, %v, getentCalled=%v), want error without getent", home, err, getentCalled)
	}

	// Absent in passwd, present in NSS getent -> returns NSS home (ignoring $HOME).
	getentCalled = false
	home, err = resolveUnixAccountHomeDirWith(passwdPath, 50001, func(uid int) (string, error) {
		getentCalled = true
		if uid != 50001 {
			t.Fatalf("unexpected uid %d", uid)
		}
		return "/home/ldapuser", nil
	})
	if err != nil || home != "/home/ldapuser" || !getentCalled {
		t.Fatalf("getent hit got (%q, %v, getentCalled=%v), want (/home/ldapuser, nil, true)", home, err, getentCalled)
	}

	// Absent in passwd AND getent returns relative/empty or error -> fails closed, never returns $HOME.
	for _, badGetent := range []func(int) (string, error){
		func(int) (string, error) { return "", errors.New("exit status 2") },
		func(int) (string, error) { return "relative/nss", nil },
		func(int) (string, error) { return "   ", nil },
	} {
		home, err := resolveUnixAccountHomeDirWith(passwdPath, 999999999, badGetent)
		if err == nil || home != "" {
			t.Fatalf("unmapped passwd+getent expected failure, got (%q, %v)", home, err)
		}
	}
}

func TestResolveOSHomeDirForPlatformDispatchesWithoutEnvFallback(t *testing.T) {
	attackerDir := t.TempDir()
	t.Setenv("HOME", attackerDir)
	t.Setenv("USER", "attacker")
	t.Setenv("USERPROFILE", attackerDir)
	t.Setenv("APPDATA", attackerDir)

	failIfCalled := func(name string) {
		t.Helper()
		t.Fatalf("%s resolver must not be called for this platform", name)
	}

	// Darwin: must call ONLY darwinHome (never user.Current / windowsHome / unixHome), fail closed on error or invalid path.
	t.Run("darwin", func(t *testing.T) {
		var gotUID int
		home, err := resolveOSHomeDirForPlatform(
			"darwin",
			func() int { return 501 },
			func(uid int) (string, error) { gotUID = uid; return "/Users/alice", nil },
			func() (string, error) { failIfCalled("windows"); return "", nil },
			func(int) (string, error) { failIfCalled("unix"); return "", nil },
		)
		if err != nil || home != "/Users/alice" || gotUID != 501 {
			t.Fatalf("darwin valid got (%q, %v, uid=%d)", home, err, gotUID)
		}
		for _, bad := range []struct {
			val string
			err error
		}{
			{"", errors.New("dscacheutil failed")},
			{"", nil},
			{"Users/relative", nil},
		} {
			got, err := resolveOSHomeDirForPlatform(
				"darwin",
				func() int { return 501 },
				func(int) (string, error) { return bad.val, bad.err },
				func() (string, error) { failIfCalled("windows"); return "", nil },
				func(int) (string, error) { failIfCalled("unix"); return "", nil },
			)
			if err == nil || got != "" {
				t.Fatalf("darwin invalid (%q, %v) must fail closed, got (%q, %v)", bad.val, bad.err, got, err)
			}
		}
	})

	// Windows: must call ONLY windowsHome, validate absolute Windows path, fail closed on error or invalid path.
	t.Run("windows", func(t *testing.T) {
		for _, validWinHome := range []string{`C:\Users\alice`, `\\fileserver\profiles\alice`} {
			home, err := resolveOSHomeDirForPlatform(
				"windows",
				func() int { failIfCalled("getUID"); return -1 },
				func(int) (string, error) { failIfCalled("darwin"); return "", nil },
				func() (string, error) { return validWinHome, nil },
				func(int) (string, error) { failIfCalled("unix"); return "", nil },
			)
			if err != nil || home != validWinHome {
				t.Fatalf("windows valid %q got (%q, %v)", validWinHome, home, err)
			}
		}
		for _, bad := range []struct {
			val string
			err error
		}{
			{"", errors.New("token error")},
			{"   ", nil},
			{`Users\relative`, nil},
		} {
			got, err := resolveOSHomeDirForPlatform(
				"windows",
				func() int { failIfCalled("getUID"); return -1 },
				func(int) (string, error) { failIfCalled("darwin"); return "", nil },
				func() (string, error) { return bad.val, bad.err },
				func(int) (string, error) { failIfCalled("unix"); return "", nil },
			)
			if err == nil || got != "" {
				t.Fatalf("windows invalid (%q, %v) must fail closed, got (%q, %v)", bad.val, bad.err, got, err)
			}
		}
	})

	// Linux & other Unix: must call ONLY unixHome(uid), fail closed on error or invalid path.
	for _, goos := range []string{"linux", "freebsd", "plan9"} {
		t.Run(goos, func(t *testing.T) {
			var gotUID int
			home, err := resolveOSHomeDirForPlatform(
				goos,
				func() int { return 1000 },
				func(int) (string, error) { failIfCalled("darwin"); return "", nil },
				func() (string, error) { failIfCalled("windows"); return "", nil },
				func(uid int) (string, error) { gotUID = uid; return "/home/alice", nil },
			)
			if err != nil || home != "/home/alice" || gotUID != 1000 {
				t.Fatalf("%s valid got (%q, %v, uid=%d)", goos, home, err, gotUID)
			}
			for _, bad := range []struct {
				val string
				err error
			}{
				{"", errors.New("unmapped uid")},
				{"", nil},
				{"home/relative", nil},
			} {
				got, err := resolveOSHomeDirForPlatform(
					goos,
					func() int { return 999999999 },
					func(int) (string, error) { failIfCalled("darwin"); return "", nil },
					func() (string, error) { failIfCalled("windows"); return "", nil },
					func(int) (string, error) { return bad.val, bad.err },
				)
				if err == nil || got != "" {
					t.Fatalf("%s invalid (%q, %v) must fail closed, got (%q, %v)", goos, bad.val, bad.err, got, err)
				}
			}
		})
	}
}

func TestParseDarwinDSCacheDir(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	sessDir := t.TempDir()
	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	const pass = testSeedOverrideAuthPassphrase
	seedSessionOverrideAuthFile(t, authPath)
	fp, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}

	commitHash := strings.Repeat("a", 40)
	treeHash := strings.Repeat("b", 40)

	validCommitRec := func() *persistence.HumanOverride {
		return &persistence.HumanOverride{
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
		mutate func(*persistence.HumanOverride)
	}{
		{"wildcard_all_action", func(r *persistence.HumanOverride) { r.Action = "all" }},
		{"empty_action", func(r *persistence.HumanOverride) { r.Action = "" }},
		{"non_tty", func(r *persistence.HumanOverride) { r.CreatedByTTY = false }},
		{"secret_not_verified", func(r *persistence.HumanOverride) { r.HumanSecretVerified = false }},
		{"empty_reason", func(r *persistence.HumanOverride) { r.Reason = "   " }},
		{"empty_auth_fp", func(r *persistence.HumanOverride) { r.AuthFingerprint = "" }},
		{"empty_workspace", func(r *persistence.HumanOverride) { r.WorkspacePath = "" }},
		{"empty_git_dir", func(r *persistence.HumanOverride) { r.GitDir = "" }},
		{"ttl_exceeds_max", func(r *persistence.HumanOverride) { r.ExpiresAt = now.Add(MaxOverrideTTL + time.Second) }},
		{"ttl_not_after", func(r *persistence.HumanOverride) { r.ExpiresAt = now }},
		{"commit_nil_binding", func(r *persistence.HumanOverride) { r.CommitBinding = nil }},
		{"commit_git_unavail", func(r *persistence.HumanOverride) { r.CommitBinding.GitUnavailable = true }},
		{"commit_with_refs", func(r *persistence.HumanOverride) {
			r.AuthorizedRefs = []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", CommitSHA: commitHash, TreeSHA: treeHash}}
		}},
		{"push_without_refs", func(r *persistence.HumanOverride) {
			r.Action = "push"
			r.CommitBinding = nil
		}},
		{"push_with_commit_binding", func(r *persistence.HumanOverride) {
			r.Action = "push"
			r.AuthorizedRefs = []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", CommitSHA: commitHash, TreeSHA: treeHash}}
		}},
		{"push_bad_sha", func(r *persistence.HumanOverride) {
			r.Action = "push"
			r.CommitBinding = nil
			r.AuthorizedRefs = []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", CommitSHA: "bad", TreeSHA: treeHash}}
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

func TestPhase2OverrideV2ValidationAndStrictExpiry(t *testing.T) {
	t.Parallel()
	sessDir := t.TempDir()
	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	const pass = testSeedOverrideAuthPassphrase
	seedSessionOverrideAuthFile(t, authPath)
	fp, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}

	commitHash := strings.Repeat("a", 40)
	treeHash := strings.Repeat("b", 40)

	// 1. Reject detached/empty-ref push override minting (no wildcard push overrides in v2).
	if _, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       "/tmp/repo",
		GitDir:              "/tmp/repo/.git",
		Action:              "push",
		Reason:              "detached push must be rejected",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(DefaultOverrideTTL),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "", CommitSHA: commitHash, TreeSHA: treeHash}},
	}); err == nil {
		t.Fatalf("CreateHumanOverride(push with empty Ref) expected rejection, got nil")
	}

	// 2. Reject merge override without TargetBranch (legacy source-only merge must not be minted in v2).
	if _, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       "/tmp/repo",
		GitDir:              "/tmp/repo/.git",
		Action:              "merge",
		Reason:              "merge without target branch must fail",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(DefaultOverrideTTL),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitHash, TreeSHA: treeHash}},
	}); err == nil {
		t.Fatalf("CreateHumanOverride(merge without TargetBranch) expected rejection, got nil")
	}

	// 3. Strict expiry: ExpiresAt == now MUST return ErrOverrideExpired.
	tok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       "/tmp/repo",
		GitDir:              "/tmp/repo/.git",
		Action:              "commit",
		Reason:              "expiry boundary test",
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
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride commit: %v", err)
	}
	if _, err := store.VerifyHumanOverrideToken(tok, authPath, now.Add(DefaultOverrideTTL)); !errors.Is(err, ErrOverrideExpired) {
		t.Fatalf("VerifyHumanOverrideToken at exact ExpiresAt expected ErrOverrideExpired, got %v", err)
	}

	// 4. Schema constants & auth v1 preservation + v2 record minting.
	if persistence.CurrentOverrideSchemaVersion != 1 || persistence.CurrentOverrideAuthSchemaVersion != 1 || persistence.CurrentOverrideRecordSchemaVersion != 2 {
		t.Fatalf("unexpected override schema constants: legacy=%d auth=%d record=%d",
			persistence.CurrentOverrideSchemaVersion, persistence.CurrentOverrideAuthSchemaVersion, persistence.CurrentOverrideRecordSchemaVersion)
	}
	var authJSON persistence.HumanOverrideAuth
	rawAuth, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read authPath: %v", err)
	}
	if err := json.Unmarshal(rawAuth, &authJSON); err != nil || authJSON.SchemaVersion != 1 {
		t.Fatalf("override_auth.json must stay at SchemaVersion 1, got %+v err=%v", authJSON, err)
	}
	commitLoaded, err := store.VerifyHumanOverrideToken(tok, authPath, now.Add(time.Minute))
	if err != nil || commitLoaded.SchemaVersion != 2 {
		t.Fatalf("newly minted override must have SchemaVersion=2, got rec=%+v err=%v", commitLoaded, err)
	}

	// 5. Reject invalid v2 push & merge configurations on CreateHumanOverride.
	v2BadCases := []struct {
		name string
		rec  *persistence.HumanOverride
	}{
		{
			"push_missing_remote_ref",
			&persistence.HumanOverride{
				WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "push", Reason: "r",
				AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
				AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitHash, TreeSHA: treeHash}},
			},
		},
		{
			"push_non_canonical_ref",
			&persistence.HumanOverride{
				WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "push", Reason: "r",
				AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
				AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "HEAD", RemoteRef: "refs/heads/main", CommitSHA: commitHash, TreeSHA: treeHash}},
			},
		},
		{
			"push_non_canonical_remote_ref",
			&persistence.HumanOverride{
				WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "push", Reason: "r",
				AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
				AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "main", CommitSHA: commitHash, TreeSHA: treeHash}},
			},
		},
		{
			"push_with_target_branch",
			&persistence.HumanOverride{
				WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "push", Reason: "r", TargetBranch: "refs/heads/main",
				AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
				AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: commitHash, TreeSHA: treeHash}},
			},
		},
		{
			"merge_non_canonical_target_branch",
			&persistence.HumanOverride{
				WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "merge", Reason: "r", TargetBranch: "main",
				AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
				AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitHash, TreeSHA: treeHash}},
			},
		},
		{
			"merge_tag_target_branch",
			&persistence.HumanOverride{
				WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "merge", Reason: "r", TargetBranch: "refs/tags/v1.0",
				AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
				AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitHash, TreeSHA: treeHash}},
			},
		},
		{
			"merge_empty_refs",
			&persistence.HumanOverride{
				WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "merge", Reason: "r", TargetBranch: "refs/heads/main",
				AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
			},
		},
		{
			"merge_with_remote_ref",
			&persistence.HumanOverride{
				WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "merge", Reason: "r", TargetBranch: "refs/heads/main",
				AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
				AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/main", CommitSHA: commitHash, TreeSHA: treeHash}},
			},
		},
	}
	for _, tc := range v2BadCases {
		if _, err := store.CreateHumanOverride(tc.rec); err == nil {
			t.Fatalf("CreateHumanOverride(%s) expected rejection, got nil", tc.name)
		}
	}

	// 6. Valid v2 push & merge overrides mint with SchemaVersion=2 and round-trip cleanly.
	v2PushTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "push", Reason: "v2 push",
		AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/main", CommitSHA: commitHash, TreeSHA: treeHash}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride valid v2 push: %v", err)
	}
	v2PushRec, err := store.VerifyHumanOverrideToken(v2PushTok, authPath, now.Add(time.Minute))
	if err != nil || v2PushRec.SchemaVersion != 2 || v2PushRec.AuthorizedRefs[0].RemoteRef != "refs/heads/main" {
		t.Fatalf("VerifyHumanOverrideToken v2 push got (%+v, %v)", v2PushRec, err)
	}

	v2MergeTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "merge", Reason: "v2 merge", TargetBranch: "refs/heads/main",
		AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitHash, TreeSHA: treeHash}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride valid v2 merge: %v", err)
	}
	v2MergeRec, err := store.VerifyHumanOverrideToken(v2MergeTok, authPath, now.Add(time.Minute))
	if err != nil || v2MergeRec.SchemaVersion != 2 || v2MergeRec.TargetBranch != "refs/heads/main" {
		t.Fatalf("VerifyHumanOverrideToken v2 merge got (%+v, %v)", v2MergeRec, err)
	}

	// 7. Mixed v1 & v2 records coexist in the same store against the same v1 override_auth.json,
	//    unsupported schema versions (0, 3) are rejected, and --rotate invalidates both v1 and v2 records.
	writeLegacyRec := func(id string, rec persistence.HumanOverride) string {
		secret := strings.Repeat("e", 64)
		rawTok := id + "." + secret
		sum := sha256.Sum256([]byte(rawTok))
		rec.OverrideID = id
		rec.TokenSHA256 = hex.EncodeToString(sum[:])
		b, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			t.Fatalf("marshal legacy rec: %v", err)
		}
		if err := os.WriteFile(filepath.Join(store.overridesDir(), id+".json"), b, 0o600); err != nil {
			t.Fatalf("write legacy rec: %v", err)
		}
		return rawTok
	}
	v1CommitTok := writeLegacyRec("ovr_aaaa000011112222", persistence.HumanOverride{
		SchemaVersion: 1, WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "commit", Reason: "v1 commit",
		AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
		CommitBinding: &types.PassBinding{HeadSHA: commitHash, TreeSHA: treeHash, FileHashesTracked: true, DeletedFilesTracked: true},
	})
	v1PushTok := writeLegacyRec("ovr_bbbb000011112222", persistence.HumanOverride{
		SchemaVersion: 1, WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "push", Reason: "v1 push",
		AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitHash, TreeSHA: treeHash}},
	})
	v1MergeTok := writeLegacyRec("ovr_cccc000011112222", persistence.HumanOverride{
		SchemaVersion: 1, WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "merge", Reason: "v1 merge",
		AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitHash, TreeSHA: treeHash}},
	})
	v3InvalidTok := writeLegacyRec("ovr_dddd000011112222", persistence.HumanOverride{
		SchemaVersion: 3, WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "commit", Reason: "v3 unsupported",
		AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
		CommitBinding: &types.PassBinding{HeadSHA: commitHash, TreeSHA: treeHash, FileHashesTracked: true, DeletedFilesTracked: true},
	})

	for _, validV1 := range []string{v1CommitTok, v1PushTok, v1MergeTok} {
		rec, verr := store.VerifyHumanOverrideToken(validV1, authPath, now.Add(time.Minute))
		if verr != nil || rec.SchemaVersion != 1 {
			t.Fatalf("VerifyHumanOverrideToken legacy v1 (%s) expected SchemaVersion=1 valid, got rec=%+v err=%v", validV1, rec, verr)
		}
	}
	if _, err := store.VerifyHumanOverrideToken(v3InvalidTok, authPath, now.Add(time.Minute)); !errors.Is(err, ErrOverrideInvalid) {
		t.Fatalf("SchemaVersion=3 expected ErrOverrideInvalid, got %v", err)
	}

	// Rotate v1 override_auth.json -> ALL prior v1 and v2 tokens fail with ErrOverrideAuthMismatch.
	if err := RotateHumanOverrideAuth(authPath, pass, "rotated-phase2-passphrase", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RotateHumanOverrideAuth: %v", err)
	}
	for _, priorTok := range []string{v1CommitTok, v1PushTok, v2PushTok, v2MergeTok} {
		if _, err := store.VerifyHumanOverrideToken(priorTok, authPath, now.Add(3*time.Minute)); !errors.Is(err, ErrOverrideAuthMismatch) {
			t.Fatalf("after rotate expected ErrOverrideAuthMismatch for %s, got %v", priorTok, err)
		}
	}
}

func TestPhase3OverridePermissionsAndSymlinkRefusal(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	sessDir := filepath.Join(base, "sessions")
	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authDir := filepath.Join(base, "authdir")
	authPath := filepath.Join(authDir, "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	const pass1 = "phase3-perms-passphrase-1"
	const pass2 = "phase3-perms-passphrase-2"
	if err := InitHumanOverrideAuth(authPath, pass1, now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}

	commitHash := strings.Repeat("a", 40)
	treeHash := strings.Repeat("b", 40)
	rawTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       "/tmp/repo",
		GitDir:              "/tmp/repo/.git",
		Action:              "commit",
		Reason:              "permission check",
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
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride: %v", err)
	}
	ovrID, _, _ := strings.Cut(rawTok, ".")
	if err := store.Save(&persistence.Session{
		AuditID:       "aud_perm_check",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	if runtime.GOOS != "windows" {
		checkMode := func(path string, want os.FileMode) {
			t.Helper()
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("Stat(%s): %v", path, err)
			}
			got := info.Mode().Perm()
			if got != want {
				t.Fatalf("path %s mode = %04o, want %04o", path, got, want)
			}
		}
		checkMode(sessDir, 0o700)
		checkMode(store.overridesDir(), 0o700)
		checkMode(authDir, 0o700)
		checkMode(authPath, 0o600)
		checkMode(store.overridePath(ovrID), 0o600)
		checkMode(store.SessionPath("aud_perm_check"), 0o600)

		if err := RotateHumanOverrideAuth(authPath, pass1, pass2, now.Add(time.Minute)); err != nil {
			t.Fatalf("RotateHumanOverrideAuth: %v", err)
		}
		checkMode(authPath, 0o600)

		// Read-only directory (0o500) must NOT break LoadOverrideAuthFingerprint or VerifyHumanOverridePassphrase.
		roDir := filepath.Join(base, "ro_authdir")
		roAuthPath := filepath.Join(roDir, "override_auth.json")
		if err := InitHumanOverrideAuth(roAuthPath, pass1, now); err != nil {
			t.Fatalf("InitHumanOverrideAuth ro: %v", err)
		}
		_ = os.Remove(filepath.Join(roDir, "override_auth.lock"))
		if err := os.Chmod(roDir, 0o500); err != nil {
			t.Fatalf("Chmod roDir 0500: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

		if _, err := LoadOverrideAuthFingerprint(roAuthPath); err != nil {
			t.Fatalf("LoadOverrideAuthFingerprint in read-only 0500 dir failed: %v", err)
		}
		if _, err := VerifyHumanOverridePassphrase(roAuthPath, pass1); err != nil {
			t.Fatalf("VerifyHumanOverridePassphrase in read-only 0500 dir failed: %v", err)
		}
		// Existing auth file in read-only dir must still return os.ErrExist on InitHumanOverrideAuth.
		if err := InitHumanOverrideAuth(roAuthPath, pass1, now); !errors.Is(err, os.ErrExist) {
			t.Fatalf("InitHumanOverrideAuth on existing file in 0500 dir expected os.ErrExist, got %v", err)
		}
	}

	// Symlink refusal on InitHumanOverrideAuth (both dangling symlink and target-exists symlink).
	symDir := filepath.Join(base, "symdir")
	if err := os.MkdirAll(symDir, 0o700); err != nil {
		t.Fatalf("MkdirAll symDir: %v", err)
	}
	danglingTarget := filepath.Join(base, "should_never_be_created.json")
	danglingLink := filepath.Join(symDir, "override_auth.json")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink test on Windows without symlink privilege: %v", err)
			return
		}
		t.Fatalf("os.Symlink dangling: %v", err)
	}
	err = InitHumanOverrideAuth(danglingLink, pass1, now)
	if err == nil || !errors.Is(err, os.ErrExist) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("InitHumanOverrideAuth on dangling symlink expected ErrExist mentioning symlink, got %v", err)
	}
	if _, statErr := os.Stat(danglingTarget); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("InitHumanOverrideAuth created symlink target %s (stat=%v)", danglingTarget, statErr)
	}

	decoyTarget := filepath.Join(base, "decoy_auth.json")
	const decoyBody = "DO_NOT_OVERWRITE"
	if err := os.WriteFile(decoyTarget, []byte(decoyBody), 0o600); err != nil {
		t.Fatalf("WriteFile decoy: %v", err)
	}
	existingDir := filepath.Join(base, "symdir2")
	if err := os.MkdirAll(existingDir, 0o700); err != nil {
		t.Fatalf("MkdirAll symdir2: %v", err)
	}
	existingLink := filepath.Join(existingDir, "override_auth.json")
	if err := os.Symlink(decoyTarget, existingLink); err != nil {
		t.Fatalf("os.Symlink existing: %v", err)
	}
	err = InitHumanOverrideAuth(existingLink, pass1, now)
	if err == nil || !errors.Is(err, os.ErrExist) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("InitHumanOverrideAuth on existing-target symlink expected ErrExist mentioning symlink, got %v", err)
	}
	if gotDecoy, rerr := os.ReadFile(decoyTarget); rerr != nil || string(gotDecoy) != decoyBody {
		t.Fatalf("decoy target modified via symlink: got %q err=%v", string(gotDecoy), rerr)
	}

	// Symlink at override_auth.lock must also be refused by InitHumanOverrideAuth without touching target.
	lockSymDir := filepath.Join(base, "locksymdir")
	if err := os.MkdirAll(lockSymDir, 0o700); err != nil {
		t.Fatalf("MkdirAll locksymdir: %v", err)
	}
	lockLink := filepath.Join(lockSymDir, "override_auth.lock")
	if err := os.Symlink(decoyTarget, lockLink); err != nil {
		t.Fatalf("os.Symlink lock: %v", err)
	}
	lockAuthPath := filepath.Join(lockSymDir, "override_auth.json")
	if err := InitHumanOverrideAuth(lockAuthPath, pass1, now); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("InitHumanOverrideAuth with symlinked override_auth.lock expected symlink error, got %v", err)
	}
	if gotDecoy, rerr := os.ReadFile(decoyTarget); rerr != nil || string(gotDecoy) != decoyBody {
		t.Fatalf("decoy target modified via lock symlink: got %q err=%v", string(gotDecoy), rerr)
	}
}

func TestPhase3CryptoRandHexAndAtomicWriteOEXCL(t *testing.T) {
	t.Parallel()
	if _, err := cryptoRandHex(0); err == nil {
		t.Fatalf("cryptoRandHex(0) expected error")
	}
	if _, err := cryptoRandHex(-1); err == nil {
		t.Fatalf("cryptoRandHex(-1) expected error")
	}
	h8, err := cryptoRandHex(8)
	if err != nil || len(h8) != 16 {
		t.Fatalf("cryptoRandHex(8) = (%q, %v), want 16 hex chars", h8, err)
	}
	h32, err := cryptoRandHex(32)
	if err != nil || len(h32) != 64 {
		t.Fatalf("cryptoRandHex(32) = (%q, %v), want 64 hex chars", h32, err)
	}
	if h8b, err := cryptoRandHex(8); err != nil || h8b == h8 {
		t.Fatalf("cryptoRandHex(8) collided or failed: %q vs %q err=%v", h8, h8b, err)
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "atomic.json")
	if err := writeAtomicFile(target, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("writeAtomicFile: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "atomic.json" {
		t.Fatalf("unexpected temp files left behind: %+v", entries)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatalf("Stat(%s): %v", target, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("atomic target mode = %04o, want 0600", info.Mode().Perm())
		}
	}
}

func TestInitHumanOverrideAuthAtomicNoReplaceAndZeroTempFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// 1. atomicCreateFileNoReplace publishes src -> dst when absent, removes src, and refuses overwrite when dst exists.
	src1 := filepath.Join(dir, "src1.tmp")
	dst1 := filepath.Join(dir, "dst1.json")
	if err := os.WriteFile(src1, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("write src1: %v", err)
	}
	if err := atomicCreateFileNoReplace(src1, dst1); err != nil {
		t.Fatalf("atomicCreateFileNoReplace(new): %v", err)
	}
	if _, err := os.Stat(src1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected src1 removed after publish, stat err=%v", err)
	}
	if got, err := os.ReadFile(dst1); err != nil || string(got) != `{"v":1}` {
		t.Fatalf("unexpected dst1 content (%q, %v)", string(got), err)
	}

	src2 := filepath.Join(dir, "src2.tmp")
	if err := os.WriteFile(src2, []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatalf("write src2: %v", err)
	}
	if err := atomicCreateFileNoReplace(src2, dst1); !errors.Is(err, os.ErrExist) {
		t.Fatalf("atomicCreateFileNoReplace(existing) expected os.ErrExist, got %v", err)
	}
	if _, err := os.Stat(src2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected src2 cleaned up on no-replace error, stat err=%v", err)
	}
	if got, err := os.ReadFile(dst1); err != nil || string(got) != `{"v":1}` {
		t.Fatalf("existing dst1 was overwritten! got (%q, %v)", string(got), err)
	}

	// 2. writeAtomicFileNoReplace refuses existing target without leaving temp files behind.
	if err := writeAtomicFileNoReplace(dst1, []byte(`{"v":3}`)); !errors.Is(err, os.ErrExist) {
		t.Fatalf("writeAtomicFileNoReplace(existing) expected os.ErrExist, got %v", err)
	}
	if got, err := os.ReadFile(dst1); err != nil || string(got) != `{"v":1}` {
		t.Fatalf("writeAtomicFileNoReplace overwrote dst1: (%q, %v)", string(got), err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "dst1.json" {
		t.Fatalf("unexpected leftover files after writeAtomicFileNoReplace no-replace failure: entries=%+v err=%v", entries, err)
	}

	// 3. InitHumanOverrideAuth creates atomically, preserves "already initialized" + os.ErrExist on repeat,
	//    and leaves zero leftover *.tmp.* files on both success and error.
	authDir := filepath.Join(t.TempDir(), "auth")
	authPath := filepath.Join(authDir, "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	const pass1 = "atomic-no-replace-pass-1"
	if err := InitHumanOverrideAuth(authPath, pass1, now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	assertNoLeftoverTmp := func(where string) {
		t.Helper()
		entries, err := os.ReadDir(authDir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", where, err)
		}
		for _, ent := range entries {
			if strings.Contains(ent.Name(), ".tmp.") {
				t.Fatalf("leftover temp file %q in %s after %s", ent.Name(), authDir, where)
			}
		}
	}
	assertNoLeftoverTmp("init success")

	beforeBytes, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("ReadFile(authPath): %v", err)
	}
	repeatErr := InitHumanOverrideAuth(authPath, "another-valid-passphrase-2", now.Add(time.Minute))
	if !errors.Is(repeatErr, os.ErrExist) || !strings.Contains(repeatErr.Error(), "already initialized") {
		t.Fatalf("repeat InitHumanOverrideAuth expected os.ErrExist with 'already initialized', got %v", repeatErr)
	}
	assertNoLeftoverTmp("repeat init rejection")

	afterBytes, err := os.ReadFile(authPath)
	if err != nil || string(afterBytes) != string(beforeBytes) {
		t.Fatalf("repeat InitHumanOverrideAuth altered authPath! err=%v", err)
	}
	if _, err := VerifyHumanOverridePassphrase(authPath, pass1); err != nil {
		t.Fatalf("original passphrase failed after rejected re-init: %v", err)
	}
}

func TestOverrideLocksUnderOverridesDirAndMissingLookupCreatesNoLock(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	sessDir := filepath.Join(base, "sessions")
	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(base, "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	seedSessionOverrideAuthFile(t, authPath)
	fp, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}

	// 1. Missing LoadHumanOverride / forged VerifyHumanOverrideToken / missing RevokeHumanOverride
	//    MUST fail with os.ErrNotExist / ErrOverrideInvalid and leave ZERO .lock files anywhere.
	missingID := "ovr_0000000000000001"
	if _, err := store.LoadHumanOverride(missingID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadHumanOverride(missing) expected os.ErrNotExist, got %v", err)
	}
	forgedTok := missingID + "." + strings.Repeat("f", 64)
	if _, err := store.VerifyHumanOverrideToken(forgedTok, authPath, now); !errors.Is(err, ErrOverrideInvalid) {
		t.Fatalf("VerifyHumanOverrideToken(forged missing) expected ErrOverrideInvalid, got %v", err)
	}
	if err := store.RevokeHumanOverride(missingID, now); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RevokeHumanOverride(missing) expected os.ErrNotExist, got %v", err)
	}
	if rootEntries, rerr := os.ReadDir(sessDir); rerr != nil || len(rootEntries) != 0 {
		t.Fatalf("missing override lookups must not create any files or dirs in %s: entries=%+v err=%v", sessDir, rootEntries, rerr)
	}

	// 2. Create, Load, Verify, and Revoke a real override -> lock file MUST live under overrides/<id>.lock,
	//    NOT in <sessionsDir>/<id>.lock, and KeyedMutex keyspace must be isolated from audit_id.
	rawTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       "/tmp/repo",
		GitDir:              "/tmp/repo/.git",
		Action:              "commit",
		Reason:              "lock placement test",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(DefaultOverrideTTL),
		CommitBinding: &types.PassBinding{
			HeadSHA:             strings.Repeat("a", 40),
			TreeSHA:             strings.Repeat("b", 40),
			FileHashesTracked:   true,
			DeletedFilesTracked: true,
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride: %v", err)
	}
	ovrID, _, _ := strings.Cut(rawTok, ".")
	if _, err := store.LoadHumanOverride(ovrID); err != nil {
		t.Fatalf("LoadHumanOverride: %v", err)
	}
	if _, err := store.VerifyHumanOverrideToken(rawTok, authPath, now.Add(time.Minute)); err != nil {
		t.Fatalf("VerifyHumanOverrideToken: %v", err)
	}

	if _, err := os.Stat(filepath.Join(sessDir, ovrID+".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("override lock MUST NOT exist in sessions root %s, stat err=%v", sessDir, err)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "overrides", ovrID+".lock")); err != nil {
		t.Fatalf("override lock MUST exist under overrides/: %v", err)
	}
	// KeyedMutex keyspace isolation: holding audit key == ovrID must NOT block LoadHumanOverride(ovrID).
	unlockAuditCollision := store.locks.Lock(ovrID)
	doneLoad := make(chan error, 1)
	go func() {
		_, lerr := store.LoadHumanOverride(ovrID)
		doneLoad <- lerr
	}()
	select {
	case lerr := <-doneLoad:
		unlockAuditCollision()
		if lerr != nil {
			t.Fatalf("LoadHumanOverride with audit key locked failed: %v", lerr)
		}
	case <-time.After(2 * time.Second):
		unlockAuditCollision()
		t.Fatalf("LoadHumanOverride deadlocked on raw ovrID KeyedMutex key; override keyspace must be isolated")
	}

	// Read-only overrides dir still allows LoadHumanOverride & VerifyHumanOverrideToken.
	if runtime.GOOS != "windows" {
		_ = os.Remove(filepath.Join(sessDir, "overrides", ovrID+".lock"))
		if err := os.Chmod(filepath.Join(sessDir, "overrides"), 0o500); err != nil {
			t.Fatalf("chmod overrides 0500: %v", err)
		}
		if err := os.Chmod(sessDir, 0o500); err != nil {
			t.Fatalf("chmod sessDir 0500: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(sessDir, 0o700)
			_ = os.Chmod(filepath.Join(sessDir, "overrides"), 0o700)
		})
		if _, err := store.LoadHumanOverride(ovrID); err != nil {
			t.Fatalf("LoadHumanOverride in read-only overrides dir failed: %v", err)
		}
		if _, err := store.VerifyHumanOverrideToken(rawTok, authPath, now.Add(time.Minute)); err != nil {
			t.Fatalf("VerifyHumanOverrideToken in read-only overrides dir failed: %v", err)
		}
		_ = os.Chmod(sessDir, 0o700)
		_ = os.Chmod(filepath.Join(sessDir, "overrides"), 0o700)
	}

	if err := store.RevokeHumanOverride(ovrID, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RevokeHumanOverride: %v", err)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount = %d after override lifecycle, want 0", got)
	}
}

func TestValidateHumanOverrideRecordForActionAndPushMatch(t *testing.T) {
	t.Parallel()
	commitSHA := strings.Repeat("a", 40)
	treeSHA := strings.Repeat("b", 40)

	// 1. v1 commit: allowed.
	v1Commit := &persistence.HumanOverride{
		SchemaVersion: 1,
		OverrideID:    "ovr_0000000000000001",
		Action:        "commit",
		CommitBinding: &types.PassBinding{HeadSHA: commitSHA, TreeSHA: treeSHA, FileHashesTracked: true, DeletedFilesTracked: true},
	}
	if err := ValidateHumanOverrideRecordForAction(v1Commit, "commit"); err != nil {
		t.Fatalf("v1 commit expected nil, got %v", err)
	}
	if err := ValidateHumanOverrideRecordForAction(v1Commit, "push"); !errors.Is(err, ErrOverrideActionMismatch) {
		t.Fatalf("action mismatch expected ErrOverrideActionMismatch, got %v", err)
	}

	// 2. v1 push: non-empty canonical ref allowed & matches same-ref only; empty-ref denied.
	v1Push := &persistence.HumanOverride{
		SchemaVersion:  1,
		OverrideID:     "ovr_0000000000000002",
		Action:         "push",
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitSHA, TreeSHA: treeSHA}},
	}
	if err := ValidateHumanOverrideRecordForAction(v1Push, "push"); err != nil {
		t.Fatalf("v1 push with canonical Ref expected nil, got %v", err)
	}
	if known, matched := MatchHumanOverridePushRef(v1Push, "refs/heads/feat", "refs/heads/feat", commitSHA, treeSHA); !known || !matched {
		t.Fatalf("v1 same-ref push expected known=true matched=true, got known=%v matched=%v", known, matched)
	}
	if known, matched := MatchHumanOverridePushRef(v1Push, "refs/heads/feat", "refs/heads/main", commitSHA, treeSHA); known || matched {
		t.Fatalf("v1 cross-ref push expected known=false matched=false, got known=%v matched=%v", known, matched)
	}
	if known, matched := MatchHumanOverridePushRef(v1Push, "refs/heads/feat", "refs/heads/feat", strings.Repeat("c", 40), treeSHA); !known || matched {
		t.Fatalf("v1 stale SHA push expected known=true matched=false, got known=%v matched=%v", known, matched)
	}

	v1EmptyPush := &persistence.HumanOverride{
		SchemaVersion:  1,
		OverrideID:     "ovr_0000000000000003",
		Action:         "push",
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "", CommitSHA: commitSHA, TreeSHA: treeSHA}},
	}
	if err := ValidateHumanOverrideRecordForAction(v1EmptyPush, "push"); err != nil {
		t.Fatalf("v1 empty-ref push structural check expected nil (per-ref matcher rejects wildcard with DenialRefMismatch), got %v", err)
	}
	if known, matched := MatchHumanOverridePushRef(v1EmptyPush, "refs/heads/main", "refs/heads/main", commitSHA, treeSHA); known || matched {
		t.Fatalf("v1 empty-ref push MUST NOT match any ref, got known=%v matched=%v", known, matched)
	}

	// 3. v1 merge: denied as ErrOverrideInvalid.
	v1Merge := &persistence.HumanOverride{
		SchemaVersion:  1,
		OverrideID:     "ovr_0000000000000004",
		Action:         "merge",
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitSHA, TreeSHA: treeSHA}},
	}
	if err := ValidateHumanOverrideRecordForAction(v1Merge, "merge"); !errors.Is(err, ErrOverrideInvalid) {
		t.Fatalf("v1 merge expected ErrOverrideInvalid, got %v", err)
	}

	// 4. v2 push (cross-ref) and v2 merge (with target_branch): allowed & exact match.
	v2Push := &persistence.HumanOverride{
		SchemaVersion:  2,
		OverrideID:     "ovr_0000000000000005",
		Action:         "push",
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/staging", CommitSHA: commitSHA, TreeSHA: treeSHA}},
	}
	if err := ValidateHumanOverrideRecordForAction(v2Push, "push"); err != nil {
		t.Fatalf("v2 push expected nil, got %v", err)
	}
	if known, matched := MatchHumanOverridePushRef(v2Push, "refs/heads/feat", "refs/heads/staging", commitSHA, treeSHA); !known || !matched {
		t.Fatalf("v2 push expected known=true matched=true, got known=%v matched=%v", known, matched)
	}
	if known, matched := MatchHumanOverridePushRef(v2Push, "refs/heads/feat", "refs/heads/main", commitSHA, treeSHA); known || matched {
		t.Fatalf("v2 push wrong remote_ref expected known=false matched=false, got known=%v matched=%v", known, matched)
	}

	v2Merge := &persistence.HumanOverride{
		SchemaVersion:  2,
		OverrideID:     "ovr_0000000000000006",
		Action:         "merge",
		TargetBranch:   "refs/heads/main",
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: commitSHA, TreeSHA: treeSHA}},
	}
	if err := ValidateHumanOverrideRecordForAction(v2Merge, "merge"); err != nil {
		t.Fatalf("v2 merge expected nil, got %v", err)
	}

	// 5. Unsupported schema version denied as ErrOverrideInvalid.
	v3Rec := &persistence.HumanOverride{SchemaVersion: 3, OverrideID: "ovr_0000000000000007", Action: "commit"}
	if err := ValidateHumanOverrideRecordForAction(v3Rec, "commit"); !errors.Is(err, ErrOverrideInvalid) {
		t.Fatalf("v3 commit expected ErrOverrideInvalid, got %v", err)
	}
}

func TestPushDeleteOverrideValidationAndUpdateIsolation(t *testing.T) {
	t.Parallel()
	sessDir := t.TempDir()
	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	seedSessionOverrideAuthFile(t, authPath)
	fp, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}

	oid40 := strings.Repeat("a", 40)
	oid64 := strings.Repeat("b", 64)
	tree40 := strings.Repeat("c", 40)
	zero40 := strings.Repeat("0", 40)
	zero64 := strings.Repeat("0", 64)

	mkPush := func(refs ...persistence.AuthorizedRefSnapshot) *persistence.HumanOverride {
		return &persistence.HumanOverride{
			WorkspacePath:       "/tmp/repo",
			GitDir:              "/tmp/repo/.git",
			Action:              "push",
			Reason:              "explicit delete test",
			AuthFingerprint:     fp,
			CreatedByTTY:        true,
			HumanSecretVerified: true,
			CreatedAt:           now,
			ExpiresAt:           now.Add(DefaultOverrideTTL),
			AuthorizedRefs:      refs,
		}
	}

	// 1. Valid delete overrides (40-hex and 64-hex OIDs) create, verify, and validate cleanly.
	delTok40, err := store.CreateHumanOverride(mkPush(persistence.AuthorizedRefSnapshot{
		RemoteRef:         "refs/heads/main",
		IsDelete:          true,
		ExpectedRemoteOID: oid40,
	}))
	if err != nil {
		t.Fatalf("CreateHumanOverride valid 40-hex delete: %v", err)
	}
	delRec40, err := store.VerifyHumanOverrideToken(delTok40, authPath, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyHumanOverrideToken valid 40-hex delete: %v", err)
	}
	if err := ValidateHumanOverrideRecordForAction(delRec40, "push"); err != nil {
		t.Fatalf("ValidateHumanOverrideRecordForAction valid delete: %v", err)
	}
	if !delRec40.AuthorizedRefs[0].IsDelete || delRec40.AuthorizedRefs[0].ExpectedRemoteOID != oid40 {
		t.Fatalf("unexpected persisted delete snapshot: %+v", delRec40.AuthorizedRefs[0])
	}
	// Delete-only snapshot must NEVER match normal push update matching!
	if known, matched := MatchHumanOverridePushRef(delRec40, "refs/heads/main", "refs/heads/main", oid40, tree40); known || matched {
		t.Fatalf("delete-only override MUST NOT satisfy MatchHumanOverridePushRef, got known=%v matched=%v", known, matched)
	}

	delTok64, err := store.CreateHumanOverride(mkPush(persistence.AuthorizedRefSnapshot{
		RemoteRef:         "refs/tags/v1.0",
		IsDelete:          true,
		ExpectedRemoteOID: oid64,
	}))
	if err != nil {
		t.Fatalf("CreateHumanOverride valid 64-hex delete: %v", err)
	}
	if _, err := store.VerifyHumanOverrideToken(delTok64, authPath, now.Add(time.Minute)); err != nil {
		t.Fatalf("VerifyHumanOverrideToken valid 64-hex delete: %v", err)
	}

	// 2. Mixed push override (one update ref + one delete ref): update matches only update ref, never delete ref.
	mixedTok, err := store.CreateHumanOverride(mkPush(
		persistence.AuthorizedRefSnapshot{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: oid40, TreeSHA: tree40},
		persistence.AuthorizedRefSnapshot{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: oid40},
	))
	if err != nil {
		t.Fatalf("CreateHumanOverride valid mixed push: %v", err)
	}
	mixedRec, err := store.VerifyHumanOverrideToken(mixedTok, authPath, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("VerifyHumanOverrideToken valid mixed push: %v", err)
	}
	if known, matched := MatchHumanOverridePushRef(mixedRec, "refs/heads/feat", "refs/heads/feat", oid40, tree40); !known || !matched {
		t.Fatalf("mixed push update entry expected match, got known=%v matched=%v", known, matched)
	}
	if known, matched := MatchHumanOverridePushRef(mixedRec, "refs/heads/main", "refs/heads/main", oid40, tree40); known || matched {
		t.Fatalf("mixed push delete entry MUST NOT match update, got known=%v matched=%v", known, matched)
	}

	// 3. Invalid delete and update combinations must fail closed.
	invalidCases := []struct {
		name string
		rec  *persistence.HumanOverride
	}{
		{"delete_missing_remote_ref", mkPush(persistence.AuthorizedRefSnapshot{IsDelete: true, ExpectedRemoteOID: oid40})},
		{"delete_non_canonical_remote_ref", mkPush(persistence.AuthorizedRefSnapshot{RemoteRef: "main", IsDelete: true, ExpectedRemoteOID: oid40})},
		{"delete_missing_expected_oid", mkPush(persistence.AuthorizedRefSnapshot{RemoteRef: "refs/heads/main", IsDelete: true})},
		{"delete_bad_hex_oid", mkPush(persistence.AuthorizedRefSnapshot{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: "not-a-hex-oid"})},
		{"delete_all_zero_40_oid", mkPush(persistence.AuthorizedRefSnapshot{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: zero40})},
		{"delete_all_zero_64_oid", mkPush(persistence.AuthorizedRefSnapshot{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: zero64})},
		{"delete_with_commit_sha", mkPush(persistence.AuthorizedRefSnapshot{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: oid40, CommitSHA: oid40})},
		{"delete_with_tree_sha", mkPush(persistence.AuthorizedRefSnapshot{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: oid40, TreeSHA: tree40})},
		{"delete_with_source_ref", mkPush(persistence.AuthorizedRefSnapshot{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: oid40})},
		{"update_with_expected_remote_oid", mkPush(persistence.AuthorizedRefSnapshot{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: oid40, TreeSHA: tree40, ExpectedRemoteOID: oid40})},
		{"merge_with_is_delete", &persistence.HumanOverride{
			WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "merge", Reason: "bad merge delete",
			TargetBranch: "refs/heads/main", AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true,
			CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: oid40}},
		}},
		{"merge_with_expected_remote_oid", &persistence.HumanOverride{
			WorkspacePath: "/tmp/repo", GitDir: "/tmp/repo/.git", Action: "merge", Reason: "bad merge oid",
			TargetBranch: "refs/heads/main", AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true,
			CreatedAt: now, ExpiresAt: now.Add(DefaultOverrideTTL),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: oid40, TreeSHA: tree40, ExpectedRemoteOID: oid40}},
		}},
	}
	for _, tc := range invalidCases {
		if _, err := store.CreateHumanOverride(tc.rec); err == nil {
			t.Fatalf("CreateHumanOverride(%s) expected rejection, got nil", tc.name)
		}
	}

	// 4. Legacy v1 push record carrying IsDelete=true must be rejected by ValidateHumanOverrideRecordForAction.
	v1DelRec := &persistence.HumanOverride{
		SchemaVersion:  1,
		OverrideID:     "ovr_0000000000000099",
		Action:         "push",
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: oid40}},
	}
	if err := ValidateHumanOverrideRecordForAction(v1DelRec, "push"); !errors.Is(err, ErrOverrideInvalid) {
		t.Fatalf("legacy v1 delete override expected ErrOverrideInvalid, got %v", err)
	}
}
