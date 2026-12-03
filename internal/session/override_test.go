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
