package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/types"
)

func testPublicationWSHash(seed string) string {
	return types.SHA256Hex([]byte("publication:" + seed))
}

func makeSampleValidationReceipt(wsHash string, now time.Time) *types.PublicationValidationReceipt {
	return &types.PublicationValidationReceipt{
		WorkspaceHash:      wsHash,
		WorkspacePath:      "/repo/feature",
		BaseHeadSHA:        "1111111111111111111111111111111111111111",
		ProspectiveTreeSHA: "2222222222222222222222222222222222222222",
		ValidatedPaths:     []string{"internal/a.go", "internal/a_test.go"},
		ValidationCommands: []string{"go test ./internal/..."},
		ExitCodes:          map[string]int{"go test ./internal/...": 0},
		Confined:           true,
		ConfinementMode:    types.PublicationConfinementSandboxWrapper,
		ValidatedAt:        now,
		ExpiresAt:          now.Add(30 * time.Minute),
	}
}

func makeSamplePublicationRecord(wsHash, receiptID, receiptDigest string, now time.Time) *types.PublicationRecord {
	return &types.PublicationRecord{
		WorkspaceHash:           wsHash,
		WorkspacePath:           "/repo/feature",
		Branch:                  "feat/p10-auto",
		Remote:                  "origin",
		DestinationRef:          "refs/heads/feat/p10-auto",
		CommitSHA:               "3333333333333333333333333333333333333333",
		TreeSHA:                 "2222222222222222222222222222222222222222",
		ValidationReceiptID:     receiptID,
		ValidationReceiptDigest: receiptDigest,
		Committed:               true,
		Pushed:                  true,
		RecoveryCommands: []string{
			"git reset --soft HEAD~1",
			"git revert 3333333333333333333333333333333333333333",
		},
		PublishedAt: now,
	}
}

func TestPublicationStoreNilZeroLazyAndArtifactFree(t *testing.T) {
	t.Parallel()
	if got := (*PublicationStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*PublicationStore)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (&PublicationStore{}).ActiveLockCount(); got != 0 {
		t.Fatalf("(&PublicationStore{}).ActiveLockCount() = %d, want 0", got)
	}
	(*PublicationStore)(nil).SetClock(nil)
	(*PublicationStore)(nil).SetNowFunc(nil)

	wsHash := testPublicationWSHash("nil-check")
	t0 := time.Date(2026, 12, 9, 8, 30, 0, 0, time.UTC)

	for name, err := range map[string]error{
		"nil ValidationReceiptPath":  func() error { _, e := (*PublicationStore)(nil).ValidationReceiptPath(wsHash); return e }(),
		"zero ValidationReceiptPath": func() error { _, e := (&PublicationStore{}).ValidationReceiptPath(wsHash); return e }(),
		"nil PublicationRecordPath":  func() error { _, e := (*PublicationStore)(nil).PublicationRecordPath(wsHash); return e }(),
		"nil SaveValidationReceipt": func() error {
			_, e := (*PublicationStore)(nil).SaveValidationReceipt(makeSampleValidationReceipt(wsHash, t0))
			return e
		}(),
		"nil LoadValidationReceiptArtifactFree": func() error { _, e := (*PublicationStore)(nil).LoadValidationReceiptArtifactFree(wsHash); return e }(),
		"nil SavePublicationRecord": func() error {
			_, e := (*PublicationStore)(nil).SavePublicationRecord(makeSamplePublicationRecord(wsHash, "pval_1", "dig", t0))
			return e
		}(),
		"nil LoadPublicationRecordArtifactFree":  func() error { _, e := (*PublicationStore)(nil).LoadPublicationRecordArtifactFree(wsHash); return e }(),
		"nil ListPublicationRecordsArtifactFree": func() error { _, e := (*PublicationStore)(nil).ListPublicationRecordsArtifactFree(wsHash); return e }(),
	} {
		if err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("%s error = %v, want initialized error", name, err)
		}
	}

	root := t.TempDir()
	sessionsDir := filepath.Join(root, "nonexistent_sessions")
	store := NewPublicationStore(sessionsDir)

	// Invalid workspace hashes must fail without touching disk.
	for _, bad := range []string{"", "../evil", "..\\evil", "a/b", "a.b", "ws id"} {
		if _, err := store.ValidationReceiptPath(bad); err == nil {
			t.Fatalf("ValidationReceiptPath(%q) expected error, got nil", bad)
		}
		if _, err := store.PublicationRecordPath(bad); err == nil {
			t.Fatalf("PublicationRecordPath(%q) expected error, got nil", bad)
		}
		if _, err := store.LoadValidationReceiptArtifactFree(bad); err == nil {
			t.Fatalf("LoadValidationReceiptArtifactFree(%q) expected error, got nil", bad)
		}
		if _, err := store.LoadPublicationRecordArtifactFree(bad); err == nil {
			t.Fatalf("LoadPublicationRecordArtifactFree(%q) expected error, got nil", bad)
		}
		if _, err := store.ListPublicationRecordsArtifactFree(bad); err == nil {
			t.Fatalf("ListPublicationRecordsArtifactFree(%q) expected error, got nil", bad)
		}
	}

	// Read-only loads on missing directory/files create ZERO directories or files.
	if got, err := store.LoadValidationReceiptArtifactFree(wsHash); !errors.Is(err, os.ErrNotExist) || got != nil {
		t.Fatalf("LoadValidationReceiptArtifactFree(missing) = (%v, %v), want (nil, os.ErrNotExist)", got, err)
	}
	if got, err := store.LoadPublicationRecordArtifactFree(wsHash); !errors.Is(err, os.ErrNotExist) || got != nil {
		t.Fatalf("LoadPublicationRecordArtifactFree(missing) = (%v, %v), want (nil, os.ErrNotExist)", got, err)
	}
	if got, err := store.ListPublicationRecordsArtifactFree(wsHash); err != nil || got != nil {
		t.Fatalf("ListPublicationRecordsArtifactFree(missing) = (%v, %v), want (nil, nil)", got, err)
	}
	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("artifact-free publication loads created sessionsDir unexpectedly: %v", err)
	}
}

func TestPublicationStoreValidationReceiptSaveLoadVerifyTamperAndExpiry(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewPublicationStore(sessionsDir)

	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.FixedZone("UTC+8", 8*3600))
	wsHash := testPublicationWSHash("val-receipt")

	// Reject invalid inputs before persisting.
	if _, err := store.SaveValidationReceipt(nil); !errors.Is(err, ErrInvalidPublicationValidationReceipt) {
		t.Fatalf("SaveValidationReceipt(nil) = %v, want ErrInvalidPublicationValidationReceipt", err)
	}
	badExit := makeSampleValidationReceipt(wsHash, t0)
	badExit.ExitCodes["go test"] = 1
	if _, err := store.SaveValidationReceipt(badExit); !errors.Is(err, ErrInvalidPublicationValidationReceipt) {
		t.Fatalf("SaveValidationReceipt(non-zero exit) = %v, want ErrInvalidPublicationValidationReceipt", err)
	}
	badWindow := makeSampleValidationReceipt(wsHash, t0)
	badWindow.ExpiresAt = badWindow.ValidatedAt
	if _, err := store.SaveValidationReceipt(badWindow); !errors.Is(err, ErrInvalidPublicationValidationReceipt) {
		t.Fatalf("SaveValidationReceipt(inverted window) = %v, want ErrInvalidPublicationValidationReceipt", err)
	}
	missingTree := makeSampleValidationReceipt(wsHash, t0)
	missingTree.ProspectiveTreeSHA = ""
	if _, err := store.SaveValidationReceipt(missingTree); !errors.Is(err, ErrInvalidPublicationValidationReceipt) {
		t.Fatalf("SaveValidationReceipt(missing tree) = %v, want ErrInvalidPublicationValidationReceipt", err)
	}
	unconfinedSave := makeSampleValidationReceipt(wsHash, t0)
	unconfinedSave.Confined = false
	unconfinedSave.ConfinementMode = ""
	if _, err := store.SaveValidationReceipt(unconfinedSave); !errors.Is(err, ErrInvalidPublicationValidationReceipt) {
		t.Fatalf("SaveValidationReceipt(unconfined) = %v, want ErrInvalidPublicationValidationReceipt", err)
	}
	badConfinementMode := makeSampleValidationReceipt(wsHash, t0)
	badConfinementMode.ConfinementMode = "unconfined"
	if _, err := store.SaveValidationReceipt(badConfinementMode); !errors.Is(err, ErrInvalidPublicationValidationReceipt) {
		t.Fatalf("SaveValidationReceipt(bad confinement mode) = %v, want ErrInvalidPublicationValidationReceipt", err)
	}

	// Save valid receipt.
	saved, err := store.SaveValidationReceipt(makeSampleValidationReceipt(wsHash, t0))
	if err != nil {
		t.Fatalf("SaveValidationReceipt: %v", err)
	}
	if saved.SchemaVersion != types.PublicationValidationSchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", saved.SchemaVersion, types.PublicationValidationSchemaVersion)
	}
	if !strings.HasPrefix(saved.ReceiptID, "pval_") || len(saved.ReceiptID) != 17 {
		t.Fatalf("ReceiptID = %q, want pval_<12hex>", saved.ReceiptID)
	}
	if saved.RecordDigest == "" || saved.RecordDigest != ComputePublicationValidationReceiptDigest(saved) {
		t.Fatalf("unexpected RecordDigest: %q", saved.RecordDigest)
	}

	// Verify file location is <sessionsDir>/publications/val_<wsHash>.json.
	valPath, err := store.ValidationReceiptPath(wsHash)
	if err != nil {
		t.Fatalf("ValidationReceiptPath: %v", err)
	}
	if filepath.Base(valPath) != "val_"+wsHash+".json" || filepath.Base(filepath.Dir(valPath)) != "publications" {
		t.Fatalf("unexpected validation receipt path: %s", valPath)
	}

	// Remove lock file and confirm LoadValidationReceiptArtifactFree creates zero lock files!
	lockPath := filepath.Join(filepath.Dir(valPath), "val_"+wsHash+".lock")
	_ = os.Remove(lockPath)

	loaded, err := store.LoadValidationReceiptArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadValidationReceiptArtifactFree: %v", err)
	}
	if _, statErr := os.Stat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("LoadValidationReceiptArtifactFree recreated lock file unexpectedly: %v", statErr)
	}
	if !reflect.DeepEqual(loaded, saved) {
		t.Fatalf("loaded receipt mismatch:\ngot:  %+v\nwant: %+v", loaded, saved)
	}

	// Verification before expiry succeeds; wrong wsHash fails; at/after expiry fails closed!
	if err := VerifyPublicationValidationReceipt(loaded, wsHash, t0.UTC().Add(29*time.Minute)); err != nil {
		t.Fatalf("VerifyPublicationValidationReceipt(valid) error = %v", err)
	}
	if err := VerifyPublicationValidationReceipt(loaded, testPublicationWSHash("other"), t0.UTC().Add(time.Minute)); !errors.Is(err, ErrInvalidPublicationValidationReceipt) {
		t.Fatalf("VerifyPublicationValidationReceipt(wrong wsHash) = %v, want ErrInvalidPublicationValidationReceipt", err)
	}
	if err := VerifyPublicationValidationReceipt(loaded, wsHash, t0.UTC().Add(30*time.Minute)); !errors.Is(err, ErrPublicationValidationReceiptExpired) {
		t.Fatalf("VerifyPublicationValidationReceipt(at expiry) = %v, want ErrPublicationValidationReceiptExpired", err)
	}
	if err := VerifyPublicationValidationReceipt(loaded, wsHash, t0.UTC().Add(31*time.Minute)); !errors.Is(err, ErrPublicationValidationReceiptExpired) {
		t.Fatalf("VerifyPublicationValidationReceipt(after expiry) = %v, want ErrPublicationValidationReceiptExpired", err)
	}

	// Tamper with ProspectiveTreeSHA on disk -> LoadValidationReceiptArtifactFree fails with ErrPublicationDigestMismatch!
	raw, err := os.ReadFile(valPath)
	if err != nil {
		t.Fatalf("read val file: %v", err)
	}
	var tampered types.PublicationValidationReceipt
	if err := json.Unmarshal(raw, &tampered); err != nil {
		t.Fatalf("unmarshal val file: %v", err)
	}
	tampered.ProspectiveTreeSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tamperedBytes, err := json.MarshalIndent(&tampered, "", "  ")
	if err != nil {
		t.Fatalf("marshal tampered val: %v", err)
	}
	if err := os.WriteFile(valPath, tamperedBytes, 0o600); err != nil {
		t.Fatalf("write tampered val: %v", err)
	}
	if _, err := store.LoadValidationReceiptArtifactFree(wsHash); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("LoadValidationReceiptArtifactFree(tampered) = %v, want ErrPublicationDigestMismatch", err)
	}
	if err := VerifyPublicationValidationReceipt(&tampered, wsHash, t0.UTC().Add(time.Minute)); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("VerifyPublicationValidationReceipt(tampered) = %v, want ErrPublicationDigestMismatch", err)
	}
	if ComputePublicationValidationReceiptDigest(nil) != "" {
		t.Fatalf("ComputePublicationValidationReceiptDigest(nil) != empty")
	}

	// F-002: VerifyPublicationValidationReceipt and LoadValidationReceiptArtifactFree must
	// reject unconfined / missing-provenance / legacy receipts even when their RecordDigest matches!
	confinementCases := []struct {
		name     string
		confined bool
		mode     string
	}{
		{name: "legacy_missing_provenance", confined: false, mode: ""},
		{name: "unconfined_flag_false", confined: false, mode: types.PublicationConfinementSandboxWrapper},
		{name: "confined_missing_mode", confined: true, mode: ""},
		{name: "confined_wrong_mode", confined: true, mode: "unconfined"},
	}
	validDigest := ComputePublicationValidationReceiptDigest(saved)
	for _, tc := range confinementCases {
		badRec := types.ClonePublicationValidationReceipt(saved)
		badRec.Confined = tc.confined
		badRec.ConfinementMode = tc.mode
		badRec.RecordDigest = ComputePublicationValidationReceiptDigest(badRec)
		if badRec.RecordDigest == validDigest {
			t.Fatalf("%s: expected ComputePublicationValidationReceiptDigest to include confinement provenance", tc.name)
		}
		if err := VerifyPublicationValidationReceipt(badRec, wsHash, t0.UTC().Add(time.Minute)); !errors.Is(err, ErrInvalidPublicationValidationReceipt) {
			t.Fatalf("VerifyPublicationValidationReceipt(%s) = %v, want ErrInvalidPublicationValidationReceipt", tc.name, err)
		}
		// Writing a legacy unconfined receipt directly to disk must also fail closed on load.
		rawBad, merr := json.MarshalIndent(badRec, "", "  ")
		if merr != nil {
			t.Fatalf("marshal %s: %v", tc.name, merr)
		}
		if werr := os.WriteFile(valPath, rawBad, 0o600); werr != nil {
			t.Fatalf("write %s: %v", tc.name, werr)
		}
		if _, lerr := store.LoadValidationReceiptArtifactFree(wsHash); !errors.Is(lerr, ErrInvalidPublicationValidationReceipt) {
			t.Fatalf("LoadValidationReceiptArtifactFree(%s) = %v, want ErrInvalidPublicationValidationReceipt", tc.name, lerr)
		}
	}

	// Tampering with Confined without recomputing RecordDigest must fail with ErrPublicationDigestMismatch.
	tamperedConf := types.ClonePublicationValidationReceipt(saved)
	tamperedConf.Confined = false
	if err := VerifyPublicationValidationReceipt(tamperedConf, wsHash, t0.UTC().Add(time.Minute)); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("VerifyPublicationValidationReceipt(tampered confined) = %v, want ErrPublicationDigestMismatch", err)
	}
}

func TestPublicationStorePublicationRecordSaveLoadVerifyAndTamper(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewPublicationStore(sessionsDir)

	t0 := time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)
	wsHash := testPublicationWSHash("pub-record")

	// Reject invalid inputs.
	if _, err := store.SavePublicationRecord(nil); !errors.Is(err, ErrInvalidPublicationRecord) {
		t.Fatalf("SavePublicationRecord(nil) = %v, want ErrInvalidPublicationRecord", err)
	}
	missingBranch := makeSamplePublicationRecord(wsHash, "pval_0123456789ab", "dig", t0)
	missingBranch.Branch = ""
	if _, err := store.SavePublicationRecord(missingBranch); !errors.Is(err, ErrInvalidPublicationRecord) {
		t.Fatalf("SavePublicationRecord(missing branch) = %v, want ErrInvalidPublicationRecord", err)
	}
	badSchema := makeSamplePublicationRecord(wsHash, "pval_0123456789ab", "dig", t0)
	badSchema.SchemaVersion = "pub_record_v99"
	if _, err := store.SavePublicationRecord(badSchema); !errors.Is(err, ErrInvalidPublicationRecord) {
		t.Fatalf("SavePublicationRecord(bad schema) = %v, want ErrInvalidPublicationRecord", err)
	}

	// Save TWO distinct publication records for the same workspace to verify append-only JSONL history (F-001).
	saved1, err := store.SavePublicationRecord(makeSamplePublicationRecord(wsHash, "pval_0123456789ab", "abcdef", t0))
	if err != nil {
		t.Fatalf("SavePublicationRecord #1: %v", err)
	}
	if saved1.SchemaVersion != types.PublicationRecordSchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", saved1.SchemaVersion, types.PublicationRecordSchemaVersion)
	}
	if !strings.HasPrefix(saved1.PublicationID, "pub_") || len(saved1.PublicationID) != 16 {
		t.Fatalf("PublicationID = %q, want pub_<12hex>", saved1.PublicationID)
	}
	if saved1.RecordDigest == "" || saved1.RecordDigest != ComputePublicationRecordDigest(saved1) {
		t.Fatalf("unexpected RecordDigest: %q", saved1.RecordDigest)
	}

	rec2Input := makeSamplePublicationRecord(wsHash, "pval_fedcba987654", "123456", t0.Add(5*time.Minute))
	rec2Input.Branch = "feat/p10-auto-v2"
	rec2Input.DestinationRef = "refs/heads/feat/p10-auto-v2"
	rec2Input.CommitSHA = "4444444444444444444444444444444444444444"
	rec2Input.TreeSHA = "5555555555555555555555555555555555555555"
	saved2, err := store.SavePublicationRecord(rec2Input)
	if err != nil {
		t.Fatalf("SavePublicationRecord #2: %v", err)
	}
	if saved2.PublicationID == saved1.PublicationID {
		t.Fatalf("expected distinct PublicationIDs, both got %q", saved2.PublicationID)
	}

	// Verify file location is <sessionsDir>/publications/pub_<wsHash>.jsonl and both compact JSONL lines survive intact.
	pubPath, err := store.PublicationRecordPath(wsHash)
	if err != nil {
		t.Fatalf("PublicationRecordPath: %v", err)
	}
	if filepath.Base(pubPath) != "pub_"+wsHash+".jsonl" || filepath.Base(filepath.Dir(pubPath)) != "publications" {
		t.Fatalf("unexpected publication record path: %s", pubPath)
	}
	rawLog, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read pub jsonl log: %v", err)
	}
	if !strings.HasSuffix(string(rawLog), "\n") {
		t.Fatalf("expected JSONL log to end with trailing newline")
	}
	rawLines := strings.Split(strings.TrimSuffix(string(rawLog), "\n"), "\n")
	if len(rawLines) != 2 {
		t.Fatalf("expected 2 intact JSONL lines in %s, got %d:\n%s", pubPath, len(rawLines), string(rawLog))
	}
	for i, ln := range rawLines {
		if !strings.Contains(ln, `"schema_version":"`+types.PublicationRecordSchemaVersion+`"`) || !strings.Contains(ln, `"record_digest":"`) {
			t.Fatalf("JSONL line %d missing compact schema_version/record_digest: %s", i+1, ln)
		}
	}

	// Remove lock file and verify both ListPublicationRecordsArtifactFree and LoadPublicationRecordArtifactFree
	// create zero lock files, return both records in append order, and return the second (latest) record.
	lockPath := filepath.Join(filepath.Dir(pubPath), "pub_"+wsHash+".lock")
	_ = os.Remove(lockPath)

	listed, err := store.ListPublicationRecordsArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("ListPublicationRecordsArtifactFree: %v", err)
	}
	if _, statErr := os.Stat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("ListPublicationRecordsArtifactFree recreated lock file unexpectedly: %v", statErr)
	}
	if len(listed) != 2 {
		t.Fatalf("ListPublicationRecordsArtifactFree len = %d, want 2", len(listed))
	}
	if !reflect.DeepEqual(listed[0], saved1) || !reflect.DeepEqual(listed[1], saved2) {
		t.Fatalf("listed records mismatch:\ngot[0]:  %+v\nwant[0]: %+v\ngot[1]:  %+v\nwant[1]: %+v",
			listed[0], saved1, listed[1], saved2)
	}
	for i, rec := range listed {
		if err := VerifyPublicationRecord(rec, wsHash); err != nil {
			t.Fatalf("VerifyPublicationRecord(listed[%d]) = %v", i, err)
		}
	}

	loaded, err := store.LoadPublicationRecordArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadPublicationRecordArtifactFree: %v", err)
	}
	if _, statErr := os.Stat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("LoadPublicationRecordArtifactFree recreated lock file unexpectedly: %v", statErr)
	}
	if !reflect.DeepEqual(loaded, saved2) {
		t.Fatalf("loaded latest record mismatch:\ngot:  %+v\nwant: %+v", loaded, saved2)
	}

	// Trailing blank lines are tolerated cleanly.
	if err := os.WriteFile(pubPath, append(append([]byte{}, rawLog...), []byte("\n  \n")...), 0o600); err != nil {
		t.Fatalf("append trailing blank lines: %v", err)
	}
	if loadedBlank, err := store.LoadPublicationRecordArtifactFree(wsHash); err != nil || !reflect.DeepEqual(loadedBlank, saved2) {
		t.Fatalf("LoadPublicationRecordArtifactFree with trailing blank lines = (%+v, %v), want saved2", loadedBlank, err)
	}

	// VerifyPublicationRecord checks workspace binding and digest.
	if err := VerifyPublicationRecord(loaded, wsHash); err != nil {
		t.Fatalf("VerifyPublicationRecord(valid) = %v", err)
	}
	if err := VerifyPublicationRecord(loaded, testPublicationWSHash("other")); !errors.Is(err, ErrInvalidPublicationRecord) {
		t.Fatalf("VerifyPublicationRecord(wrong wsHash) = %v, want ErrInvalidPublicationRecord", err)
	}

	// Tamper with CommitSHA on line 2 (latest) -> both loaders reject with ErrPublicationDigestMismatch!
	tamperedLatest := types.ClonePublicationRecord(saved2)
	tamperedLatest.CommitSHA = "9999999999999999999999999999999999999999"
	tamperedLatestLine, err := json.Marshal(tamperedLatest)
	if err != nil {
		t.Fatalf("marshal tampered latest line: %v", err)
	}
	tamperedLogLatest := rawLines[0] + "\n" + string(tamperedLatestLine) + "\n"
	if err := os.WriteFile(pubPath, []byte(tamperedLogLatest), 0o600); err != nil {
		t.Fatalf("write tampered latest log: %v", err)
	}
	if _, err := store.LoadPublicationRecordArtifactFree(wsHash); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("LoadPublicationRecordArtifactFree(tampered latest) = %v, want ErrPublicationDigestMismatch", err)
	}
	if _, err := store.ListPublicationRecordsArtifactFree(wsHash); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("ListPublicationRecordsArtifactFree(tampered latest) = %v, want ErrPublicationDigestMismatch", err)
	}
	if err := VerifyPublicationRecord(tamperedLatest, wsHash); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("VerifyPublicationRecord(tampered) = %v, want ErrPublicationDigestMismatch", err)
	}

	// Tamper with line 1 (historical entry) while line 2 stays valid -> tamper detection must still fail closed!
	tamperedFirst := types.ClonePublicationRecord(saved1)
	tamperedFirst.CommitSHA = "8888888888888888888888888888888888888888"
	tamperedFirstLine, err := json.Marshal(tamperedFirst)
	if err != nil {
		t.Fatalf("marshal tampered first line: %v", err)
	}
	tamperedLogFirst := string(tamperedFirstLine) + "\n" + rawLines[1] + "\n"
	if err := os.WriteFile(pubPath, []byte(tamperedLogFirst), 0o600); err != nil {
		t.Fatalf("write tampered first log: %v", err)
	}
	if _, err := store.ListPublicationRecordsArtifactFree(wsHash); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("ListPublicationRecordsArtifactFree(tampered line 1) = %v, want ErrPublicationDigestMismatch", err)
	}
	if _, err := store.LoadPublicationRecordArtifactFree(wsHash); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("LoadPublicationRecordArtifactFree(tampered line 1) = %v, want ErrPublicationDigestMismatch", err)
	}

	// Legacy single-object pub_<wsHash>.json fallback works read-only when pub_<wsHash>.jsonl is absent.
	wsLegacy := testPublicationWSHash("pub-legacy")
	legacyRec := makeSamplePublicationRecord(wsLegacy, "pval_0123456789ab", "abcdef", t0)
	legacyRec.SchemaVersion = types.PublicationRecordSchemaVersion
	legacyRec.PublicationID = "pub_0123456789ab"
	legacyRec.RecordDigest = ComputePublicationRecordDigest(legacyRec)
	legacyBytes, err := json.MarshalIndent(legacyRec, "", "  ")
	if err != nil {
		t.Fatalf("marshal legacy pub: %v", err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(pubPath), "pub_"+wsLegacy+".json"), legacyBytes, 0o600); err != nil {
		t.Fatalf("write legacy pub: %v", err)
	}
	if gotLegacy, err := store.LoadPublicationRecordArtifactFree(wsLegacy); err != nil || !reflect.DeepEqual(gotLegacy, legacyRec) {
		t.Fatalf("LoadPublicationRecordArtifactFree(legacy) = (%+v, %v), want legacyRec", gotLegacy, err)
	}
	if listLegacy, err := store.ListPublicationRecordsArtifactFree(wsLegacy); err != nil || len(listLegacy) != 1 || !reflect.DeepEqual(listLegacy[0], legacyRec) {
		t.Fatalf("ListPublicationRecordsArtifactFree(legacy) = (%+v, %v), want [legacyRec]", listLegacy, err)
	}

	if ComputePublicationRecordDigest(nil) != "" {
		t.Fatalf("ComputePublicationRecordDigest(nil) != empty")
	}
}

func TestPublicationStoreSymlinkRefusalAndINV1Exclusion(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewPublicationStore(sessionsDir)

	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	wsHash := testPublicationWSHash("inv1-pub")

	valRec, err := store.SaveValidationReceipt(makeSampleValidationReceipt(wsHash, t0))
	if err != nil {
		t.Fatalf("SaveValidationReceipt: %v", err)
	}
	if _, err := store.SavePublicationRecord(makeSamplePublicationRecord(wsHash, valRec.ReceiptID, valRec.RecordDigest, t0)); err != nil {
		t.Fatalf("SavePublicationRecord: %v", err)
	}

	// INV-1: Git Authorizer session scans must completely ignore <sessionsDir>/publications/.
	sessStore := NewStoreLazy(sessionsDir)
	candidates, err := sessStore.ListAuthCandidates()
	if err != nil {
		t.Fatalf("ListAuthCandidates: %v", err)
	}
	if len(candidates) != 0 {
		t.Fatalf("ListAuthCandidates() returned %d entries from publications subdir, want 0 (INV-1)", len(candidates))
	}

	// Symlink refusal check.
	wsSym := testPublicationWSHash("symlink-pub")
	realTarget := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(realTarget, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write real target: %v", err)
	}
	valSym, err := store.ValidationReceiptPath(wsSym)
	if err != nil {
		t.Fatalf("ValidationReceiptPath: %v", err)
	}
	if err := os.Symlink(realTarget, valSym); err != nil {
		t.Skipf("symlink creation unsupported in this environment: %v", err)
	}
	if _, err := store.LoadValidationReceiptArtifactFree(wsSym); err == nil {
		t.Fatalf("LoadValidationReceiptArtifactFree(symlink) expected error, got nil")
	}
	if _, err := store.SaveValidationReceipt(makeSampleValidationReceipt(wsSym, t0)); err == nil {
		t.Fatalf("SaveValidationReceipt(symlink) expected error, got nil")
	}

	pubSym, err := store.PublicationRecordPath(wsSym)
	if err != nil {
		t.Fatalf("PublicationRecordPath: %v", err)
	}
	if err := os.Symlink(realTarget, pubSym); err == nil {
		if _, err := store.LoadPublicationRecordArtifactFree(wsSym); err == nil {
			t.Fatalf("LoadPublicationRecordArtifactFree(symlink) expected error, got nil")
		}
		if _, err := store.SavePublicationRecord(makeSamplePublicationRecord(wsSym, "pval_1", "dig", t0)); err == nil {
			t.Fatalf("SavePublicationRecord(symlink) expected error, got nil")
		}
	}
}

func TestPublicationStoreConcurrentRaceSafety(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewPublicationStore(sessionsDir)
	wsHash := testPublicationWSHash("race-pub")
	baseTime := time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC)

	var wg sync.WaitGroup
	errCh := make(chan error, 32)

	for g := 0; g < 4; g++ {
		worker := g
		wg.Add(2)

		go func() {
			defer wg.Done()
			for i := 0; i < 12; i++ {
				now := baseTime.Add(time.Duration(worker*100+i) * time.Second)
				val := makeSampleValidationReceipt(wsHash, now)
				val.ProspectiveTreeSHA = fmt.Sprintf("%040x", worker*100+i+1)
				savedVal, err := store.SaveValidationReceipt(val)
				if err != nil {
					errCh <- fmt.Errorf("SaveValidationReceipt: %w", err)
					return
				}
				pub := makeSamplePublicationRecord(wsHash, savedVal.ReceiptID, savedVal.RecordDigest, now)
				pub.CommitSHA = fmt.Sprintf("%040x", worker*100+i+1000)
				if _, err := store.SavePublicationRecord(pub); err != nil {
					errCh <- fmt.Errorf("SavePublicationRecord: %w", err)
					return
				}
			}
		}()

		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := store.LoadValidationReceiptArtifactFree(wsHash); err != nil && !errors.Is(err, os.ErrNotExist) {
					errCh <- fmt.Errorf("LoadValidationReceiptArtifactFree: %w", err)
					return
				}
				if _, err := store.LoadPublicationRecordArtifactFree(wsHash); err != nil && !errors.Is(err, os.ErrNotExist) {
					errCh <- fmt.Errorf("LoadPublicationRecordArtifactFree: %w", err)
					return
				}
				if _, err := store.ListPublicationRecordsArtifactFree(wsHash); err != nil {
					errCh <- fmt.Errorf("ListPublicationRecordsArtifactFree: %w", err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent publication race error: %v", err)
	}
	allPubs, err := store.ListPublicationRecordsArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("ListPublicationRecordsArtifactFree after race: %v", err)
	}
	if len(allPubs) != 4*12 {
		t.Fatalf("ListPublicationRecordsArtifactFree len = %d, want %d intact appended lines", len(allPubs), 4*12)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("ActiveLockCount() = %d after concurrent test, want 0", got)
	}
}

func TestPublicationStoreShortAppendTailRecoveryAndRetry_F005(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store := NewPublicationStore(sessionsDir)
	t0 := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)

	// (a) Save Record 1 normally.
	wsHash := testPublicationWSHash("f005-short-append")
	saved1, err := store.SavePublicationRecord(makeSamplePublicationRecord(wsHash, "pval_0123456789ab", "abcdef", t0))
	if err != nil {
		t.Fatalf("SavePublicationRecord #1: %v", err)
	}
	pubPath, err := store.PublicationRecordPath(wsHash)
	if err != nil {
		t.Fatalf("PublicationRecordPath: %v", err)
	}
	origBytes, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read pub jsonl after #1: %v", err)
	}

	// (b) Simulate a crashed short append by appending truncated partial JSON without trailing '\n'.
	const partialTail = `{"schema_version":"pub_v1","commit_sha":"partial`
	corruptedTailBytes := append(append([]byte{}, origBytes...), []byte(partialTail)...)
	if err := os.WriteFile(pubPath, corruptedTailBytes, 0o600); err != nil {
		t.Fatalf("write simulated crashed short append: %v", err)
	}

	// Remove lock file to verify artifact-free reads do not recreate it during tail handling.
	lockPath := filepath.Join(filepath.Dir(pubPath), "pub_"+wsHash+".lock")
	_ = os.Remove(lockPath)

	// (c) Prior history must remain completely readable by both artifact-free readers.
	listed, err := store.ListPublicationRecordsArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("ListPublicationRecordsArtifactFree with incomplete tail: %v", err)
	}
	if len(listed) != 1 || !reflect.DeepEqual(listed[0], saved1) {
		t.Fatalf("ListPublicationRecordsArtifactFree with incomplete tail = %+v, want [saved1]", listed)
	}
	loaded, err := store.LoadPublicationRecordArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadPublicationRecordArtifactFree with incomplete tail: %v", err)
	}
	if !reflect.DeepEqual(loaded, saved1) {
		t.Fatalf("LoadPublicationRecordArtifactFree with incomplete tail = %+v, want saved1", loaded)
	}
	if _, statErr := os.Stat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("artifact-free reads recreated lock file unexpectedly: %v", statErr)
	}

	// (d) Retry / next SavePublicationRecord repairs the incomplete tail, preserves Record 1,
	// and appends Record 2 cleanly.
	rec2Input := makeSamplePublicationRecord(wsHash, "pval_fedcba987654", "123456", t0.Add(5*time.Minute))
	rec2Input.Branch = "feat/f005-retry"
	rec2Input.DestinationRef = "refs/heads/feat/f005-retry"
	rec2Input.CommitSHA = "4444444444444444444444444444444444444444"
	rec2Input.TreeSHA = "5555555555555555555555555555555555555555"
	saved2, err := store.SavePublicationRecord(rec2Input)
	if err != nil {
		t.Fatalf("SavePublicationRecord #2 after incomplete tail: %v", err)
	}

	repairedRaw, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read repaired pub jsonl: %v", err)
	}
	if !bytes.HasSuffix(repairedRaw, []byte{'\n'}) {
		t.Fatalf("expected repaired log to end with newline")
	}
	if bytes.Contains(repairedRaw, []byte(partialTail)) {
		t.Fatalf("repaired log still contains partial tail bytes:\n%s", string(repairedRaw))
	}
	repairedLines := strings.Split(strings.TrimSuffix(string(repairedRaw), "\n"), "\n")
	if len(repairedLines) != 2 {
		t.Fatalf("repaired log line count = %d, want 2:\n%s", len(repairedLines), string(repairedRaw))
	}

	listedAfter, err := store.ListPublicationRecordsArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("ListPublicationRecordsArtifactFree after repair: %v", err)
	}
	if len(listedAfter) != 2 || !reflect.DeepEqual(listedAfter[0], saved1) || !reflect.DeepEqual(listedAfter[1], saved2) {
		t.Fatalf("ListPublicationRecordsArtifactFree after repair = %+v, want [saved1, saved2]", listedAfter)
	}
	loadedAfter, err := store.LoadPublicationRecordArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadPublicationRecordArtifactFree after repair: %v", err)
	}
	if !reflect.DeepEqual(loadedAfter, saved2) {
		t.Fatalf("LoadPublicationRecordArtifactFree after repair = %+v, want saved2", loadedAfter)
	}

	// Large (>4096-byte) incomplete tail across backward-scan chunk boundaries is also repaired cleanly.
	longPartialTail := `{"schema_version":"pub_v1","padding":"` + strings.Repeat("x", 5000)
	if err := os.WriteFile(pubPath, append(append([]byte{}, repairedRaw...), []byte(longPartialTail)...), 0o600); err != nil {
		t.Fatalf("write long partial tail: %v", err)
	}
	if listedLong, err := store.ListPublicationRecordsArtifactFree(wsHash); err != nil || len(listedLong) != 2 {
		t.Fatalf("ListPublicationRecordsArtifactFree with >4KB incomplete tail = (%d records, %v), want 2", len(listedLong), err)
	}
	rec3Input := makeSamplePublicationRecord(wsHash, "pval_aaaabbbbcccc", "7890ab", t0.Add(10*time.Minute))
	rec3Input.CommitSHA = "6666666666666666666666666666666666666666"
	saved3, err := store.SavePublicationRecord(rec3Input)
	if err != nil {
		t.Fatalf("SavePublicationRecord #3 after >4KB incomplete tail: %v", err)
	}
	if listed3, err := store.ListPublicationRecordsArtifactFree(wsHash); err != nil || len(listed3) != 3 || !reflect.DeepEqual(listed3[2], saved3) {
		t.Fatalf("ListPublicationRecordsArtifactFree after >4KB tail repair = (%d records, %v), want 3 with saved3 last", len(listed3), err)
	}

	// (e) Interrupted first-record write (no '\n' in file at all) leaves reads clean/absent and
	// allows a retry to write Record 1 cleanly.
	wsFirst := testPublicationWSHash("f005-first-write")
	firstPath, err := store.PublicationRecordPath(wsFirst)
	if err != nil {
		t.Fatalf("PublicationRecordPath(wsFirst): %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(firstPath), 0o700); err != nil {
		t.Fatalf("mkdir publications dir: %v", err)
	}
	const partialFirst = `{"schema_version":"pub_v1","commit_sha":"interrupted_first`
	if err := os.WriteFile(firstPath, []byte(partialFirst), 0o600); err != nil {
		t.Fatalf("write interrupted first record: %v", err)
	}
	if gotList, err := store.ListPublicationRecordsArtifactFree(wsFirst); err != nil || gotList != nil {
		t.Fatalf("ListPublicationRecordsArtifactFree(interrupted first) = (%v, %v), want (nil, nil)", gotList, err)
	}
	if gotLoad, err := store.LoadPublicationRecordArtifactFree(wsFirst); !errors.Is(err, os.ErrNotExist) || gotLoad != nil {
		t.Fatalf("LoadPublicationRecordArtifactFree(interrupted first) = (%v, %v), want (nil, os.ErrNotExist)", gotLoad, err)
	}
	savedFirst, err := store.SavePublicationRecord(makeSamplePublicationRecord(wsFirst, "pval_111122223333", "fedcba", t0))
	if err != nil {
		t.Fatalf("SavePublicationRecord retry after interrupted first write: %v", err)
	}
	firstRepairedRaw, err := os.ReadFile(firstPath)
	if err != nil {
		t.Fatalf("read repaired first-write file: %v", err)
	}
	if bytes.Contains(firstRepairedRaw, []byte(partialFirst)) || !bytes.HasSuffix(firstRepairedRaw, []byte{'\n'}) {
		t.Fatalf("repaired first-write file still dirty:\n%s", string(firstRepairedRaw))
	}
	if gotList, err := store.ListPublicationRecordsArtifactFree(wsFirst); err != nil || len(gotList) != 1 || !reflect.DeepEqual(gotList[0], savedFirst) {
		t.Fatalf("ListPublicationRecordsArtifactFree after first-write retry = (%+v, %v), want [savedFirst]", gotList, err)
	}
	if gotLoad, err := store.LoadPublicationRecordArtifactFree(wsFirst); err != nil || !reflect.DeepEqual(gotLoad, savedFirst) {
		t.Fatalf("LoadPublicationRecordArtifactFree after first-write retry = (%+v, %v), want savedFirst", gotLoad, err)
	}

	// Tampered or malformed '\n'-terminated complete lines MUST still fail closed (even if
	// followed by an unterminated trailing fragment).
	wsTamper := testPublicationWSHash("f005-tampered-complete")
	tamperSaved, err := store.SavePublicationRecord(makeSamplePublicationRecord(wsTamper, "pval_444455556666", "112233", t0))
	if err != nil {
		t.Fatalf("SavePublicationRecord(tamper baseline): %v", err)
	}
	tamperPath, err := store.PublicationRecordPath(wsTamper)
	if err != nil {
		t.Fatalf("PublicationRecordPath(wsTamper): %v", err)
	}
	tamperedComplete := types.ClonePublicationRecord(tamperSaved)
	tamperedComplete.CommitSHA = "9999999999999999999999999999999999999999"
	tamperedCompleteLine, err := json.Marshal(tamperedComplete)
	if err != nil {
		t.Fatalf("marshal tampered complete line: %v", err)
	}
	if err := os.WriteFile(tamperPath, append(append(tamperedCompleteLine, '\n'), []byte(partialTail)...), 0o600); err != nil {
		t.Fatalf("write tampered complete line + partial tail: %v", err)
	}
	if _, err := store.ListPublicationRecordsArtifactFree(wsTamper); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("ListPublicationRecordsArtifactFree(tampered complete line) = %v, want ErrPublicationDigestMismatch", err)
	}
	if _, err := store.LoadPublicationRecordArtifactFree(wsTamper); !errors.Is(err, ErrPublicationDigestMismatch) {
		t.Fatalf("LoadPublicationRecordArtifactFree(tampered complete line) = %v, want ErrPublicationDigestMismatch", err)
	}

	// Malformed JSON on a '\n'-terminated complete line also fails closed.
	validLine, err := json.Marshal(tamperSaved)
	if err != nil {
		t.Fatalf("marshal valid tamper baseline: %v", err)
	}
	malformedComplete := append(append(validLine, '\n'), []byte("{corrupt-complete-line\n")...)
	if err := os.WriteFile(tamperPath, malformedComplete, 0o600); err != nil {
		t.Fatalf("write malformed complete line: %v", err)
	}
	if _, err := store.ListPublicationRecordsArtifactFree(wsTamper); err == nil {
		t.Fatalf("ListPublicationRecordsArtifactFree(malformed complete line) expected error, got nil")
	}
	if _, err := store.LoadPublicationRecordArtifactFree(wsTamper); err == nil {
		t.Fatalf("LoadPublicationRecordArtifactFree(malformed complete line) expected error, got nil")
	}

	// (f) Writer rolls back partial bytes on write error or silent short write.
	wsRollback := testPublicationWSHash("f005-write-rollback")
	rbSaved1, err := store.SavePublicationRecord(makeSamplePublicationRecord(wsRollback, "pval_777788889999", "aabbcc", t0))
	if err != nil {
		t.Fatalf("SavePublicationRecord(rollback baseline): %v", err)
	}
	rbPath, err := store.PublicationRecordPath(wsRollback)
	if err != nil {
		t.Fatalf("PublicationRecordPath(wsRollback): %v", err)
	}
	rbOrigBytes, err := os.ReadFile(rbPath)
	if err != nil {
		t.Fatalf("read rollback baseline: %v", err)
	}

	rbNext := makeSamplePublicationRecord(wsRollback, "pval_999900001111", "ddeeff", t0.Add(2*time.Minute))
	rbNext.SchemaVersion = types.PublicationRecordSchemaVersion
	rbNext.PublicationID = "pub_112233445566"
	rbNext.CommitSHA = "7777777777777777777777777777777777777777"
	rbNext.RecordDigest = ComputePublicationRecordDigest(rbNext)

	// Simulated partial write returning an error.
	simErr := errors.New("simulated disk full")
	err = appendPublicationRecordLockedWithWriter(rbPath, rbNext, "publication record "+wsRollback, func(f *os.File, payload []byte) (int, error) {
		n, werr := f.Write(payload[:24])
		if werr != nil {
			return n, werr
		}
		return n, simErr
	})
	if !errors.Is(err, simErr) {
		t.Fatalf("appendPublicationRecordLockedWithWriter(write err) = %v, want wrapped %v", err, simErr)
	}
	afterErrBytes, err := os.ReadFile(rbPath)
	if err != nil {
		t.Fatalf("read after write-error rollback: %v", err)
	}
	if !bytes.Equal(afterErrBytes, rbOrigBytes) {
		t.Fatalf("write error was not rolled back cleanly:\ngot:  %q\nwant: %q", string(afterErrBytes), string(rbOrigBytes))
	}

	// Simulated silent short write (n < len(payload), err == nil).
	err = appendPublicationRecordLockedWithWriter(rbPath, rbNext, "publication record "+wsRollback, func(f *os.File, payload []byte) (int, error) {
		return f.Write(payload[:24])
	})
	if err == nil || !strings.Contains(err.Error(), "short append") {
		t.Fatalf("appendPublicationRecordLockedWithWriter(short write) = %v, want short append error", err)
	}
	afterShortBytes, err := os.ReadFile(rbPath)
	if err != nil {
		t.Fatalf("read after short-write rollback: %v", err)
	}
	if !bytes.Equal(afterShortBytes, rbOrigBytes) {
		t.Fatalf("short write was not rolled back cleanly:\ngot:  %q\nwant: %q", string(afterShortBytes), string(rbOrigBytes))
	}

	// Prior history remains intact and subsequent SavePublicationRecord succeeds cleanly.
	rbSaved2, err := store.SavePublicationRecord(rbNext)
	if err != nil {
		t.Fatalf("SavePublicationRecord retry after rollbacks: %v", err)
	}
	rbListed, err := store.ListPublicationRecordsArtifactFree(wsRollback)
	if err != nil || len(rbListed) != 2 || !reflect.DeepEqual(rbListed[0], rbSaved1) || !reflect.DeepEqual(rbListed[1], rbSaved2) {
		t.Fatalf("ListPublicationRecordsArtifactFree after rollback+retry = (%+v, %v), want [rbSaved1, rbSaved2]", rbListed, err)
	}
}
