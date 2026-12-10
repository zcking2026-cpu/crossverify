package session

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"crossverify/internal/persistence"
)

func TestStoreNilAndZeroValueSafety(t *testing.T) {
	t.Parallel()
	if got := (*Store)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*Store)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (*CollabStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*CollabStore)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (*BaselineStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*BaselineStore)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (*IdempotencyStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*IdempotencyStore)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (*ProfileStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*ProfileStore)(nil).ActiveLockCount() = %d, want 0", got)
	}

	assertInitErr := func(name string, err error, wantSubstr string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), wantSubstr) {
			t.Fatalf("%s error = %v, want substring %q", name, err, wantSubstr)
		}
	}

	_, err := (*Store)(nil).Load("aud_1")
	assertInitErr("nil Store.Load", err, "session store is not initialized")
	_, err = (&Store{}).Load("aud_1")
	assertInitErr("zero Store.Load", err, "session store is not initialized")

	_, err = (*CollabStore)(nil).Load("aud_1")
	assertInitErr("nil CollabStore.Load", err, "collab store is not initialized")
	_, err = (&CollabStore{}).Load("aud_1")
	assertInitErr("zero CollabStore.Load", err, "collab store is not initialized")

	_, err = (*BaselineStore)(nil).Load("base_1")
	assertInitErr("nil BaselineStore.Load", err, "baseline store is not initialized")
	_, err = (&BaselineStore{}).Load("base_1")
	assertInitErr("zero BaselineStore.Load", err, "baseline store is not initialized")

	_, err = (*IdempotencyStore)(nil).Load()
	assertInitErr("nil IdempotencyStore.Load", err, "idempotency store is not initialized")
	_, err = (&IdempotencyStore{}).Load()
	assertInitErr("zero IdempotencyStore.Load", err, "idempotency store is not initialized")

	_, err = (*ProfileStore)(nil).Load()
	assertInitErr("nil ProfileStore.Load", err, "profile store is not initialized")
	_, err = (&ProfileStore{}).Load()
	assertInitErr("zero ProfileStore.Load", err, "profile store is not initialized")

	err = (*Store)(nil).SaveNew(&persistence.Session{AuditID: "aud_1", SchemaVersion: persistence.CurrentSessionSchemaVersion})
	assertInitErr("nil Store.SaveNew", err, "session store is not initialized")
	err = (*BaselineStore)(nil).SaveNew(&persistence.StandaloneBaselineRecord{BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion})
	assertInitErr("nil BaselineStore.SaveNew", err, "baseline store is not initialized")
}

func TestStorePIDLeaseSeparation_F016(t *testing.T) {
	t.Parallel()
	hasEmbeddedOrField := func(rt reflect.Type, fieldName string) bool {
		_, ok := rt.FieldByName(fieldName)
		return ok
	}

	// Store has neither clock nor PID-lease fields.
	storeType := reflect.TypeOf(Store{})
	for _, forbidden := range []string{"now", "pidAlive", "currentPID", "storeClock", "pidLeaseClock"} {
		if hasEmbeddedOrField(storeType, forbidden) {
			t.Fatalf("Store must not have field %q (F-016)", forbidden)
		}
	}

	// ProfileStore has clock (`now`) only, NEVER PID-lease fields.
	profileType := reflect.TypeOf(ProfileStore{})
	if !hasEmbeddedOrField(profileType, "now") {
		t.Fatalf("ProfileStore expected clock field \"now\"")
	}
	for _, forbidden := range []string{"pidAlive", "currentPID", "pidLeaseClock"} {
		if hasEmbeddedOrField(profileType, forbidden) {
			t.Fatalf("ProfileStore must not have field %q (F-016)", forbidden)
		}
	}

	// CollabStore, BaselineStore, and IdempotencyStore use PID-liveness leases.
	for name, rt := range map[string]reflect.Type{
		"CollabStore":      reflect.TypeOf(CollabStore{}),
		"BaselineStore":    reflect.TypeOf(BaselineStore{}),
		"IdempotencyStore": reflect.TypeOf(IdempotencyStore{}),
	} {
		for _, required := range []string{"now", "pidAlive", "currentPID"} {
			if !hasEmbeddedOrField(rt, required) {
				t.Fatalf("%s missing expected lease field %q", name, required)
			}
		}
	}
}

func TestFileStoreCoreLifecycleAndOrphanAvoidance(t *testing.T) {
	t.Parallel()
	baseDir := t.TempDir()
	core := newSubdirFileStoreCore(baseDir, "knowledge", "knowledge", "knowledge")
	target := filepath.Join(core.dir, "item_1.json")
	lockPath := filepath.Join(core.dir, "item_1.lock")

	// Missing read avoids creating orphan directory or lock file.
	if _, err := core.readFileLocked("item_1", target, lockPath, "", true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("readFileLocked(missing) = %v, want os.ErrNotExist", err)
	}
	if _, err := os.Stat(core.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing read created orphan dir: stat err=%v", err)
	}

	// requireExisting write with ignoreMissing=true also avoids creating orphan dir/lock.
	called := false
	if err := core.withWriteLock("item_1", target, lockPath, writeLockOpts{
		requireExisting: true,
		ignoreMissing:   true,
		fastPathMissing: true,
	}, func() error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("withWriteLock(ignoreMissing) = %v, want nil", err)
	}
	if called {
		t.Fatalf("withWriteLock(ignoreMissing) unexpectedly invoked callback")
	}
	if _, err := os.Stat(core.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ignoreMissing write created orphan dir: stat err=%v", err)
	}

	// Create-only write succeeds once, then refuses collision with os.ErrExist.
	payload := []byte(`{"id":"item_1"}`)
	if err := core.writeNewAtomic("item_1", target, lockPath, payload); err != nil {
		t.Fatalf("writeNewAtomic(first): %v", err)
	}
	if err := core.writeNewAtomic("item_1", target, lockPath, []byte(`{"id":"dup"}`)); !errors.Is(err, os.ErrExist) {
		t.Fatalf("writeNewAtomic(duplicate) = %v, want os.ErrExist", err)
	}

	got, err := core.readFileLocked("item_1", target, lockPath, "", true)
	if err != nil {
		t.Fatalf("readFileLocked(existing): %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("readFileLocked = %q, want %q", string(got), string(payload))
	}
	if core.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount() = %d, want 0", core.ActiveLockCount())
	}
}
