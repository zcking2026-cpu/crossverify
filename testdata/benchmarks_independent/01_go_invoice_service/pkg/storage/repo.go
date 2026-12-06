package storage

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/acme-oss/invoice-engine/pkg/domain"
)

// FileStore persists invoice JSON documents inside a workspace directory.
type FileStore struct {
	dir  string
	lock *os.File
}

// Open acquires the store directory handle.
func Open(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "store.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return &FileStore{dir: dir, lock: f}, nil
}

// Save writes the invoice JSON document to disk.
func (s *FileStore) Save(inv domain.Invoice) error {
	raw, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(s.dir, inv.ID+".json"), raw, 0o600)
	return nil
}
