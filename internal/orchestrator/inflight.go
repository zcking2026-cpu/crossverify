package orchestrator

import (
	"fmt"
	"strings"
	"sync"

	"crossverify/internal/session"
)

type inFlightEntry[Resp any] struct {
	fingerprint string
	done        chan struct{}
	resp        Resp
	err         error
}

type inFlightTracker[Resp any] struct {
	mu      sync.Mutex
	entries map[string]*inFlightEntry[Resp]
}

func newInFlightTracker[Resp any]() *inFlightTracker[Resp] {
	return &inFlightTracker[Resp]{
		entries: map[string]*inFlightEntry[Resp]{},
	}
}

func (t *inFlightTracker[Resp]) acquire(scopeKey, fingerprint string) (*inFlightEntry[Resp], bool, error) {
	if scopeKey == "" {
		return nil, true, nil
	}
	t.mu.Lock()
	if cur, exists := t.entries[scopeKey]; exists {
		if cur.fingerprint != fingerprint {
			t.mu.Unlock()
			displayKey := scopeKey
			if idx := strings.LastIndexByte(displayKey, '\x00'); idx >= 0 {
				displayKey = displayKey[idx+1:]
			}
			return nil, false, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q already in flight with different parameters", session.ErrIdempotencyConflict, displayKey)
		}
		t.mu.Unlock()
		return cur, false, nil
	}
	entry := &inFlightEntry[Resp]{
		fingerprint: fingerprint,
		done:        make(chan struct{}),
	}
	if t.entries == nil {
		t.entries = map[string]*inFlightEntry[Resp]{}
	}
	t.entries[scopeKey] = entry
	t.mu.Unlock()
	return entry, true, nil
}

func (t *inFlightTracker[Resp]) release(scopeKey string, entry *inFlightEntry[Resp], resp Resp, err error) {
	if scopeKey == "" || entry == nil {
		return
	}
	entry.resp = resp
	entry.err = err
	t.mu.Lock()
	if t.entries[scopeKey] == entry {
		delete(t.entries, scopeKey)
	}
	t.mu.Unlock()
	close(entry.done)
}
