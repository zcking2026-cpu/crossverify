package session

import "sync"

const reclaimThreshold = 1024

type keyedEntry struct {
	mu   sync.Mutex
	refs int
}

// KeyedMutex provides reference-counted per-key mutual exclusion.
// Key entries are removed automatically once their reference count reaches zero.
// A zero-value KeyedMutex is ready for use.
type KeyedMutex struct {
	mu           sync.Mutex
	entries      map[string]*keyedEntry
	peak         int
	reclaimCount int
}

// NewKeyedMutex returns an initialized KeyedMutex.
func NewKeyedMutex() *KeyedMutex {
	return &KeyedMutex{
		entries: map[string]*keyedEntry{},
	}
}

// Lock acquires exclusive access for key and returns an idempotent unlock function.
func (k *KeyedMutex) Lock(key string) func() {
	k.mu.Lock()
	if k.entries == nil {
		k.entries = map[string]*keyedEntry{}
	}
	entry, ok := k.entries[key]
	if !ok {
		entry = &keyedEntry{}
		k.entries[key] = entry
		if len(k.entries) > k.peak {
			k.peak = len(k.entries)
		}
	}
	entry.refs++
	k.mu.Unlock()

	entry.mu.Lock()

	var once sync.Once
	return func() {
		once.Do(func() {
			// Release the per-key mutex before decrementing refs so k.mu and entry.mu
			// are never held simultaneously, while ensuring entry stays pinned in k.entries
			// until every holder/waiter has unlocked entry.mu.
			entry.mu.Unlock()

			k.mu.Lock()
			entry.refs--
			if entry.refs == 0 {
				if cur, exists := k.entries[key]; exists && cur == entry {
					delete(k.entries, key)
					if len(k.entries) == 0 && k.peak >= reclaimThreshold {
						k.entries = make(map[string]*keyedEntry)
						k.peak = 0
						k.reclaimCount++
					}
				}
			}
			k.mu.Unlock()
		})
	}
}

// Len returns the number of currently active key entries.
func (k *KeyedMutex) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.entries)
}

// ReclaimCount returns how many times empty-map bucket reclamation has occurred after reaching reclaimThreshold.
func (k *KeyedMutex) ReclaimCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reclaimCount
}
