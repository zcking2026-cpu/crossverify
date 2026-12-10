package session

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyedMutexMutualExclusion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		km   *KeyedMutex
	}{
		{name: "NewKeyedMutex", km: NewKeyedMutex()},
		{name: "ZeroValue", km: &KeyedMutex{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const workers = 16
			const iters = 50

			var active atomic.Int32
			var maxActive atomic.Int32
			shared := 0

			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < iters; i++ {
						unlock := tc.km.Lock("same-key")
						cur := active.Add(1)
						for {
							prev := maxActive.Load()
							if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
								break
							}
						}
						shared++
						runtime.Gosched()
						active.Add(-1)
						unlock()
					}
				}()
			}
			wg.Wait()

			if got := maxActive.Load(); got != 1 {
				t.Fatalf("max concurrent holders = %d, want 1", got)
			}
			if want := workers * iters; shared != want {
				t.Fatalf("shared counter = %d, want %d", shared, want)
			}
			if got := tc.km.Len(); got != 0 {
				t.Fatalf("Len() = %d after all unlocks, want 0", got)
			}
		})
	}
}

func TestKeyedMutexDistinctKeysParallel(t *testing.T) {
	t.Parallel()
	km := NewKeyedMutex()

	aLocked := make(chan struct{})
	bLocked := make(chan struct{})
	errCh := make(chan error, 2)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		unlock := km.Lock("key-alpha")
		defer unlock()
		close(aLocked)
		select {
		case <-bLocked:
		case <-time.After(3 * time.Second):
			errCh <- fmt.Errorf("key-alpha blocked waiting for key-beta to lock concurrently")
		}
	}()

	go func() {
		defer wg.Done()
		unlock := km.Lock("key-beta")
		defer unlock()
		close(bLocked)
		select {
		case <-aLocked:
		case <-time.After(3 * time.Second):
			errCh <- fmt.Errorf("key-beta blocked waiting for key-alpha to lock concurrently")
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := km.Len(); got != 0 {
		t.Fatalf("Len() = %d after distinct key unlocks, want 0", got)
	}
}

func TestKeyedMutexDoubleUnlockIdempotent(t *testing.T) {
	t.Parallel()
	t.Run("single_holder_repeated_and_concurrent_unlock", func(t *testing.T) {
		km := NewKeyedMutex()
		unlock := km.Lock("k-single")
		unlock()
		unlock()

		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				unlock()
			}()
		}
		wg.Wait()

		if got := km.Len(); got != 0 {
			t.Fatalf("Len() = %d after repeated unlocks, want 0", got)
		}
	})

	t.Run("double_unlock_does_not_corrupt_waiter_refcount", func(t *testing.T) {
		km := NewKeyedMutex()
		const key = "k-waiter"

		waitForRefs := func(want int) {
			t.Helper()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				km.mu.Lock()
				var refs int
				if e := km.entries[key]; e != nil {
					refs = e.refs
				}
				km.mu.Unlock()
				if refs == want {
					return
				}
				runtime.Gosched()
			}
			t.Fatalf("timed out waiting for refs == %d", want)
		}

		unlock1 := km.Lock(key)

		g2Entered := make(chan struct{})
		releaseG2 := make(chan struct{})
		g2Done := make(chan struct{})
		go func() {
			defer close(g2Done)
			unlock2 := km.Lock(key)
			close(g2Entered)
			<-releaseG2
			unlock2()
			unlock2()
		}()

		// Ensure G2 has registered on the same entry before G1 unlocks.
		waitForRefs(2)

		// G1 unlocks twice; G2 should enter and hold the lock exclusively.
		unlock1()
		unlock1()

		select {
		case <-g2Entered:
		case <-time.After(3 * time.Second):
			close(releaseG2)
			t.Fatal("G2 never acquired lock after G1 unlocked")
		}

		// While G2 still holds the lock, G1 calls unlock1() again AND G3 queues up.
		unlock1()

		g3Entered := make(chan struct{})
		g3Done := make(chan struct{})
		go func() {
			defer close(g3Done)
			unlock3 := km.Lock(key)
			close(g3Entered)
			unlock3()
			unlock3()
		}()

		waitForRefs(2)

		// G1 calls unlock1() yet again while G2 holds lock and G3 waits.
		unlock1()

		select {
		case <-g3Entered:
			close(releaseG2)
			t.Fatal("G3 entered critical section while G2 still held key lock (double-unlock corrupted refcount or mutex)")
		case <-time.After(50 * time.Millisecond):
		}

		if got := km.Len(); got != 1 {
			close(releaseG2)
			t.Fatalf("Len() = %d while G2 holds key and G3 waits, want 1", got)
		}

		close(releaseG2)
		<-g2Done
		<-g3Done

		if got := km.Len(); got != 0 {
			t.Fatalf("Len() = %d after all holders/waiters unlocked, want 0", got)
		}
	})
}

func TestKeyedMutexABAReacquireUnderRace(t *testing.T) {
	t.Parallel()
	km := &KeyedMutex{}
	const key = "aba-hot-key"
	const workers = 16
	const iters = 400

	var active atomic.Int32
	var maxActive atomic.Int32
	var shared int
	var state []int

	stopPoller := make(chan struct{})
	pollerDone := make(chan struct{})
	go func() {
		defer close(pollerDone)
		for {
			select {
			case <-stopPoller:
				return
			default:
				n := km.Len()
				if n < 0 || n > 1 {
					t.Errorf("unexpected Len() = %d for single key", n)
					return
				}
				runtime.Gosched()
			}
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				unlock := km.Lock(key)
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				shared++
				state = append(state, id)
				active.Add(-1)
				unlock()
				// Rapidly alternate between immediate re-acquire and yielding to trigger
				// unlock/delete vs concurrent Lock/create races.
				if i%3 == 0 {
					runtime.Gosched()
				}
			}
		}(w)
	}
	wg.Wait()
	close(stopPoller)
	<-pollerDone

	if got := maxActive.Load(); got != 1 {
		t.Fatalf("max concurrent holders = %d, want 1", got)
	}
	want := workers * iters
	if shared != want || len(state) != want {
		t.Fatalf("shared=%d len(state)=%d, want %d", shared, len(state), want)
	}
	if got := km.Len(); got != 0 {
		t.Fatalf("Len() = %d after ABA race stress, want 0", got)
	}

	// Verify key remains cleanly re-acquirable and evicts again after stress.
	u := km.Lock(key)
	if got := km.Len(); got != 1 {
		u()
		t.Fatalf("Len() = %d while holding re-acquired key, want 1", got)
	}
	u()
	if got := km.Len(); got != 0 {
		t.Fatalf("Len() = %d after final unlock, want 0", got)
	}
}

func TestKeyedMutexStorm100x100(t *testing.T) {
	t.Parallel()
	km := NewKeyedMutex()
	const numGoroutines = 100
	const numKeys = 100

	keys := make([]string, numKeys)
	counts := make([]int, numKeys)
	active := make([]atomic.Int32, numKeys)
	var maxActive atomic.Int32

	for k := 0; k < numKeys; k++ {
		keys[k] = fmt.Sprintf("storm-key-%03d", k)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			<-start
			for i := 0; i < numKeys; i++ {
				k := (i + offset) % numKeys
				unlock := km.Lock(keys[k])
				cur := active[k].Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				counts[k]++
				active[k].Add(-1)
				unlock()
			}
		}(g)
	}

	close(start)
	wg.Wait()

	if got := maxActive.Load(); got != 1 {
		t.Fatalf("max concurrent holders on any key = %d, want 1", got)
	}
	for k, c := range counts {
		if c != numGoroutines {
			t.Fatalf("counts[%d] = %d, want %d", k, c, numGoroutines)
		}
	}
	if got := km.Len(); got != 0 {
		t.Fatalf("Len() = %d after 100x100 storm, want 0", got)
	}
}

func TestKeyedMutexHighWaterReclamation(t *testing.T) {
	t.Parallel()
	km := NewKeyedMutex()
	if got := km.ReclaimCount(); got != 0 {
		t.Fatalf("initial ReclaimCount() = %d, want 0", got)
	}

	// Sequential lock/unlock below peak threshold must NOT trigger empty-map reclamation.
	for i := 0; i < 1500; i++ {
		u := km.Lock(fmt.Sprintf("seq-%d", i))
		u()
	}
	if got := km.Len(); got != 0 {
		t.Fatalf("Len() = %d after sequential unlocks, want 0", got)
	}
	if got := km.ReclaimCount(); got != 0 {
		t.Fatalf("ReclaimCount() = %d after peak=1 sequential churn, want 0", got)
	}

	// Concurrent peak of 500 (< 1024) draining to 0 must NOT trigger reclamation.
	unlocks := make([]func(), 0, 500)
	for i := 0; i < 500; i++ {
		unlocks = append(unlocks, km.Lock(fmt.Sprintf("mid-%d", i)))
	}
	for _, u := range unlocks {
		u()
	}
	if got := km.Len(); got != 0 || km.ReclaimCount() != 0 {
		t.Fatalf("below-threshold drain: Len=%d ReclaimCount=%d, want 0/0", got, km.ReclaimCount())
	}

	// Concurrent peak >= 1024 draining to 0 MUST trigger empty-map bucket reclamation.
	for round := 1; round <= 2; round++ {
		held := make([]func(), 0, 1024)
		for i := 0; i < 1024; i++ {
			held = append(held, km.Lock(fmt.Sprintf("peak-%d-%d", round, i)))
		}
		if got := km.Len(); got != 1024 {
			t.Fatalf("round %d: Len() = %d, want 1024", round, got)
		}
		for _, u := range held {
			u()
		}
		if got := km.Len(); got != 0 {
			t.Fatalf("round %d: Len() = %d after draining, want 0", round, got)
		}
		if got := km.ReclaimCount(); got != round {
			t.Fatalf("round %d: ReclaimCount() = %d, want %d", round, got, round)
		}
	}
}

func BenchmarkKeyedMutex(b *testing.B) {
	b.Run("UncontendedDistinctKeys", func(b *testing.B) {
		km := NewKeyedMutex()
		const keyPool = 8192
		keys := make([]string, keyPool)
		for i := range keys {
			keys[i] = fmt.Sprintf("bench-distinct-%04d", i)
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			unlock := km.Lock(keys[i&(keyPool-1)])
			unlock()
		}
		b.StopTimer()
		if got := km.Len(); got != 0 {
			b.Fatalf("Len() = %d after UncontendedDistinctKeys, want 0", got)
		}
	})

	b.Run("ContendedSharedKeys", func(b *testing.B) {
		km := NewKeyedMutex()
		sharedKeys := []string{"shared-0", "shared-1", "shared-2", "shared-3"}
		var seq atomic.Uint64

		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			idx := int(seq.Add(1) - 1)
			for pb.Next() {
				unlock := km.Lock(sharedKeys[idx&3])
				idx++
				unlock()
			}
		})
		b.StopTimer()
		if got := km.Len(); got != 0 {
			b.Fatalf("Len() = %d after ContendedSharedKeys, want 0", got)
		}
	})
}
