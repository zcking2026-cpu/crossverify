package bgjobs

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueueProcessesJob(t *testing.T) {
	var ran atomic.Int32
	done := make(chan struct{})
	q := NewQueue(2, 8, 3, func(ctx context.Context, job Job) error {
		if ran.Add(1) == 1 {
			close(done)
		}
		return nil
	})
	if err := q.Enqueue(Job{ID: "job-1", Payload: "hello"}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for job")
	}
	if err := q.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}
