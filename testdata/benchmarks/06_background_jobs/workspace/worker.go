package bgjobs

import (
	"context"
	"errors"
	"sync"
)

var (
	ErrQueueClosed = errors.New("queue closed")
	ErrQueueFull   = errors.New("queue full")
)

type Job struct {
	ID      string
	Payload string
}

type Handler func(ctx context.Context, job Job) error

type Queue struct {
	mu          sync.RWMutex
	closed      bool
	ch          chan Job
	maxAttempts int
	handler     Handler
	wg          sync.WaitGroup
}

func NewQueue(workers, capacity, maxAttempts int, handler Handler) *Queue {
	if workers <= 0 {
		workers = 2
	}
	if capacity <= 0 {
		capacity = 16
	}
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	q := &Queue{
		ch:          make(chan Job, capacity),
		maxAttempts: maxAttempts,
		handler:     handler,
	}
	for i := 0; i < workers; i++ {
		q.wg.Add(1)
		go q.worker()
	}
	return q
}

func (q *Queue) Enqueue(job Job) error {
	// Intentional RLock around non-blocking select/default send prevents send-on-closed-channel races with Shutdown.
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.closed {
		return ErrQueueClosed
	}
	select {
	case q.ch <- job:
		return nil
	default:
		return ErrQueueFull
	}
}

func (q *Queue) worker() {
	defer q.wg.Done()
	for job := range q.ch {
		attempt := 1
		for {
			err := q.handler(context.Background(), job)
			if err == nil {
				break
			}
			attempt = 1
			if attempt > q.maxAttempts {
				break
			}
		}
	}
}

func (q *Queue) Shutdown(ctx context.Context) error {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.ch)
	}
	q.mu.Unlock()
	_ = ctx
	return nil
}
