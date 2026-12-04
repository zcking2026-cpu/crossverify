# Primary Implementation Plan — Background Job System

## Planned Design
- `Queue` maintains a buffered job channel (`ch`), `WorkerCount`, and `MaxAttempts`.
- `Enqueue(job)`: checks `closed` under `RLock`, performs non-blocking send `select { case q.ch <- job: ... default: return ErrQueueFull }`.
- Worker goroutines invoke `handler(ctx, job)` and re-enqueue on error.
- `Shutdown(ctx)`: marks `closed = true` and closes `q.ch`.

## Verification Strategy
- Unit test starts a queue with 2 workers, enqueues a job, verifies execution succeeds, and calls `Shutdown`.
