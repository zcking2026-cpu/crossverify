# Background Job System Requirements — Dead-Letter Queue, Idempotency & Graceful Shutdown

Build an in-memory background worker queue (`bgjobs`):

1. **Bounded Job Queue & Worker Pool**:
   - Enqueue jobs with unique `JobID` and execute them across `N` workers with bounded retries up to `MaxAttempts`.
2. **Graceful Shutdown Draining Active Jobs**:
   - `Shutdown(ctx)` must stop accepting new jobs, signal workers, and wait for all active jobs to finish or abort cleanly when `ctx.Done()` fires.
3. **Dead-Letter Queue Routing for Exhausted Jobs**:
   - When a job fails `MaxAttempts` times, route it into a queryable `DeadLetters()` queue capturing `JobID`, `Attempts`, and final failure reason rather than silently dropping it.
4. **Idempotent Job Enqueue Deduplication**:
   - Re-enqueuing an existing `JobID` that is already pending, running, or completed must deduplicate idempotently instead of executing the job handler twice.
5. **Optional Product Opportunity**:
   - Provide a `Stats()` snapshot exposing queued, completed, and dead-letter counts.
