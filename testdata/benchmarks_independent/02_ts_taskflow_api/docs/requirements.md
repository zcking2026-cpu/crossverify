# Taskflow API Requirements

1. Clients can create workflow tasks and transition their status via REST endpoints.
2. Concurrent transitions must enforce optimistic version checks to prevent lost updates.
3. Operators can cancel a batch of queued tasks atomically via `/api/tasks/batch-cancel`.
4. Webhook delivery failures must be surfaced and retried rather than silently ignored.
