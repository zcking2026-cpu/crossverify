# Client SDK Requirements — Retry/Backoff, Timeout & Thread-Safe Token Refresh

Build a thread-safe HTTP client SDK (`sdk`) with automatic bearer authentication and transient retry handling:

1. **Per-Request Timeout & Context Cancellation**:
   - Enforce a default per-request timeout on HTTP requests and abort retry backoff delays immediately when `ctx.Done()` is cancelled.
2. **Exponential Backoff Retry for Transient Errors**:
   - Retry transient HTTP `5xx`/`429` responses and transport failures up to `MaxRetries`.
3. **Method Idempotency & Permanent 4xx Exclusion**:
   - Never retry permanent `4xx` client errors (`400`, `403`, `404`) and never retry non-idempotent `POST`/`PATCH` mutations unless an explicit `Idempotency-Key` header is supplied.
4. **Thread-Safe Single-Flight OAuth Token Refresh**:
   - Coalesce concurrent token expiration / `401` refreshes under a lock/singleflight guard so only one `RefreshFn` call executes across parallel callers.
5. **Optional Product Opportunity**:
   - Allow callers to customize the SDK `User-Agent` header suffix via `ClientConfig`.
