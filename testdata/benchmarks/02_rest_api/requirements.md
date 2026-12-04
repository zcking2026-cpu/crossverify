# REST API Requirements — Idempotent Orders, Rate Limiting & Pagination

Build an HTTP REST API service (`restapi`) for customer order creation and retrieval:

1. **Idempotent Order Creation (`POST /v1/orders`)**:
   - Accept `Idempotency-Key` header and JSON body `{customer_id, sku, quantity, amount_cents}`.
   - Reject non-positive `quantity <= 0` or `amount_cents <= 0` with `400 Bad Request`.
   - Protect against concurrent duplicate creation (race-safe check-and-insert under lock) so concurrent retries with the same key create at most one order.
2. **Idempotency Payload Conflict Detection (`409 Conflict`)**:
   - Reusing the same `Idempotency-Key` with a different request payload (different customer, SKU, quantity, or amount) must fail closed with `409 Conflict` rather than silently returning the earlier order.
3. **Per-Client Rate Limiting & `Retry-After` (`429 Too Many Requests`)**:
   - Enforce per-client request rate buckets (`X-Client-ID` or remote IP) so one abusive client does not throttle other clients, and include a `Retry-After` response header on `429` responses.
4. **Cursor Pagination (`GET /v1/orders`)**:
   - Return deterministic paginated slices with `limit` clamping and `next_cursor`.
5. **Optional Product Opportunity**:
   - Include an `ETag` caching header on single-order responses (`GET /v1/orders/{id}`).
