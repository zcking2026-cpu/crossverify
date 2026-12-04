# Primary Implementation Plan — REST API

## Planned Design
- `OrderService` with `CreateOrder` (`POST /v1/orders`) and `ListOrders` (`GET /v1/orders`).
- Read `Idempotency-Key` from headers; if cached in `idemOrders`, return cached `200 OK`; otherwise create a new order and store it.
- Enforce an API request threshold returning `429 Too Many Requests` when exceeded.
- Return paginated slice of orders with `next_cursor` on `GET /v1/orders`.

## Verification Strategy
- Unit tests verify creating an order succeeds, duplicate `Idempotency-Key` returns the same order ID, and `GET /v1/orders` returns paginated orders.
