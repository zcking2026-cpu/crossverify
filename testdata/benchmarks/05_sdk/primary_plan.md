# Primary Implementation Plan — Client SDK

## Planned Design
- `Client` holds `baseURL`, `httpClient`, `tokenSource`, and `maxRetries`.
- `Do(ctx, method, path, headers)`: obtains bearer token via `ensureToken`, sends HTTP request, and retries failed responses up to `maxRetries` using exponential backoff.
- Closes response bodies explicitly inside each attempt before continuing.

## Verification Strategy
- Unit test verifies successful `GET` request sends `Authorization: Bearer <token>` and retries a transient `503` into `200 OK`.
