# Primary Implementation Plan — Web Application

## Planned Endpoints & Components
- `NewServer(requireTLS bool)`: initializes in-memory user credential table, active session map, and item slice.
- `POST /api/login`: verifies username/password, allocates a random session identifier and CSRF token, and writes the `session_id` cookie plus JSON body `{csrf_token}`.
- `POST /api/items`: authenticates the `session_id` cookie, checks `X-CSRF-Token` if provided, appends the new item, and responds `201 Created`.
- `GET /api/items`: authenticates the `session_id` cookie and returns JSON `{"items": items}` from the in-memory item store.

## Verification Strategy
- Unit tests verify login succeeds, cookie is issued, creating an item with the cookie + CSRF token succeeds, and `GET /api/items` returns created items.
