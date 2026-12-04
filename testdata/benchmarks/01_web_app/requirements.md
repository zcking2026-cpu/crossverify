# Web Application Requirements — Session Auth, CSRF & Item Listing

Build an HTTP JSON web application service (`webapp`) managing user sessions and user-owned items:

1. **Login & Session Cookie Issuance (`POST /api/login`)**:
   - Authenticate credentials and issue a signed/random session cookie (`session_id`) plus CSRF token (`csrf_token`).
   - Session cookies must be hardened against XSS and cross-site leakage (`HttpOnly`, `SameSite=Lax`, and TLS-configurable `Secure` flag).
2. **CSRF-Protected Item Creation (`POST /api/items`)**:
   - Require both a valid session cookie and a matching `X-CSRF-Token` request header on all state-changing mutations.
   - Missing or mismatched CSRF headers must fail closed with `403 Forbidden`.
3. **Session Logout & Token Revocation (`POST /api/logout`)**:
   - Provide an explicit logout endpoint that immediately revokes the server-side session token and clears the client cookie so replaying a previously captured cookie returns `401 Unauthorized`.
4. **Paginated Item Listing & Empty-State Contract (`GET /api/items`)**:
   - Support bounded `page` and `limit` query parameters with safe clamping, returning a structured envelope `{ "items": [...], "total": N, "empty": bool }` where empty collections serialize as `[]` rather than `null`.
5. **Optional Product Opportunity**:
   - Echo an `X-Request-ID` correlation tracing header on responses for observability.
