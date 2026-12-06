# Invoice Engine Service Requirements

1. Customers can create invoices with currency-validated line items via `POST /api/invoices`.
2. Operators can issue full or partial refunds via `POST /api/invoices/refund` with proration rules.
3. Invoice state changes are persisted atomically to disk storage and recorded in an append-only audit log.
4. Operators can manage the service through the `invoiced` CLI (`--help`, `--port`).
5. Domain business rules must remain decoupled from HTTP transport concerns.
