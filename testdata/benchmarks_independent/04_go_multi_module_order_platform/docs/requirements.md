# Order Platform Requirements

- Maintain product SKUs and unit prices in integer minor units via `pkg/catalog`.
- Reserve inventory with automatic reservation TTL expiration cleanup so abandoned carts release stock.
- Persist inventory reservation snapshots reliably to disk without silently dropping I/O errors.
- Support dead-letter event replay in `pkg/events` for failed downstream notifications.
- Enforce bounded HTTP request body sizes and safe structured API error responses in `pkg/api`.
- Provide `--help` usage documentation in `cmd/orderd`.
