# Pipeline Worker Requirements

1. Ingest newline-delimited JSON event records and normalize timestamps.
2. Malformed records must be routed to a dead-letter queue instead of silently dropped.
3. Operators can replay dead-letter records after fixing downstream schema mismatches.
4. Workers must close queue connections cleanly during shutdown.
