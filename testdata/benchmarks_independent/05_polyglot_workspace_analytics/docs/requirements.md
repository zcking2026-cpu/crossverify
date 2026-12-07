# Polyglot Workspace Analytics Requirements

- Sanitize incoming event identifiers in TypeScript gateway `services/gateway/src/utils/sanitize.ts`.
- Enforce backpressure queue limits in `services/gateway/src/services/ingest.ts` and implement backlog flushing.
- Never silently swallow telemetry sink delivery errors or malformed ETL rows.
- Support late-arriving event watermark windows in `services/analytics/etl/aggregator.py`.
- Support Parquet batch export in `services/analytics/etl/exporter.py`.
