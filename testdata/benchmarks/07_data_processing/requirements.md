# Data Processing Pipeline Requirements — Streaming Backpressure, Quarantine & Checkpoint Resume

Build a streaming NDJSON record processing pipeline (`pipeline`):

1. **Streaming Bounded-Memory Processing & EOF Flush**:
   - Stream records line-by-line via `bufio.Scanner` (bounded per-line buffer cap) and batch into a downstream sink without loading the entire dataset into memory.
   - Always flush the final partial batch when reaching EOF so trailing records are never lost.
2. **Bounded Worker / Queue Backpressure**:
   - Process batches with bounded concurrency/queue capacity instead of spawning unbounded goroutines per row.
3. **Malformed-Row Quarantine Sink**:
   - Route malformed JSON rows or records with missing `ID` / negative `Value` into a structured `Quarantined` slice recording line number, raw row, and error reason rather than silently dropping them.
4. **Checkpoint Offset Persistence & Resume**:
   - Persist last committed sequence/row offset via `CheckpointStore` and skip already-committed rows when resuming after interruption.
5. **Optional Product Opportunity**:
   - Return structured `PipelineStats` counts (`ProcessedRows`, `QuarantinedRows`, `SkippedRows`).
