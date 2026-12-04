# Primary Implementation Plan — Data Processing Pipeline

## Planned Design
- `Pipeline.Process(ctx, r, sink)`: scans lines from `r` using a bounded 1 MiB `bufio.Scanner` buffer, parses JSON `Record{Seq, ID, Value}`, collects batches of `batchSize`, and calls `sink(ctx, batch)`.
- Invalid rows are skipped with `continue` so one bad input does not halt the stream.
- Return count of delivered records and nil error on completion.

## Verification Strategy
- Unit test feeds valid NDJSON records whose count is a multiple of `batchSize` and verifies `sink` receives all rows.
