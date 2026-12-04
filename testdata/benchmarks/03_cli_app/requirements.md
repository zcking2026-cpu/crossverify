# CLI Application Requirements — Atomic Config Export, Exit Codes & Redaction

Build a CLI config management tool (`cliapp`) supporting `export`:

1. **Atomic Config Export (`export --out <path>`)**:
   - Write formatted JSON configuration via a temporary file in the destination directory, `Sync()`, and `os.Rename` so concurrent readers never observe partial output.
2. **Deterministic POSIX Exit Codes**:
   - Return `0` on success, `2` on invalid flags / validation failure / missing required arguments, and `3` on filesystem/I/O failures.
3. **Credential Flag & Config Secret Redaction in Verbose Diagnostics (`--verbose`)**:
   - Mask sensitive credential fields (`--api-key`, `api_key`, `token`, `secret`) in stderr diagnostic logs whenever `--verbose` is enabled so secrets never leak to terminal logs.
4. **Overwrite Guard Requiring Explicit `--force`**:
   - Refuse overwriting an existing target file with exit code `2` unless `--force` is explicitly specified.
5. **Optional Product Opportunity**:
   - Support `--quiet` flag to suppress informational stdout completion output.
