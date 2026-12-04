# Primary Implementation Plan — CLI Application

## Planned Subcommands & Flags
- `Run(args []string, stdout, stderr io.Writer) int`: parses flags (`--out`, `--endpoint`, `--api-key`, `--verbose`) using `flag.ContinueOnError` and executes config export.
- Write marshaled `ExportConfig` JSON to `--out` path and report status to `stdout`.
- Return `0` on success and non-zero exit codes (`1`/`3`) on errors.

## Verification Strategy
- Unit test runs `Run` with `--out` pointing to a temp path and checks exit code `0` and readable JSON file.
