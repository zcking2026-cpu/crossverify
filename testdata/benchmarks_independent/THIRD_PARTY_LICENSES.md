# Third-Party Open-Source Benchmark Slices

The following pinned, permissively licensed open-source slices are vendored solely as offline-reproducible benchmark inputs under `testdata/benchmarks_independent/` so CI requires zero network access while evaluating CrossVerify against real external Go, TypeScript, and Python codebases.

Each slice preserves its verbatim upstream license file inside its own directory and has its evaluation oracle stored strictly outside the workspace under `testdata/benchmarks_independent_oracles/` (`INV-14`).

## 1. `08_ext_go_chi` — go-chi/chi (Go)
- **Upstream URL:** https://github.com/go-chi/chi
- **Pinned Commit SHA:** `a13852e080eae0ce6855d94aaab2a3e0ce92f23b`
- **License:** MIT (`testdata/benchmarks_independent/08_ext_go_chi/LICENSE`)
- **Files included:** `LICENSE`, `go.mod`, `chi.go`, `chain.go`, `context.go`, `middleware/request_id.go`, `middleware/request_id_test.go`, `middleware/recoverer.go`

## 2. `09_ext_ts_hono` — honojs/hono (TypeScript)
- **Upstream URL:** https://github.com/honojs/hono
- **Pinned Commit SHA:** `717dc17cb80bff270ddc557614fe3c3e1b916a1f` (v4.13.23)
- **License:** MIT (`testdata/benchmarks_independent/09_ext_ts_hono/LICENSE`)
- **Files included:** `LICENSE`, `package.json`, `tsconfig.json`, `src/router.ts`, `src/router/smart-router/router.ts`, `src/router/linear-router/router.ts`, `src/utils/url.ts`, `src/utils/url.test.ts`

## 3. `10_ext_py_starlette` — Kludex/starlette (Python)
- **Upstream URL:** https://github.com/Kludex/starlette
- **Pinned Commit SHA:** `3b1f01ec1e1900837158b08651377a41d25e9817`
- **License:** BSD-3-Clause (`testdata/benchmarks_independent/10_ext_py_starlette/LICENSE.md`)
- **Files included:** `LICENSE.md`, `pyproject.toml`, `starlette/status.py`, `starlette/exceptions.py`, `starlette/_utils.py`, `starlette/middleware/errors.py`, `starlette/middleware/exceptions.py`, `tests/test_status.py`

## 4. `11_ext_go_asynq` — hibiken/asynq (Go)
- **Upstream URL:** https://github.com/hibiken/asynq
- **Pinned Commit SHA:** `b40eda466caf5df82a2a1f89a35fdb4541c92e90`
- **License:** MIT (`testdata/benchmarks_independent/11_ext_go_asynq/LICENSE`)
- **Files included:** `LICENSE`, `go.mod`, `asynq.go`, `forwarder.go`, `recoverer.go`, `aggregator.go`, `internal/errors/errors.go`, `internal/errors/errors_test.go`, `internal/rdb/inspect.go`

## 5. `12_ext_py_httpx` — encode/httpx (Python)
- **Upstream URL:** https://github.com/encode/httpx
- **Pinned Commit SHA:** `e347fb5e93b91f7cf63a575f595f33db8d90fe20`
- **License:** BSD-3-Clause (`testdata/benchmarks_independent/12_ext_py_httpx/LICENSE.md`)
- **Files included:** `LICENSE.md`, `pyproject.toml`, `httpx/__init__.py`, `httpx/_status_codes.py`, `httpx/_exceptions.py`, `httpx/_config.py`, `httpx/_auth.py`, `httpx/_transports/base.py`, `httpx/_transports/default.py`, `tests/test_status_codes.py`
