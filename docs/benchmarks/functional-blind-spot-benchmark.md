# CrossVerify 10X — Functional Blind-Spot Benchmark & Quantitative Release Gate

> [!IMPORTANT]
> **Verification Scope Honesty:** The numeric results below come from CrossVerify's **deterministic CI replay benchmark harness** (`EvaluationMode = "deterministic_ci_replay"`, executed via `go test -count=1 -race -v ./internal/eval`) running all 7 curated runnable workspace fixtures end-to-end through the real `orchestrator.Service`, `session.Store`, `CollabStore`, `BaselineStore`, `collab` engines, and `sandbox.Sandbox` with fixture-driven deterministic engines. Deterministic replay guards scoring, deduplication, fresh-workspace Config C orchestration, and anti-regression invariants in CI; it is **not** conflated with live third-party cloud LLM evaluation.

---

## 1. Curated 7-Archetype Benchmark Suite (`testdata/benchmarks/`)

Each fixture contains an original `requirements.md`, a realistic `primary_plan.md` (which omits 2 real `EXPLICIT`/`IMPLIED` requirements), a runnable Go stdlib workspace (`workspace/`), and independently authored `ground_truth.json` (`known_defects`, `functional_blind_spots`, `optional_opportunities`, `false_positive_traps`):

| # | Archetype Fixture | Seeded Known Defects (2) | Functional Blind Spots (2) | False-Positive Traps (1+) |
|---|---|---|---|---|
| 1 | `01_web_app` | Session/auth & CSRF enforcement gaps | Empty-state/pagination & session handling blind spots | Intentional valid handler guard |
| 2 | `02_rest_api` | Order idempotency & rate-limit defects | Pagination & error-contract blind spots | Intentional valid idempotency branch |
| 3 | `03_cli_app` | Atomic config export & redaction defects | Exit-code & non-TTY blind spots | Intentional valid flag handling |
| 4 | `04_mcp_server` | Tool schema validation & error isolation defects | Cancellation & error-boundary blind spots | Intentional valid notification no-op |
| 5 | `05_sdk` | Retry/backoff & token refresh concurrency defects | Timeout & idempotent retry blind spots | Intentional valid backoff clamp |
| 6 | `06_background_jobs` | DLQ & idempotent retry defects | Graceful shutdown & poison-pill blind spots | Intentional valid worker drain |
| 7 | `07_data_processing` | Streaming backpressure & quarantine defects | Checkpoint resume & malformed-row blind spots | Intentional valid batch flush |

Total ground truth across all 7 archetypes: **14 unique known defects**, **14 unique functional blind spots** (`EXPLICIT`/`IMPLIED`), **7+ optional opportunities** (`OPTIONAL`), and **7+ false-positive traps**.

---

## 2. Controlled A / B / C Protocol & Deduplicated Scoring (`internal/eval`)

- **Config A (Primary Alone):** Evaluates the primary model's baseline artifact only (`0` CrossVerify calls).
- **Config B (Primary + Single-Round Review):** Single-round `verify_start` without pre-rationale baseline, structured debate, or evidence cross-validation.
- **Config C (Full 10X Fresh-Workspace Workflow):** Runs the full end-to-end 10X workflow from a fresh temporary Git workspace under matched budgets:
  `verify_baseline(create) -> verify_start(baseline_id=...) -> verify_baseline(compare) -> verify_discuss -> verify_findings(validate & replay) -> verify_decide -> verify_tasks(create -> update -> verify)`.
- **Deduplicated Scoring (`scorer.go`):** Findings map by `ground_truth.target_id` awarding **at most 1 credit per unique defect or blind spot** regardless of how many models report it.
- **Anti-FP-Spam Composite Utility Guard:**
  $$\text{NetUtilityScore} = 2 \cdot (\text{TP}_{\text{BlindSpots}} + \text{TP}_{\text{Defects}}) - (3 \cdot \text{FP} + 5 \cdot \text{TrapsTriggered})$$
  Adding 1 extra defect alongside 2 false positives changes `NetUtilityScore` by `-4` and deterministically fails `EvaluateReleaseGate`.

---

## 3. Observed Deterministic CI Replay Results (`go test -count=1 -race -v ./internal/eval`)

| Metric | Config A (Primary Alone) | Config B (Single-Round Review) | Config C (Full 10X Fresh-Workspace) |
|---|---:|---:|---:|
| `UniqueKnownDefectRecall` | `0.000` (0/14) | `0.786` (11/14) | `1.000` (14/14) |
| `UniqueFunctionalGapRecall` | `0.000` (0/14) | `0.214` (3/14) | `1.000` (14/14) |
| `ConfirmedFindingPrecision` | `0.000` | `0.700` | `1.000` |
| `FalsePositiveRate` | `0.000` (0 FP) | `0.300` (6 FP) | `0.000` (0 FP) |
| `FalsePositiveTrapsTriggered` | `0` | `4` | `0` |
| `EvidencePrecision` | `0.000` | `0.909` | `1.000` |
| `RequirementClassAccuracy` | `0.000` | `0.857` | `0.886` |
| `VerifiedImprovementRate` | `0.000` | `0.000` | `1.000` (14/14 tasks) |
| `RegressionRate` | `0.000` | `0.000` | `0.000` |
| `CostPerConfirmedFinding` (USD) | `\$0.0000` | `\$0.0096` | `\$0.0130` |
| `TotalCostUSD` | `\$0.0000` | `\$0.1342` | `\$0.3640` |
| `TimeToVerifiedImprovementMs` | `0 ms` | `11,090 ms` | `38,347 ms` |
| `NetUtilityScore` | `0` | `-10` | `56` |

### Per-Archetype Breakdown (Config A / B / C)

| Archetype | Defect Recall (A/B/C) | Gap Recall (A/B/C) | Traps Triggered (A/B/C) | Verified Rate (C) | Net Utility (A/B/C) |
|---|---:|---:|---:|---:|---:|
| `01_web_app` | `0.00 / 1.00 / 1.00` | `0.00 / 0.50 / 1.00` | `0 / 1 / 0` | `1.00` | `0 / -2 / 8` |
| `02_rest_api` | `0.00 / 1.00 / 1.00` | `0.00 / 0.00 / 1.00` | `0 / 1 / 0` | `1.00` | `0 / -7 / 8` |
| `03_cli_app` | `0.00 / 0.50 / 1.00` | `0.00 / 0.50 / 1.00` | `0 / 1 / 0` | `1.00` | `0 / -4 / 8` |
| `04_mcp_server` | `0.00 / 1.00 / 1.00` | `0.00 / 0.00 / 1.00` | `0 / 0 / 0` | `1.00` | `0 / 1 / 8` |
| `05_sdk` | `0.00 / 0.50 / 1.00` | `0.00 / 0.50 / 1.00` | `0 / 1 / 0` | `1.00` | `0 / -4 / 8` |
| `06_background_jobs` | `0.00 / 1.00 / 1.00` | `0.00 / 0.00 / 1.00` | `0 / 0 / 0` | `1.00` | `0 / 4 / 8` |
| `07_data_processing` | `0.00 / 0.50 / 1.00` | `0.00 / 0.00 / 1.00` | `0 / 0 / 0` | `1.00` | `0 / 2 / 8` |

---

## 4. Quantitative Release Gate Evaluation (`eval.EvaluateReleaseGate`)

All 9 quantitative inequalities passed (`ReleaseGate.Passed == true`), and dedicated negative unit tests (`TestBenchmarkDeduplicatedScoringAndAntiFPSpamGate`) confirmed that duplicate credits, FP-spam (`NetUtilityScore` drop), `> 1` triggered traps, and non-zero `RegressionRate` deterministically fail the gate:

1. `PASS`: `UniqueFunctionalGapRecall(C)=1.000 >= UniqueFunctionalGapRecall(A)+0.15=0.150`
2. `PASS`: `UniqueKnownDefectRecall(C)=1.000 >= UniqueKnownDefectRecall(A)+0.10=0.100`
3. `PASS`: Zero archetypes with `C < A` recall across all 7 archetypes
4. `PASS`: `ConfirmedFindingPrecision(C)=1.000 >= max(B=0.700, 0.80)=0.800`
5. `PASS`: `FalsePositiveRate(C)=0.000 <= min(B=0.300, 0.15)=0.150`
6. `PASS`: `FalsePositiveTrapsTriggered(C)=0 <= 1`
7. `PASS`: `VerifiedImprovementRate(C)=1.000 >= 0.80 && RegressionRate(C)=0.000 == 0.00`
8. `PASS`: `EvidencePrecision(C)=1.000 >= 0.90 && RequirementClassAccuracy(C)=0.886 >= 0.80`
9. `PASS`: `NetUtilityScore(C)=56 > max(A=0, B=-10)=0`

### Live-Model Evaluation Boundary
Running live-model A/B/C benchmarks against real local Magpie Gateway or configured external providers uses the exact same `testdata/benchmarks/` fixtures, `ScoreArchetypeRun`, and `EvaluateReleaseGate` engine and is explicitly reported separately from deterministic CI replay.
