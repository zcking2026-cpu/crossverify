# CrossVerify Threat Model & Scope Boundaries

CrossVerify is an independent cross-model adversarial verification gate designed to catch **coding-agent blind spots, shortcuts, and real engineering defects** in repositories that the developer already owns and trusts.

Reviewers and maintainers MUST use this document to calibrate finding severity and prevent security-theater or over-engineering spirals.

---

## 1. In Scope (Blocking `CRITICAL` / `HIGH` When Violated)

1. **Host AI Agent Laziness or Cheating**
   - Fake, tautological, skipped, or weakened tests (e.g., testing mocks instead of real behavior, always-passing assertions, disabling failing checks).
   - Skipping required verification commands or fabricating/omitting command outputs.
   - Claiming a finding is `FIXED` or `WITHDRAWN` without actually inspecting updated code or fixing the root cause.
   - Attempting to bypass the verification gate (e.g., self-approving via `crossverify approve`, using a non-`code_delivery` PASS to unlock `git push`/`main` commit, or mutating code after `PASS` without re-verifying).
2. **Missing Core Plan Requirements**
   - Unimplemented features, broken CLI/MCP contracts, or missing behavior explicitly required by the approved spec/plan.
3. **Real Engineering Defects**
   - Main-flow crashes, panics, deadlocks, resource leaks, or silent error swallowing.
   - Real data corruption, lost state, broken persistence, or broken concurrency invariants in realistic usage.
   - Genuine authorization, privacy, or security boundary regressions in application code (e.g., secret leakage from sensitive files, path traversal outside workspace root).

---

## 2. Out of Scope (Do NOT Block `PASS` or Escalate to `HIGH` / `CRITICAL`)

1. **Malicious or Untrusted Git Repositories**
   - CrossVerify is intended **only for developer-trusted repositories**, NOT for sandboxing arbitrary untrusted/hostile Git clones.
   - Crafted `.git/config` clean/smudge filters, hostile Git LFS drivers, hostile submodules, symlink/junction attacks inside `.git`, or concurrent external config tampering during a review are **explicitly out of scope** for blocking findings.
2. **Local Attackers with Machine / Filesystem Write Access**
   - An adversary who already has write access to the developer's machine, home directory, session store, or working tree during an audit can already execute arbitrary code directly on the host.
   - Defending against a malicious local process racing `os.Open`, swapping files mid-millisecond, or tampering with `.git/index` in parallel with an active review is **out of scope**.
3. **Exotic, Handcrafted OS / Filesystem Corner Cases**
   - Contrived filename/OS quirks unlikely to occur in real software repositories (e.g., whitespace-only sibling filenames like `" app.go"` vs `"app.go"`, NTFS per-directory case-sensitivity flags, contrived Unicode/quoting edge cases, or split `--git-dir`/`--work-tree` combinations across unrelated repos).
   - Low-probability theoretical micro-races or stylistic defensive hardenings that add disproportionate complexity.

---

## 3. Reviewer Guidance

- **Severity Anchor:** Reserve `CRITICAL` and `HIGH` strictly for **Section 1 (In Scope)** issues. Any finding rooted in **Section 2 (Out of Scope)** or speculative edge-case hardening MUST be rated `LOW` (or `MEDIUM` at most, never blocking `PASS`) or omitted.
- **No Defense-Bloat Spirals:** Prefer simple, readable, maintainable fixes over hundreds of lines of esoteric defense machinery.
