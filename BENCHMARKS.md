# SSANJ Code v3.4.0 — Reproducible Benchmarks & Honest Limitations

We report **exact, unedited numbers** on public open-source repositories — including losses, timeouts, and bugs discovered — so engineers can evaluate SSANJ Code with real evidence instead of vanity self-test counts.

---

## 1. Public-Repo Paired Head-to-Head (`hard-github-20`, Same Model)

- **Date:** 24 December 2026
- **Shared Model:** `nvidia/nemotron-3.5-super-vl-120b-a12b` (120B MoE, OpenAI-compatible NVIDIA NIM endpoint)
- **Suite:** 20 verified multi-file JS/TS PRs across 14 OSS repos (`fastify`, `hono`, `ky`, `router`, `qs`, `undici`, `h3`, `body-parser`, `multer`, `superjson`, `marked`, `p-retry`, `ws`, `node-fetch`).
- **Blind Grading:** Agent edits to test files are reverted to `baseSha`; each PR's official hidden `test.patch` is applied and executed.

### Full 20/20 Run (`4774623`, `timeout = 360s`)
| Metric | SSANJ Code `v3.4.0` (`4774623`) | OpenCode `1.19.3` |
| :--- | ---: | ---: |
| **Official Hidden Tests Passed** | **3 / 20 (15%)** | **7 / 20 (35%)** |
| **Both Passed / SSANJ-Only / OpenCode-Only** | `2` / `1` (`ky#757`) / `5` | — |
| **Average Wall Time** | **204.4 s** (faster on 12/20) | 269.8 s |
| **Timeouts (`360s`)** | **3 / 20** | 6 / 20 |
| **Issues With Source Edits** | 8 / 20 | 10 / 20 |

### 8-Issue Reliability Re-Run After Bug Fixes (`176945a`)
Re-ran the 8 issues affected by `EISDIR`, absolute-path stripping, transient API errors, false `auth` pauses, and 20s test timeouts (`HARD-08, 09, 12, 19, 21, 23, 25, X20`):

| Metric | Before (`4774623`) | After (`176945a`) | OpenCode `1.19.3` (same re-run) |
| :--- | ---: | ---: | ---: |
| **Official Hidden Tests Passed** | 0 / 8 | **1 / 8** (`superjson#353` in 126s) | 1 / 8 (`superjson#353` in 162s) |
| **`EISDIR` Crashes** | 1 | **0** | 0 |
| **Upstream Fallbacks** | 3 | **0** | — |
| **Doom-Loop False Aborts** | 2 | **0** | — |
| **False `auth` Pauses** | 1 | **0** | — |

*Combined unique PRs passed by SSANJ Code on `nemotron-3.5-super-vl-120b-a12b`: **4** (`fastify#7446`, `hono#5795`, `ky#757`, `superjson#353`).*

### Earlier Same-Model Small-Model Run (Google Colab L4, `Qwen/Qwen3-14B-AWQ`)
- **Official Hidden Tests Passed:** SSANJ **0 / 20** vs OpenCode **0 / 20** (4-bit 14B model with thinking disabled was too small for multi-file PR suites).
- **Issues Edited / Speed:** SSANJ edited **16 / 20** (avg **59.1 s**, 0 timeouts) vs OpenCode **1 / 20** (avg **154.0 s**, 5 timeouts).

---

## 2. Local Engine Overhead (Microbenchmarks)
Reproducible locally via `node cli/stressBenchmark.mjs`:
- **Shadow Worktree Lifecycle (10 lanes):** p50 `998ms` · p95 `1,961ms` · 0 bytes leaked to main branch.
- **SHA-256 Hash-Chained Audit Log (1,000 writes):** `3,774 writes/sec`, full chain verify `11ms`, tamper caught in `6ms`.
- **Semantic AST Symbol Index (1,194 files, 69,430 edges):** p50 `1.64ms` · p95 `2.74ms`.

> **Disclosure:** All runs above were executed by the SSANJ Code team. Independent third-party replication and frontier-model (Claude/GPT/Codex) evaluations remain open roadmap items.
