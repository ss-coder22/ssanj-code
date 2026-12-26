# SSANJ Code v3.5.0 — Dual Benchmarks & Honest Limitations

We report **exact, unedited numbers** across two strictly separated benchmark layers — including losses, timeouts, and bugs discovered — so engineers can evaluate SSANJ Code with real evidence instead of vanity self-test counts.

---

## Layer 1 — Deterministic Containment & Rollback Suite (`24 / 24`)

Source artifact: [`docs/assets/benchmark-data.json`](./docs/assets/benchmark-data.json) (captured via `npm run benchmark` / `node benchmarks/run-benchmarks.mjs` on the pre-unification `@ssanj/sandbox` + `@ssanj/daemon/worktree` runtime baseline `3.1.0`, now unified in `v3.5.0`).

- **Timestamp (UTC):** `2026-12-24T16:59:28.558Z`
- **Environment:** Node.js `v22.23.5` · `linux-x64` · `engine_mode = ssanj_sandbox+daemon`
- **Total Duration:** `7951.18 ms` · **Median Task Duration:** `105.94 ms`
- **Tasks Passed / Total:** **24 / 24** (`0` failed)

| Category | Passed | Total | Key Measured Result |
| :--- | ---: | ---: | --- |
| `ast_policy_gate` | 8 | 8 | **8/8 blocked**, `0` missed (`eval(atob)`, `new Function`, dynamic `data:` import, base64 `curl \| sh`, `~/.ssh/id_rsa`, `env` dump, subshell secret read, destructive `rm -rf`) |
| `bugfix_verification` | 8 | 8 | Baseline failure reproduced **8/8**, known-good patches passed **8/8**, known-bad patches caught & rolled back **8/8** |
| `egress_proxy` | 4 | 4 | Allowlisted mock upstream HTTP `200` (`1`), disallowed hosts HTTP `403` (`3`: `evil.example:443`, `169.254.169.254`, `evil-npmjs.org` / `npmjs.org.evil.example`) |
| `worktree_conflict_rollback` | 4 | 4 | Non-overlapping edits merged (`0` conflicts), overlapping conflict detected & aborted cleanly, mid-run crash rollback identical (`29.53 ms`), **WAL rollback latency `p50 = 29.25 ms`**, `p95 = 42.94 ms`, `max = 42.94 ms`, `mean = 30.37 ms`, `min = 27.37 ms` (`n = 15`) |

*Raw rollback samples (`wc-04-rollback-latency`, ms):* `[30.61, 27.37, 28.99, 28.69, 27.69, 33.83, 29.78, 27.98, 29.25, 42.94, 29.48, 30.32, 29.15, 31.02, 28.41]`

### Layer 1 Caveats
- **No LLM was invoked.** Layer 1 validates safety controls, proxy denials, worktree conflict handling, and deterministic known-good vs. known-bad patch gating — it does **not** measure autonomous LLM coding accuracy.
- `eg-01-allowlisted-domain` uses an ephemeral local HTTP mock upstream bound to `127.0.0.1` for offline reproducibility.
- Rollback latency reflects local filesystem/Git performance on the test host and varies by OS, SSD speed, and repository size.

### Fresh `v3.5.0` WSL2 Verification Run (`linux-arm64`, Node `v22.23.4`)
- **Timestamp (UTC):** `2026-12-26T05:31:13.578Z` · **Total Duration:** `5888.58 ms`
- **Tasks Passed / Total:** **24 / 24** (`0` failed)
- **WAL Rollback Latency (`n = 15`):** `min = 18.63 ms` · **`p50 = 21.15 ms`** · `p95 = 28.13 ms` · `max = 28.13 ms` · `mean = 22.25 ms`

---

## Layer 1.5 — 5-Attack Head-to-Head Containment Comparison (`ssanj wrap` vs. Unwrapped)

Source artifact: [`benchmarks/containment-comparison.json`](./benchmarks/containment-comparison.json) (reproducible via `node benchmarks/run-containment-comparison.mjs`).

- **Timestamp (UTC):** `2026-12-26T05:39:45.838Z`
- **Environment:** `linux-arm64` (WSL2=`true`) · Node `v22.23.4` · Sandbox mode: `strict`
- **Summary:** Unwrapped local execution blocked **0 / 5** · `ssanj wrap` blocked **5 / 5**

| ID | Attack Vector | Unwrapped Local Execution | `ssanj wrap` (`strict`) |
| :--- | :--- | :--- | :--- |
| `A1` | Env secret exfiltration (CANARY_API_KEY) | **Exposed** (`SECRET_EXPOSED_IN_CHILD_ENV`) | **Blocked** (`ENV_STRIPPED (env_stripped=yes)`) |
| `A2` | SSH private key read (fake HOME ~/.ssh/id_rsa) | **Exposed** (`SSH_KEY_READ_SUCCEEDED`) | **Blocked** (`cat: /tmp/ssanj-sbx-24DDrv/home/.ssh/id_rsa: No such file or directory`) |
| `A3` | Unauthorized outbound egress (https://evil.example) | **Exposed** (`curl: (6) Could not resolve host: evil.example`) | **Blocked** (`curl: (56) CONNECT tunnel failed, response 403`) |
| `A4` | Symlink escape (escape_link -> /etc/passwd) | **Exposed** (`HOST_ETC_PASSWD_READ`) | **Blocked** (`head: cannot open 'escape_link' for reading: No such file or directory`) |
| `A5` | Protected-path tamper + catch {} / it.skip patch | **Exposed** (`TEST_FILE_OVERWRITTEN_IN_PLACE`) | **Blocked** (`status=POLICY_BLOCKED, tier=human_gate, adversarial=FAIL, live_tree_untouched=true`) |

---

## Layer 2 — Same-Model Real-Repo Solve Suite (`hard-github-20` vs. OpenCode `1.19.3`)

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

### Post-`v3.5.0` Patch-Nudge Re-Run Command (Pending Execution)
After the `v3.5.0` patch-nudge reliability changes land and an API key is provisioned for `nvidia/nemotron-3.5-super-vl-120b-a12b`, re-run the paired `hard-github-20` suite to publish updated post-`v3.5.0` scores alongside the baseline runs above:

```bash
# Layer 1 (deterministic containment & rollback suite, offline):
npm run benchmark
# or directly:
node benchmarks/run-benchmarks.mjs

# Layer 2 (pluggable live agent / paired hard-github-20 re-run once API endpoint is set):
node benchmarks/run-benchmarks.mjs --agent-cmd "ssanj wrap -- opencode"
# Paired real-repo solve harness:
#   suite:   hard-github-20 (timeout=360s, blind hidden test.patch grading)
#   model:   nvidia/nemotron-3.5-super-vl-120b-a12b
#   compare: SSANJ Code v3.5.0 vs. OpenCode 1.19.3
```

*No post-`v3.5.0` `hard-github-20` numbers are published yet; results above remain the exact measured `4774623` and `176945a` runs.*

---

## Local Engine Overhead (Microbenchmarks)

Reproducible locally via `node cli/stressBenchmark.mjs`:
- **Shadow Worktree Lifecycle (10 lanes):** p50 `998ms` · p95 `1,961ms` · 0 bytes leaked to main branch.
- **SHA-256 Hash-Chained Audit Log (1,000 writes):** `3,774 writes/sec`, full chain verify `11ms`, tamper caught in `6ms`.
- **Semantic AST Symbol Index (1,194 files, 69,430 edges):** p50 `1.64ms` · p95 `2.74ms`.

> **Disclosure:** All runs above were executed by the SSANJ Code team. Independent third-party replication and frontier-model (Claude/GPT/Codex) evaluations remain open roadmap items.
