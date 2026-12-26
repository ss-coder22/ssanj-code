# SSANJ Code — Local Verifier Flywheel Specification

**Version:** `3.5.0` (canonical source: [`VERSION`](../VERSION))
**Privacy Alignment:** Strictly opt-in, local-first, zero cloud egress by default ([`PRIVACY.md`](../PRIVACY.md))
**Reference Collector:** [`scripts/collect-rollback-trace.mjs`](../scripts/collect-rollback-trace.mjs)

---

## 1. Purpose

Every time SSANJ Code blocks an unsafe command, detects a cross-lane merge conflict, rejects an egress attempt, or rolls back a failing shadow worktree, it produces a high-signal failure event. In most coding agents, that signal is either discarded or shipped as raw code/prompts to a vendor cloud.

The **Local Verifier Flywheel** captures **strictly anonymized, structural failure signals** inside the customer's machine or VPC — with zero raw source code, diffs, prompts, paths, usernames, hostnames, or secrets — so enterprise teams can train fast, specialized **VPC-local verifier models** with zero cloud egress.

> **Core Invariant:** Learned local verifier models are **advisory fast-path triage only**. They prioritize test scheduling, conflict warnings, and AST review queues — they **never** replace or relax Layer 1 OS containment, Layer 2 `env -i` secret stripping, Layer 3 `127.0.0.1` egress allowlisting, Layer 5 shadow worktree rollback, or Ed25519 Proof Bundle verification.

---

## 2. Strict Opt-In Guarantee

1. **Disabled by default:** SSANJ Code emits zero rollback traces during normal CLI, daemon, or CI operation.
2. **Explicit flag required:** [`scripts/collect-rollback-trace.mjs`](../scripts/collect-rollback-trace.mjs) refuses to run and exits with code `2` unless `--opt-in` is passed explicitly on every invocation.
3. **Zero background upload:** The collector writes strictly to a local JSONL file (`--output <trace.jsonl>`). It opens zero network sockets.
4. **Customer-controlled salt:** Longitudinal correlation across runs uses a customer-held secret salt read from an environment variable (`--salt <ENV_VAR>`). The raw salt value is never passed in CLI argv and never persisted into the trace file. Deleting the salt cryptographically unlinks historical traces.

---

## 3. Anonymized Rollback Trace Schema (`1.0.0`)

Every JSONL line emitted by the collector adheres to an **allowlist-first** projection. Any field in the input report not explicitly converted below is dropped unconditionally.

### Field Specification

| Field | Type | Representation / Allowed Values | Sensitive Input Handling |
| --- | --- | --- | --- |
| `schema_version` | `string` | Constant `"1.0.0"` | Static |
| `trace_id` | `string` | 24-char hex prefix of `SHA256(salt + ":trace:" + canonicalSignals)` | Salted digest only |
| `ssanj_version` | `string` | Semantic version (e.g., `"3.5.0"`) | Safe constant |
| `collected_at_hour` | `string` | UTC timestamp truncated to the hour (`YYYY-MM-DDTHH:00:00Z`) | Sub-hour timing stripped to reduce correlation risk |
| `repo_fingerprint` | `string \| null` | `SHA256(salt + ":repo:" + normalizedId).slice(0, 16)` or `null` | Raw paths, URLs, repo names dropped |
| `lane_hash` | `string \| null` | `SHA256(salt + ":lane:" + normalizedId).slice(0, 16)` or `null` | Raw branch/lane names dropped |
| `runtime_mode` | `enum` | `"strict" \| "degraded" \| "unknown"` | Coarse enum |
| `platform_bucket` | `enum` | `"linux" \| "darwin" \| "win32" \| "other"` | Hostname, kernel build, OS user dropped |
| `outcome_class` | `enum` | `"pass" \| "ast_blocked" \| "egress_blocked" \| "merge_conflict" \| "test_failure" \| "timeout" \| "crash_rollback" \| "policy_violation" \| "unknown"` | Raw error messages and stack traces dropped |
| `ast_rule_ids` | `string[]` | Sorted unique rule IDs matching `/^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$/` (non-conforming IDs replaced with `CUSTOM_RULE_<12hex>`) | `snippet`, `message`, `filePath`, `code` dropped |
| `ast_risk_level` | `enum` | `"none" \| "low" \| "medium" \| "high" \| "critical"` | Coarse enum |
| `conflict_file_count_bucket` | `enum` | `"0" \| "1" \| "2-3" \| "4-10" \| "11+"` | Conflict file paths counted in memory, then dropped |
| `diff_line_count_bucket` | `enum` | `"0" \| "1-10" \| "11-50" \| "51-200" \| "201-1000" \| "1001+"` | Raw diff text counted in memory, then dropped |
| `egress_status_codes` | `object[]` | Array of `{ status_code: int, allowed: bool, host_hash: string(16), reason_class: enum }` | Raw hostnames, URLs, paths, query strings, and reason text dropped |
| `rollback_latency_ms` | `number \| null` | Non-negative latency rounded to 2 decimals, or `null` | Numeric duration only |
| `rollback_latency_bucket` | `enum` | `"none" \| "<10ms" \| "10-25ms" \| "25-100ms" \| "100-500ms" \| ">500ms"` | Coarse latency tier |
| `has_ed25519_proof` | `boolean` | Whether a signed Proof Bundle accompanied the event | Signatures and keys dropped |
| `redaction_summary` | `object` | `{ fields_dropped: int, identifiers_hashed: int, raw_values_retained: 0 }` | Verifiable counter |

`reason_class` enum values: `"allowlisted"`, `"not_allowlisted"`, `"metadata_blocked"`, `"invalid_target"`, `"upstream_error"`, `"denied"`, `"unknown"`.

### Example Anonymized Trace Record

```json
{
  "schema_version": "1.0.0",
  "trace_id": "9f3c1e74a8b210d5e64c3128",
  "ssanj_version": "3.5.0",
  "collected_at_hour": "2026-12-24T16:00:00Z",
  "repo_fingerprint": "4a1e8d90c2b37f51",
  "lane_hash": "c72e11ab09de4321",
  "runtime_mode": "strict",
  "platform_bucket": "linux",
  "outcome_class": "ast_blocked",
  "ast_rule_ids": ["SEC_SSH_KEY_READ", "SHELL_PIPE_EXEC"],
  "ast_risk_level": "critical",
  "conflict_file_count_bucket": "1",
  "diff_line_count_bucket": "11-50",
  "egress_status_codes": [
    {
      "status_code": 403,
      "allowed": false,
      "host_hash": "8b7120c45fe91a03",
      "reason_class": "not_allowlisted"
    }
  ],
  "rollback_latency_ms": 18.85,
  "rollback_latency_bucket": "10-25ms",
  "has_ed25519_proof": true,
  "redaction_summary": {
    "fields_dropped": 9,
    "identifiers_hashed": 3,
    "raw_values_retained": 0
  }
}
```

---

## 4. Deterministic Stripping & Post-Serialization Leak Gate

`scripts/collect-rollback-trace.mjs` enforces defense-in-depth redaction in three stages:

1. **Allowlist projection (Stage 1):** Reads only explicitly named structural inputs. Fields such as `code`, `diff`, `diffText`, `snippet`, `stdout`, `stderr`, `prompt`, `message`, `env`, `token`, `secret`, `password`, `apiKey`, `privateKeyPem`, `publicKeyPem`, `signature`, `email`, `username`, `user`, `hostname`, `host`, `url`, `repoRoot`, `filePath`, and arbitrary custom metadata are never copied into the output object.
2. **Salted hashing & coarse bucketing (Stage 2):** Any identifier retained for ML grouping (`repo`, `lane`, `egress` target host, non-standard rule ID) is normalized and hashed with `SHA-256(salt + ":" + namespace + ":" + value)`. Counts and latencies are bucketed; timestamps are truncated to the UTC hour.
3. **Post-serialization leak assertion (Stage 3):** Before writing a single byte to `--output`, `assertNoLeak()` inspects the serialized JSONL string against structural leak detectors:
   - PEM headers (`-----BEGIN ... PRIVATE KEY-----`)
   - Absolute POSIX (`/home/`, `/Users/`, `/root/`, `/tmp/`, `/var/`, `/etc/`) and Windows (`C:\`, `D:\`) paths
   - Email addresses (`user@domain.tld`)
   - URLs (`http://`, `https://`, `ssh://`, `git@`)
   - IPv4 addresses (including `169.254.169.254`)
   - Common credential prefixes (`sk-`, `ghp_`, `gho_`, `AKIA`, `xoxb-`, `xoxp-`, `AIza`, `Bearer `)
   - High-signal canary substrings captured in memory from dropped sensitive input fields (length ≥ 12)

If any check fails, the collector aborts with exit code `1` and writes **nothing** to `--output`.

---

## 5. VPC-Local Specialized Verifier Flywheel

```mermaid
flowchart LR
  Run["Shadow Worktree / CI Gate<br/>(strict or degraded)"] --> Report["Local JSON Report<br/>+ .ssanj/audit.jsonl"]
  Report -->|"explicit --opt-in only"| Collector["collect-rollback-trace.mjs<br/>Allowlist + SHA-256 Salt + Leak Gate"]
  Collector --> Store["VPC-Local Trace Store<br/>(trace.jsonl, zero cloud egress)"]
  Store --> Train["Air-Gapped Trainer<br/>(GBDT / Logistic / Compact Classifier)"]
  Train --> Eval["Shadow Eval Gate<br/>(precision/recall vs baseline,<br/>zero hard-layer weakening)"]
  Eval --> Serve["VPC-Local Verifier Endpoint<br/>(ONNX / Ollama 127.0.0.1:11434)"]
  Serve -.->|"fast-path risk score &<br/>review queue priority"| Run
```

### Operational Stages

1. **Collect (Opt-In Only):**
   ```bash
   export SSANJ_TRACE_SALT="$(openssl rand -hex 32)" # store in customer KMS/vault
   node scripts/collect-rollback-trace.mjs \
     --input .ssanj/ci-report.json \
     --output /vpc-store/ssanj-traces/trace.jsonl \
     --opt-in \
     --salt SSANJ_TRACE_SALT
   ```
2. **Train Inside Customer VPC (Zero Cloud Egress):**
   - Training runs inside an air-gapped runner or VPC subnet with outbound internet denied.
   - Because features are compact tabular enums, rule-ID multisets, hashed host frequencies, and numeric buckets, teams do **not** need frontier GPUs — fast gradient-boosted trees (e.g., XGBoost/LightGBM), calibrated logistic regression, or compact quantized models train in minutes on CPU.
   - Primary prediction targets:
     - **Rollback likelihood (`P(rollback)`):** Flag high-risk diffs before spawning costly integration suites.
     - **Conflict hotspot scoring:** Identify high-churn lane/repo hash combinations needing smaller patch scopes.
     - **AST false-positive queue ranking:** Help security teams prioritize which custom rules trigger frequent rollbacks with low downstream risk.
3. **Evaluate & Promote Safely:**
   - Use chronological holdout splits (never mix the same `collected_at_hour` or `trace_id` across train and test sets).
   - Measure false-negative rate on `ast_blocked` and `egress_blocked` classes, plus latency overhead (target `< 10 ms` inference per task).
   - A promoted model may **add warnings, tighten triage, or reorder test lanes** — it must **never** auto-allow a host rejected by Layer 3 or skip Layer 1/2/5 enforcement.
4. **Serve Locally & Rotate Salt:**
   - Serve strictly on loopback or private VPC DNS (zero external egress).
   - Recommended retention: 90–180 days of JSONL traces; rotate `SSANJ_TRACE_SALT` on incident or annually. Deleting the old salt severs cross-epoch linkage immediately.

---

## 6. Re-Identification & Governance Controls

Even without raw code or paths, metadata can carry subtle correlation risk in tiny teams:

- **Small-cohort suppression:** Before sharing traces across business units inside an enterprise, drop rule IDs or `repo_fingerprint` buckets with fewer than `k = 5` occurrences.
- **No external upload by default:** Sharing anonymized traces externally (e.g., with SSANJ AI during a design partner pilot) requires a separate written data-sharing addendum and independent customer inspection of `trace.jsonl`.
- **Auditability:** Because `scripts/collect-rollback-trace.mjs` is zero-dependency ESM, customer security teams can inspect every line before enabling `--opt-in`.

---

## 7. CLI Reference

```text
Usage:
  node scripts/collect-rollback-trace.mjs \
    --input <report.json> \
    --output <trace.jsonl> \
    --opt-in \
    [--salt <ENV_VAR_NAME>]

Exit codes:
  0  Anonymized trace(s) validated and appended to --output
  1  Leak assertion failed or malformed input report (nothing written)
  2  Missing --opt-in flag, invalid CLI arguments, or missing --salt env var
```
