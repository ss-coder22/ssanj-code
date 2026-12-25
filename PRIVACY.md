# Privacy & Data Handling Policy — SSANJ Code

**Effective Date:** December 25, 2026
**Applies To:** SSANJ Code `3.5.x`
**Current Hosting:** `https://ss-coder22.github.io/ssanj-code` *(custom domain cutover pending)*
**Contact:** `security@ssanj.ai` *(placeholder — confirm mailbox before public GA)*

---

## Summary

SSANJ Code is built around a local-first, zero-exfiltration architecture. By default, **zero source code, zero prompts, zero diffs, and zero telemetry leave your machine or VPC.**

---

## 1. Exactly What Leaves Your Machine

| Operating Mode | Source Code / Diffs | Prompts & Model Outputs | Telemetry / Crash Traces | Destination |
| --- | --- | --- | --- | --- |
| **Local / Offline Mode** (e.g., local Ollama on `127.0.0.1:11434`) | Never leaves machine | Never leaves machine | None (disabled by default) | Local loopback only |
| **VPC / Air-Gapped CI Mode** (`ssanj ci verify --allow-hosts ""`) | Never leaves runner/VPC | Never leaves runner/VPC | None (disabled by default) | None (egress denied with HTTP `403`) |
| **BYOK (Bring Your Own Key) Mode** | Sent only as required by your task | Sent directly to your configured endpoint | None (disabled by default) | Directly to your configured provider URL |
| **Explicit Telemetry Opt-In** | Never sent | Never sent | Minimal crash / rollback trace metadata only | Configured collector endpoint |

### No Silent Background Phones-Home

- SSANJ Code does not transmit usage analytics, keystrokes, repository URLs, Git commit histories, environment variables, or license heartbeats to SSANJ servers in local/VPC mode.
- The local egress proxy (`packages/ssanj-sandbox`) enforces an explicit allowlist and logs every outbound host attempt locally so you can audit network behavior independently.

---

## 2. Opt-In Crash & Rollback Trace Telemetry

Telemetry is **strictly off by default**.

- Crash diagnostics and rollback trace events are emitted **only** when a user or administrator passes an explicit opt-in flag (or sets the explicit telemetry opt-in configuration option).
- Even when opted in, telemetry **never** includes:
  - Source code files, Git diffs, or AST code snippets
  - User prompts, system prompts, or LLM responses
  - API keys, tokens, `.env` values, or SSH/TLS/Ed25519 private keys
  - Customer repository paths (paths are excluded or hashed/redacted)
- Opt-in telemetry may be turned off at any time by removing the flag/configuration; no local data is queued for delayed upload when disabled.

---

## 3. BYOK (Bring Your Own Key) Provider Traffic

When you configure an external or private model provider endpoint (BYOK):

- Requests travel **directly** from your machine, daemon, or CI runner to the provider endpoint you configured — SSANJ AI does **not** proxy, inspect, log, or store your API keys or prompts.
- Credentials remain in your local environment or secret manager and are stripped from untrusted subprocess environments (`env -i`).
- Data retention, training opt-out, and compliance terms for BYOK inference are governed solely by your agreement with your chosen provider.

---

## 4. Data Stored Locally

During normal operation, SSANJ Code writes operational artifacts strictly to your local repository/workspace directory (or Git common dir for WAL state):

- `.ssanj/audit.jsonl` — Hash-chained, Ed25519-signed Proof Bundle recording policy decisions, egress attempts, and diff SHA-256 digests.
- `.ssanj/keys/` — Local signing key material (excluded from Git via `.gitignore`; never committed or transmitted).
- `.ssanj/worktrees/` — Ephemeral shadow Git worktrees used during task execution (excluded from Git via `.gitignore` and rolled back/cleaned up on completion).
- `<git-common-dir>/ssanj/wal/` — Ephemeral write-ahead log (WAL) records stored outside the working tree so clean-status checks remain unaffected.
- Policy configuration generated locally (e.g., via `ssanj init --from-opencode`).

You control retention, archival, and deletion of all local `.ssanj/` and WAL artifacts.

---

## 5. Website & Pilot Request Form

The static documentation site hosted at `https://ss-coder22.github.io/ssanj-code` is separate from the SSANJ Code runtime and does not interact with your local repository, CLI, daemon, or Proof Bundles. If you submit the optional Team / Security Pilot request form, only the fields you enter are sent to process your inquiry.

---

## 6. Policy Updates & Contact

Material changes to this policy will be documented in [`CHANGELOG.md`](./CHANGELOG.md) alongside release notes. For privacy, data-handling, or security questionnaire inquiries (including SOC 2 / enterprise procurement reviews), contact `security@ssanj.ai` *(placeholder)*.
