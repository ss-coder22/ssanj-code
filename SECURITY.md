# Security, Privacy & Architecture Specification — SSANJ Code v3.4.0

**Owner & Maintainer:** Sanjai Suri (`@ss-coder22`) · **Contact:** `security@orbzz.tech`  
**Supported Version:** `3.4.0` (unified across CLI, VS Code extension, and web docs)

---

## 1. Honest Isolation Model (What Is Enforced Today vs. Planned)

Enterprise security teams should know the exact boundary of isolation:

| Control | Current Status (`v3.4.0`) | Exact Enforcement Mechanism |
| :--- | :--- | :--- |
| **Shadow Git Worktree Isolation** | **Shipped** | Edits are staged inside `.ssanj/worktrees/<txId>` via `git worktree add --detach` so the working branch is untouched until explicit `/commit`. |
| **Path Containment & Traversal Guard** | **Shipped** | `resolveSafeWorkspacePath()` enforces strict `path.resolve` containment (`abs === root || abs.startsWith(root + path.sep)`) on `read_file` and `apply_patch`. |
| **Pre-Execution AST & Shell Gate** | **Shipped** | `cli/astGate.mjs` blocks dangerous JS/TS patterns and high-risk shell commands before execution. |
| **Hash-Chained Audit Log** | **Shipped** | Each transaction event appends a SHA-256 hash chained to the previous entry (`prevHash` + entry payload → `hash`) in `.ssanj/`. Tampering breaks chain verification. |
| **Egress Domain Allowlist** | **Shipped (Proxy Mode)** | `cli/egressProxy.mjs` blocks unauthorized outbound hosts (`403 EGRESS_DOMAIN_BLOCKED`) for traffic routed through the proxy. |
| **Proof Bundle Verification** | **Shipped (Honest Badges)** | Reports real LSP/AST error counts, `Tests (exit 0 / exit N / not run)`, and `NO CHANGES · 0/100` when zero files were staged. |
| **OS-Level Container / microVM Sandbox** | **Planned (Phase 3)** | Not yet enforced by default. Local `run_command` runs as your host OS user inside the shadow worktree; do **not** run untrusted prompts without container/VM isolation. |
| **Cryptographic Key Signing (Ed25519 / Sigstore)** | **Planned (Phase 3)** | Current audit logs provide tamper-evident **SHA-256 hash chaining**, not hardware-backed non-repudiation signatures. |

## 2. Data Handling & Privacy Policy (Local Mode vs. Cloud Providers)

| Mode | Prompts & Source Code Leave Your Machine? | Telemetry |
| :--- | :--- | :--- |
| **Local Mode (SSANJ Local / Ollama)** | **No — zero outbound code egress.** Inference stays on `127.0.0.1`. | None collected by SSANJ Code. |
| **BYOK Mode (Your API Key)** | Sent directly from your machine to the endpoint you configure (e.g., OpenAI, Anthropic, NVIDIA NIM, OpenRouter, self-hosted vLLM). Subject to that provider's terms. | None stored by SSANJ Code servers. |
| **Team / Security Pilot Request** | Only the form fields you submit (`name`, `email`, `company`, `teamSize`, `deploymentMode`, `notes`). | Used solely to respond to your pilot inquiry. |

## 3. Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities. Report privately via **`security@orbzz.tech`** or GitHub Private Vulnerability Reporting with reproduction steps and affected version (`3.4.0`). Initial acknowledgment target: 72 hours.

## 4. Verification & Reproducibility

Run the local security & reliability unit tests:
```bash
node --test cli/__tests__/*.test.mjs
```
