# SSANJ Code v3.5.0

**Provably safe autonomous coding that cannot break production or leak code.**

> **Version:** `3.5.0` (single source of truth in [`VERSION`](./VERSION))
> **Site & Docs:** `https://ss-coder22.github.io/ssanj-code` *(custom domain cutover pending)*
> **Licensing:** Core runtime, CLI, daemon, sandbox, migration layer, SDKs, and VS Code extension are proprietary — see [`LICENSE`](./LICENSE) and [`PROPRIETARY-EULA.md`](./PROPRIETARY-EULA.md). The standalone Proof Bundle verifier ([`packages/ssanj-verify`](./packages/ssanj-verify)) is open-source under the MIT License so security teams can audit verification independently offline. Third-party documentation assets include Inter (SIL OFL 1.1) and Lucide icons (MIT License).

## Core Architecture

- **Unified CLI & Interactive Runtime (`packages/ssanj-code`, `cli/`)** — Interactive TUI, multi-model tool calling, MCP integration, and unified dispatcher for `serve`, `ci verify`, and `init --from-opencode`.
- **Shadow Git Worktrees & Transactional Rollback (`packages/ssanj-daemon`)** — Every autonomous task or parallel `/swarm` lane executes in an ephemeral `git worktree` backed by a write-ahead log (WAL) stored under `<git-common-dir>/ssanj/wal/`. Failed policy or test gates roll back cleanly without touching the live working tree.
- **OS-Level Sandbox & Egress Proxy (`packages/ssanj-sandbox`)** — Subprocesses run with stripped environment variables (`env -i`), OS containment wrappers (Linux namespaces / `unshare` with capability probe and Bubblewrap support, macOS Seatbelt profiles, Windows WSL2/Job Object launcher), a local `127.0.0.1` HTTP/CONNECT allowlist egress proxy (`403` on non-allowlisted hosts), and an AST defense-in-depth gate.
- **Headless Daemon & CI Runner (`packages/ssanj-daemon`)** — Exposes an OpenAPI 3.1 HTTP/SSE API (`ssanj serve`) plus stateless PR verification (`ssanj ci verify`) with deterministic exit codes (`0` pass, `1` policy violation, `2` runtime error).
- **Cryptographic Proof Bundle & Open-Source Verifier (`packages/ssanj-verify`)** — Produces hash-chained `.ssanj/audit.jsonl` logs bound to Git diff SHA-256 digests and Ed25519 signatures, verified offline by `ssanj-verify`.
- **OpenCode Migration & Local Onboarding (`packages/ssanj-migrate`)** — Automatically discovers `AGENTS.md`, `SKILL.md`, `opencode.json`, and `.mcp.json` upward from `CWD`, translating MCP servers and custom commands into policy-wrapped SSANJ configs with local Ollama detection.
- **SDKs & IDE Extension** — Zero-dependency TypeScript (`packages/ssanj-sdk-ts`) and Python (`packages/ssanj-sdk-py`) daemon clients plus the VS Code extension (`extensions/ssanj-vscode`).

## Quick Start

Requires **Node.js 22+**.

```bash
# Start headless daemon (default 127.0.0.1)
npm run serve

# Run stateless CI verification against a repo/diff
npm run ci:verify -- --repo . --allow-hosts ""

# Verify a Proof Bundle offline with the standalone MIT verifier
node packages/ssanj-verify/bin/ssanj-verify.mjs --audit .ssanj/audit.jsonl --pubkey .ssanj/public.pem --diff patch.diff
```

## Verification & Hygiene Commands

```bash
npm run version:check
npm run hygiene:check
npm test
npm run benchmark
npm run demo
```

## Documentation & Trust Links

- **Security Policy & 5-Layer Threat Model:** [`SECURITY.md`](./SECURITY.md)
- **Privacy & Local-First Data Handling:** [`PRIVACY.md`](./PRIVACY.md)
- **Reproducible Benchmarks:** [`BENCHMARKS.md`](./BENCHMARKS.md) · [`benchmarks/RESULTS.md`](./benchmarks/RESULTS.md)
- **Specifications & Schemas:** [`specs/`](./specs/) · [`schemas/openapi.yaml`](./schemas/openapi.yaml)
- **License & Legal Notices:** [`LICENSE`](./LICENSE) · [`PROPRIETARY-EULA.md`](./PROPRIETARY-EULA.md) · [`LEGAL_NOTICE.md`](./LEGAL_NOTICE.md)
- **Decoupled Non-Core Projects:** [`legacy-plugins/README.md`](./legacy-plugins/README.md)
- **Contacts:** Licensing `legal@ssanj.ai` · Security `security@ssanj.ai` *(placeholders pending mailbox provisioning)*

---

**Copyright © 2026 Sanjai Suri / SSANJ AI. All Rights Reserved.** Independent product — not affiliated with Anthropic, OpenAI, Cursor, Cognition, Cline, or OpenCode.
