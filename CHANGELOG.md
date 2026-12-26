# Changelog

All notable changes to SSANJ Code are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The canonical version source of truth is [`VERSION`](./VERSION).

## [3.5.0] — 2026-12-25

Unified monorepo merge bringing together the interactive CLI / VS Code extension track and the modular zero-trust daemon, sandbox, verifier, migration, SDK, and benchmark packages under a single `3.5.0` release line.

### Unified Monorepo & Governance
- Locked root [`VERSION`](./VERSION) to `3.5.0` and synchronized workspace manifests (`packages/ssanj-daemon`, `packages/ssanj-migrate`, `packages/ssanj-sandbox`, `packages/ssanj-sdk-ts`, `packages/ssanj-sdk-py`, `packages/ssanj-verify`), `schemas/openapi.yaml` (`info.version`), and daemon/sandbox/migrate runtime version constants.
- Added root [`site.config.json`](./site.config.json) with temporary GitHub Pages hosting (`https://ss-coder22.github.io/ssanj-code`, `customDomainConfigured: false`) pending custom domain cutover. No `CNAME` or `docs/CNAME` committed.
- Consolidated root [`LICENSE`](./LICENSE), [`PROPRIETARY-EULA.md`](./PROPRIETARY-EULA.md), [`LEGAL_NOTICE.md`](./LEGAL_NOTICE.md), [`PRIVACY.md`](./PRIVACY.md), and [`SECURITY.md`](./SECURITY.md) under proprietary All Rights Reserved terms (`ssanjcode@gmail.com` / `ssanjcode@gmail.com` placeholders), explicitly exempting [`packages/ssanj-verify`](./packages/ssanj-verify) (MIT License) and third-party Inter (SIL OFL 1.1) / Lucide (MIT) assets.
- Expanded [`scripts/sync-version.mjs`](./scripts/sync-version.mjs) to sync `VERSION` across manifests, `pyproject.toml`, `schemas/openapi.yaml`, `docs/*.html`, CLI banners, `install.sh`, and Homebrew formula, plus optional `--domain <domain>` cutover support.
- Upgraded [`scripts/audit-hygiene.mjs`](./scripts/audit-hygiene.mjs) to enforce no-domain override rules, proprietary licensing integrity, brand hygiene, decoupling, and version-drift checks across public docs, site, and manifests.

### Shadow Worktree WAL Isolation
- Verified [`packages/ssanj-daemon/src/worktree.mjs`](./packages/ssanj-daemon/src/worktree.mjs) writes WAL entries strictly under `<git-common-dir>/ssanj/wal/` (never inside the working tree) and updated documentation comments accordingly.

## [3.1.0] — 2026-12-24

Hardening release that resolved trust, licensing, versioning, packaging, and architectural hygiene items and introduced the modular runtime packages.

### Legal & Licensing Scrub
- Added [`PROPRIETARY-EULA.md`](./PROPRIETARY-EULA.md) establishing proprietary All Rights Reserved terms for the core runtime, CLI, daemon, sandbox, migration layer, SDKs, IDE extension, and brand assets.
- Scoped the MIT License exclusively to the standalone Proof Bundle verifier (`packages/ssanj-verify`).
- Added [`SECURITY.md`](./SECURITY.md) and [`PRIVACY.md`](./PRIVACY.md) documenting zero-exfiltration local/VPC defaults, opt-in-only crash/rollback trace telemetry, and direct BYOK provider routing.

### Core Runtime & Security Architecture
- **Headless Daemon & CI Runner (`packages/ssanj-daemon`):** OpenAPI 3.1 HTTP/SSE daemon (`ssanj serve`) and stateless PR verification runner (`ssanj ci verify`) with deterministic exit codes (`0` pass, `1` policy violation, `2` runtime error).
- **OS Sandbox Wrapper & Egress Proxy (`packages/ssanj-sandbox`):** Stripped-env execution (`env -i`), Linux namespace (`unshare`) capability probe and Bubblewrap support, macOS Seatbelt profile generation, Windows WSL2/Job Object policy generation, local `127.0.0.1` HTTP/CONNECT allowlist egress proxy (`403` on non-allowlisted hosts), and AST defense-in-depth gate.
- **Open-Source Proof Bundle Verifier (`packages/ssanj-verify`):** Standalone MIT-licensed Ed25519 hash-chained `.ssanj/audit.jsonl` verifier bound to exact Git diff SHA-256 digests.
- **OpenCode Migration Layer (`packages/ssanj-migrate`):** Upward discovery for `AGENTS.md`, `SKILL.md`, `opencode.json`, and `.mcp.json`, policy translation via `ssanj init --from-opencode`, and local Ollama endpoint detection.
