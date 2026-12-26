# Decoupled Non-Core Projects (`legacy-plugins/`)

The core SSANJ Code v3.5.0 repository and release artifacts contain **only** the zero-trust autonomous coding runtime, OS sandbox, egress proxy, headless daemon/CI runner, migration layer, SDKs, VS Code extension, schemas, specifications, and standalone Proof Bundle verifier (`packages/ssanj-verify`).

Non-core utilities — standalone desktop mascot companions and office document export helpers — have been **intentionally decoupled** from the core SSANJ Code codebase and are maintained separately outside the zero-trust core.

## Rationale

Enterprise security and compliance teams evaluate SSANJ Code as a minimal, auditable zero-trust execution boundary. Keeping non-core UI companions and office exporters out of the core repository ensures:

1. A smaller, deterministic trusted computing base (TCB) for `ssanj`, `ssanj-daemon`, and `ssanj-sandbox`.
2. Zero extraneous binary blobs or unrelated product artifacts inside release builds and `SHA256SUMS.txt`.
3. Clear licensing and procurement boundaries under [`PROPRIETARY-EULA.md`](../PROPRIETARY-EULA.md) and the standalone MIT-licensed [`packages/ssanj-verify`](../packages/ssanj-verify).

Do not add non-core companion apps, mascot assets, or office document exporters back into core runtime packages or release matrices.
