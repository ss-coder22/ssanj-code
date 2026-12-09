# SSANJ Code v3.1 — Heavy-Load Systems Engineering Benchmarks

Every number below is **reproducible locally** by running:
```bash
node cli/stressBenchmark.mjs
```

Measured on `Node.js v22.23.4` (`linux/arm64`) against a real production monorepo (**1,194 source files, 5,487 symbols, 69,430 AST call edges**):

| Subsystem | Stress Workload | Measured Result | Safety / Integrity Guarantee |
| :--- | :--- | :--- | :--- |
| **ACID Shadow Git Worktrees** | 10 simultaneous isolated lanes (`tx_begin` → write → `tx_checkpoint` → `tx_diff` → atomic `tx_rollback`) | **p50: 998ms** · **p95: 1,961ms** (11.4s total) | **0 cross-lane leaks**, **0 bytes** mutated in real working tree |
| **SHA-256 Hash-Chained Audit Ledger** | 1,000 consecutive writes + full chain verify + 1-byte tamper injection at seq `#500` | **3,774 writes/sec** (`265ms`) · full verify **`11ms`** · tamper caught in **`6ms`** | Exact tamper sequence (`#500`) detected immediately |
| **Egress Secret Proxy Storm** | 100 concurrent requests (50 allowlisted + 50 unauthorized exfiltration hosts) | **`66ms`** total for all 100 concurrent requests | **50/50** unauthorized hosts blocked (`403 EGRESS_DOMAIN_BLOCKED`) + **50/50** audit alerts |
| **Semantic Index & AST Call Graph** | 500 back-to-back symbol & cross-file caller queries (`1,194` files, `69,430` edges) | **p50: 1.64ms** · **p95: 2.74ms** · **max: 8.82ms** | Zero external DB or vector service required |
| **Full Security & Engine Self-Test Suite** | `node cli/ssanj-daemon.mjs --self-test` | **42 passed, 0 failed** | Path traversal, DNS rebinding, AST Gate, MCP, Swarm, Hooks & LSP verified |
