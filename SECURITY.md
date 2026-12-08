# Security Policy — SSANJ.AI & SSANJ Code

**Owner & Maintainer:** Sanjai Suri (`@ss-coder22`) · Orbzz.tech

## Architectural Security Guarantees
SSANJ Code v3.1 is built on a **5-Plane Zero-Trust Architecture**:
1. **Isolated Shadow Git Worktrees:** Autonomous edits run in ephemeral shadow worktrees with Write-Ahead Log (WAL) + LIFO Saga rollback — your main working tree is never silently mutated.
2. **Pre-Execution AST Gate & Egress Proxy:** Blocks obfuscated `eval`, destructive shell pipes, path traversal, and unauthorized outbound hosts before execution.
3. **Hardened Localhost ACP Daemon:** Binds strictly to `127.0.0.1`, validates Host headers (anti-DNS-rebinding), forbids query-string tokens, enforces HMAC-SHA256 challenge-response authentication, and rate-limits failures.
4. **Interactive Permission & Lifecycle Hooks (`.ssanj/hooks.json`):** Protects sensitive paths (`.env`, migrations, billing/webhooks) via `PreToolUse` deny/ask/command gates.
5. **Hash-Chained Audit Ledger (`.ssanj/audit.jsonl`):** Tamper-evident SHA-256 chain recording every autonomous action.

## Repository Access & Ownership Control
- All merges to protected branches require explicit approval from `@ss-coder22` (enforced via `.github/CODEOWNERS` and GitHub branch protection).
- Force-pushes and branch deletions are disabled on production/release branches.
- Confidential backend infrastructure, billing webhooks, and private credentials live exclusively in private repositories and encrypted runtime secrets — never in public releases.

## Reporting a Vulnerability
Do **not** open a public GitHub issue for security vulnerabilities. Report privately via **security@orbzz.tech** or GitHub Private Vulnerability Reporting. Include reproduction steps and impact; we respond within 48 hours.
