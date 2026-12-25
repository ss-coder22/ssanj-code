# Security Policy — SSANJ Code

**Owner & Maintainer:** Sanjai Suri / SSANJ AI (`@ss-coder22`)
**Supported Version:** `3.5.x` (canonical source: [`VERSION`](./VERSION))
**Security Contact:** `security@ssanj.ai` *(placeholder — confirm mailbox before public GA)*

---

## Supported Versions

Only the current release line receives security fixes and advisories:

| Version | Supported | Notes |
| --- | --- | --- |
| `3.5.x` | Yes | Active unified release line (CLI, daemon, sandbox, verifier, VS Code extension) |
| `< 3.5.0` | No | End-of-life; upgrade to `3.5.x` |

---

## Reporting a Vulnerability

Please report security vulnerabilities **privately** before public disclosure:

- **Security Contact:** `security@ssanj.ai` *(placeholder — confirm mailbox before public GA)*
- **Advisory Channel:** Private email, GitHub Private Vulnerability Reporting, or your dedicated enterprise design-partner channel

Please do **not** open public GitHub issues for suspected security vulnerabilities, sandbox escapes, egress bypasses, or cryptographic verification flaws.

### What to Include

- Affected SSANJ Code version (`ssanj --version`) and OS/architecture (e.g., `linux-x64`, `darwin-arm64`, `win32-x64`)
- Sandbox execution mode reported (`strict` or `degraded`)
- Minimal, reproducible proof of concept (PoC)
- Expected vs. actual security boundary behavior
- Impact assessment (e.g., host filesystem read/write, egress allowlist bypass, signature forgery, secret leakage)

---

## Responsible Disclosure SLA

Our target response and remediation commitments for validated reports:

| Milestone / Severity | Target SLA |
| --- | --- |
| Initial acknowledgement | Within 1 business day (max 48 hours) |
| Triage & severity classification | Within 3 business days |
| **Critical** (sandbox escape in `strict` mode, Proof Bundle forgery, unauthenticated RCE) | Patch within 7 calendar days |
| **High** (egress allowlist bypass, env secret leak, privilege escalation) | Patch within 30 calendar days |
| **Medium** (AST policy bypass with secondary containment intact, DoS in daemon) | Patch within 60 calendar days |
| **Low / Hardening** (defense-in-depth improvements, informational findings) | Patch within 90 calendar days or next minor release |

We follow coordinated vulnerability disclosure (typically a 90-day embargo from triage, or shorter once a patch is released). Good-faith security research conducted on systems you own or have explicit authorization to test will not result in legal action from SSANJ AI.

---

## 5-Layer Threat Model Summary

SSANJ Code applies five layered controls to contain untrusted agent actions and produce tamper-evident evidence:

1. **OS Sandbox (`packages/ssanj-sandbox`)**
   - Subprocesses execute with stripped environment variables (`env -i` semantics with explicit allowlist only).
   - Platform containment uses Linux namespaces (`unshare` with capability probe and Bubblewrap support), macOS Seatbelt profiles, and Windows WSL2 / Job Object launcher policy generation.
   - Hosts that restrict unprivileged user namespaces degrade explicitly and visibly to `degraded` mode; CI and enterprise policies can enforce `requireStrict: true` to fail closed.
2. **Egress Proxy (`packages/ssanj-sandbox`, `cli/egressProxy.mjs`)**
   - All outbound HTTP/HTTPS traffic from sandboxed commands is routed through a local `127.0.0.1` HTTP/CONNECT allowlist proxy.
   - Any destination host outside the configured exact or `*.domain` allowlist is rejected with HTTP `403`, and every attempted connection is recorded in the egress log.
3. **AST Defense-in-Depth Gate (`packages/ssanj-sandbox`, `cli/astGate.mjs`)**
   - Proposed code changes and shell commands are inspected by the `ast-tokenizer+shell-parser` gate prior to execution to flag high-risk patterns (shell injection, credential scraping, destructive commands, unauthorized network/FS calls).
   - The AST gate is treated as defense-in-depth alongside OS and egress isolation — never as the sole containment boundary.
4. **Shadow Git Worktree & WAL Rollback (`packages/ssanj-daemon`)**
   - Every autonomous task and parallel `/swarm` lane operates inside an ephemeral `git worktree` backed by a write-ahead log (WAL) stored under `<git-common-dir>/ssanj/wal/` (never inside the working tree).
   - Policy failures, test failures, or runtime errors roll back cleanly without mutating the developer's live working tree.
5. **Ed25519 Hash-Chained Proof Bundle (`packages/ssanj-verify`)**
   - Each run produces an append-only `.ssanj/audit.jsonl` chain where every event links `prev_hash` -> `event_hash`, records `ast_verdict` and `egress_log`, binds the exact UTF-8 Git diff SHA-256 (`diff_sha256`), and carries an Ed25519 signature over `event_hash`.
   - The standalone verifier (`packages/ssanj-verify`) is independently open-sourced under the MIT License so security teams can audit verification logic and validate Proof Bundles offline.

### Explicit Non-Goals & Residual Risks

- Defending against a compromised host OS kernel, root user, or malicious hypervisor.
- Enforcing strict kernel isolation when an operator explicitly disables `requireStrict` and runs in `degraded` mode.
- Preventing data leakage to destinations that the operator explicitly places on the egress allowlist or configures as a BYOK LLM provider endpoint.
- Protecting Ed25519 private keys if host disk encryption or OS account permissions are compromised (keep `.ssanj/keys/` outside source control — ignored via `.gitignore`).

---

## Verifying Release Artifacts & Proof Bundles

- **Release Binaries:** Verify downloaded archives against `SHA256SUMS.txt` published with each tagged GitHub Release (`sha256sum -c SHA256SUMS.txt` on Linux or `shasum -a 256 -c SHA256SUMS.txt` on macOS).
- **Proof Bundles (Offline):**

```bash
node packages/ssanj-verify/bin/ssanj-verify.mjs \
  --audit .ssanj/audit.jsonl \
  --pubkey .ssanj/public.pem \
  --diff patch.diff
```

Exit codes: `0` valid, `1` verification mismatch / tampered artifact, `2` usage or I/O error.

## Local Verification

```bash
npm test
npm run version:check
npm run hygiene:check
```
