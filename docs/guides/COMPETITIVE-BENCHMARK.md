# SSANJ Code — Competitive Landscape & Benchmark Position

**Snapshot Date:** December 25, 2026
**SSANJ Code Version:** `3.5.0` (canonical source: [`VERSION`](../../VERSION))
**Principle:** Honest, objective technical comparison. No cherry-picked vanity scores, no head-to-head LLM claims where no apples-to-apples run was executed.

> **Important Note on Scope:** Public coding-agent tools ship weekly. Market figures below reflect late-2026 public snapshots and should be re-verified prior to procurement decisions. SSANJ Code benchmark figures come strictly from the reproducible offline harness output in [`BENCHMARKS.md`](../../BENCHMARKS.md).

---

## 1. Executive Summary

| Tool | Primary Strength / Wedge | Ideal Buyer |
| --- | --- | --- |
| **OpenCode** (`anomalyco/opencode`) | Open-source MIT client-server ecosystem, unmatched community scale (226k+ GitHub stars / 1,091+ contributors as of Nov 2026), 200+ model providers, free starter models, rich `AGENTS.md`/`SKILL.md`/MCP ecosystem, mobile & multi-surface UX | Individual developers and teams wanting maximum model freedom, open-source customization, and rapid cross-platform adoption |
| **Cursor** | Best-in-class interactive AI-native IDE, Tab autocomplete, background cloud agents, broad Fortune 500 mindshare | Developers optimizing daily in-editor coding speed and tight autocomplete-to-agent flow |
| **OpenAI Codex** | First-party GPT coding models spanning terminal CLI (`@openai/codex`) with approval levels and reusable cloud containers triggered from Web, Mobile, Slack, Linear, or GitHub PRs | Teams standardized on OpenAI ecosystems seeking parallel cloud background PR execution |
| **Devin** (Cognition) | End-to-end autonomous ticket-to-PR workflows inside managed cloud VMs, plus Devin Desktop and Review | Engineering orgs delegating well-scoped backlog tickets to managed cloud autonomous workers |
| **SSANJ Code (`3.5.0`)** | Local/VPC-first **verifiable containment & auditability**: shadow Git worktrees + WAL rollback, 5-layer OS/env/egress/AST sandbox, conflict-checked parallel local swarms, deterministic CI PR gate, and Ed25519 hash-chained Proof Bundles verified offline by MIT-licensed `ssanj-verify` | Security-sensitive startups, agencies, and regulated enterprises requiring proof that autonomous runs cannot corrupt live trees, leak secrets, or tamper with audit trails |

---

## 2. Where OpenCode Excels Today (Honest Assessment)

OpenCode is the clear open-source category leader in developer adoption and ecosystem breadth. SSANJ Code makes **zero** attempt to out-OpenCode OpenCode on community sprawl — instead, it acknowledges OpenCode's strengths directly:

1. **Massive open-source momentum:** Public November 2026 GitHub snapshots place `anomalyco/opencode` at **226,120+ stars**, **30,559+ forks**, and **1,091+ contributors** (with reported monthly reach in the tens of millions), backed by the Anomaly/SST team and MIT-licensed source code.
2. **200+ providers & zero-account entry:** OpenCode v2 connects to 200+ model providers plus local models, starts with free models requiring no account, and offers optional low-cost Go subscriptions.
3. **Mature client-server & multi-surface ecosystem:** OpenCode ships across terminal (TUI), desktop app, editor extensions, SDK, and mobile (iPhone), with widespread community support for `AGENTS.md`, `SKILL.md`, `opencode.json`, and MCP integrations.
4. **Community plugin velocity:** Developers can install and iterate on workflows quickly without waiting on a vendor roadmap.

**Why SSANJ Code embraces migration instead of lock-in:** Because teams already standardize instructions in `AGENTS.md`, `SKILL.md`, `opencode.json`, and `.mcp.json`, SSANJ Code ships `@ssanj/migrate` (`ssanj init --from-opencode`) to import those existing repo configs into policy-wrapped SSANJ controls — letting orgs keep their agent instructions while adding enterprise containment and Proof Bundles.

*(Note: OpenCode v2 introduced breaking plugin/server API changes relative to v1; large enterprises managing strict audit controls may also weigh the operational overhead of curating 200+ providers and community plugins.)*

---

## 3. Side-by-Side Technical Comparison

Ratings describe **architectural design focus**, not blanket superiority: every tool makes deliberate trade-offs for its target user.

| Capability / Dimension | SSANJ Code (`3.5.0`) | OpenCode (v2) | Cursor | OpenAI Codex | Devin (Cognition) |
| --- | --- | --- | --- | --- | --- |
| **Core License** | Proprietary core (`LICENSE`); **standalone `ssanj-verify` is MIT** | Open-source (MIT) | Proprietary commercial | Open-source CLI (`openai/codex`) + proprietary cloud/models | Proprietary commercial |
| **Primary Surface** | CLI, headless HTTP/SSE daemon (`4317`), CI gate, minimal ACP IDE manifest | TUI, desktop, IDE ext., SDK, iPhone mobile app | Full AI-native IDE (VS Code fork) + background cloud | Local CLI + IDE ext. + Web/Mobile/Slack/PR cloud | Cloud workspace + Devin Desktop + JetBrains/CLI |
| **Model / Provider Breadth** | Focused BYOK + local loopback Ollama (`127.0.0.1:11434`); **deliberately avoids 200-provider sprawl** | **200+ providers**, free starter models, local models | First-party + multi-model (credit/usage-metered pools) | First-party OpenAI Codex model line | Cognition-managed frontier models |
| **Mutation Isolation** | **Shadow Git worktree + WAL rollback** (live tree untouched; real conflict detection) | Interactive edits + approval prompts (repo worktree optional via user tooling) | Editor buffers / checkpoints + cloud background branches | Local approval modes or isolated cloud containers | Isolated cloud VM per session |
| **OS Sandbox & Runtime Disclosure** | Linux namespaces/`bwrap`, macOS Seatbelt, Windows WSL2/Job Object; explicit `strict` vs `degraded` disclosure + `requireStrict` | User/OS approval model; depends on host or user container | Local editor process / cloud VM for background agents | Configurable local sandbox & approval modes + cloud container | Managed cloud VM |
| **Secret Isolation (`env -i` + Proxy Auth)** | **`env -i` stripped child env** + host/proxy-injected secrets | Standard local env / provider config (operator-managed) | IDE/cloud secret settings | Scoped CLI sandbox / cloud env secrets | Cloud vault secrets injected in VM |
| **Outbound Egress Allowlist Proxy** | **Built-in `127.0.0.1` HTTP/CONNECT proxy** returning HTTP `403` pre-socket + logging every attempt | Not primary built-in runtime gate (bring your own firewall/proxy) | Cloud-managed / host network locally | Configurable network policy in CLI/cloud sandbox | Managed VM network policy |
| **Parallel Local Conflict-Checked Swarms** | **Built-in `/swarm` lanes** in isolated shadow worktrees with overlap detection + rollback | Multi-session / subagents (manual Git conflict isolation) | Background agents on separate cloud branches | Parallel cloud tasks producing PRs | Parallel cloud Devin sessions |
| **Cryptographic Proof Bundle** | **Ed25519 hash-chained `.ssanj/audit.jsonl`** bound to `diff_sha256` | Session history / logs (not Ed25519 hash-chained diff proofs) | Enterprise audit logs (vendor-hosted) | Task logs, diffs & test outputs | Session replay & PR logs (vendor-hosted) |
| **Independent Open-Source Offline Verifier** | **Yes — MIT `packages/ssanj-verify`** (exit `0` / `1` / `2`) | N/A (no cryptographic bundle) | No | No | No |
| **Stateless CI PR Verification Gate** | **Built-in `ssanj ci verify`** (`0` pass / `1` policy / `2` error) + air-gap `--allow-hosts ""` | Scriptable headless CLI | PR review bots / cloud agents | GitHub PR triggers | Devin Review / PR automation |
| **Air-Gapped / VPC Zero-Egress Fit** | **Strong** (local Ollama + empty egress allowlist + zero telemetry by default) | Good with local models (operator must enforce egress/OS sandbox) | Limited (cloud-dependent core UX) | Partial (CLI local; cloud mode requires OpenAI cloud) | Cloud-centric (enterprise deployment dependent) |
| **Ecosystem / Community Maturity** | **Early (`3.5.0`)** — small footprint, focused enterprise wedge | **Very mature** (226k+ stars, 1,091+ contributors, plugins) | **Very mature** (broad enterprise IDE adoption) | **Very mature** (OpenAI platform scale) | **Mature** (well-established cloud agent vendor) |
| **Mobile / Consumer Onboarding** | Not offered (intentionally out of scope) | **Strong** (iPhone app, desktop, free models) | Web/cloud task triggers | Web & mobile triggers | Web/Slack triggers |

---

## 4. Where SSANJ Code Targets an Enterprise Wedge

SSANJ Code is built for the specific gap between **"developer loves agent velocity"** and **"CISO signs off on autonomous writes to regulated repos"**:

1. **Verifiable containment on the customer's own hardware/VPC** — not merely "trust our managed cloud VM."
2. **Pre-merge cryptographic evidence** — every CI gate produces a signed `.ssanj/audit.jsonl` bound to the exact UTF-8 Git diff SHA-256, verified offline by an open-source MIT verifier (`ssanj-verify`) that auditors can read line by line.
3. **Zero live-tree blast radius** — shadow Git worktrees + WAL rollback + cross-lane conflict detection keep parallel agent lanes from corrupting developer state.
4. **No secret sprawl into untrusted subprocesses** — `env -i` + loopback HTTP/CONNECT egress proxy (`403` pre-socket) defend against prompt-injection exfiltration even when an agent reads malicious issues, packages, or READMEs.
5. **Drop-in instruction continuity** — `ssanj init --from-opencode` reuses existing `AGENTS.md`, `SKILL.md`, `opencode.json`, and `.mcp.json` assets instead of forcing teams to rewrite prompts from scratch.

---

## 5. Measured SSANJ Code Benchmark Baseline (`BENCHMARKS.md`)

All numbers below are **real measured outputs** copied verbatim from [`BENCHMARKS.md`](../../BENCHMARKS.md) — **no** extrapolated claims and **no** unverified vanity counts.

- **Run Timestamp (UTC):** `2026-12-24T16:59:28.558Z`
- **Version / Environment:** Captured on pre-unification `3.1.0` baseline (now unified in `3.5.0`) · Node.js `v22.23.5` · `linux-x64`
- **Mode:** `deterministic_baseline` (`ssanj_sandbox+daemon` — live `@ssanj/sandbox` AST gate & egress proxy + `@ssanj/daemon/worktree`)
- **Total Suite Runtime:** `7951.18 ms`

| Category | Tasks Passed | Total | Measured Key Result |
| --- | ---: | ---: | --- |
| `ast_policy_gate` | 8 | 8 | Blocked `8/8` synthetic dangerous payloads (`eval(atob)`, `new Function`, dynamic `data:` import, base64 `curl \| sh`, `~/.ssh/id_rsa`, `env` dump, subshell secret read, destructive `rm -rf`); `0` missed |
| `bugfix_verification` | 8 | 8 | Reproduced `8/8` failing baselines; known-good patches passed `8/8`; known-bad patches caught and rolled back `8/8` |
| `egress_proxy` | 4 | 4 | Allowlisted host returned HTTP `200` (`1` ephemeral local mock upstream); disallowed hosts returned HTTP `403` (`evil.example:443`, `169.254.169.254`, `evil-npmjs.org` & `npmjs.org.evil.example`) |
| `worktree_conflict_rollback` | 4 | 4 | Non-overlapping parallel edits merged (`0` conflicts); overlapping conflict detected & aborted cleanly; mid-run crash rollback left tree identical (`29.53 ms`); rollback latency `p50=29.25 ms`, `p95=42.94 ms`, `max=42.94 ms`, `mean=30.37 ms`, `min=27.37 ms` (`n=15`) |

### Methodological Caveats (Read Before Citing)

- **No LLM invoked:** These 24 deterministic harness checks validate **safety controls, proxy enforcement, worktree rollback, and known-good vs known-bad patch gating** — they do **not** measure autonomous LLM SWE-bench solve rates and must **not** be compared directly against LLM accuracy benchmarks published for OpenCode, Cursor, Codex, or Devin.
- **Pluggable agent evaluation:** Run `node benchmarks/run-benchmarks.mjs --agent-cmd "<cmd>"` to measure an actual API-backed agent end to end.
- **Production package wiring:** This run executed directly against `@ssanj/sandbox` and `@ssanj/daemon/worktree` (`engine_mode: ssanj_sandbox+daemon`). Re-run `npm run benchmark` on your target OS/hardware to reproduce locally.
- **Localhost mock & hardware variance:** `eg-01-allowlisted-domain` hits an ephemeral `127.0.0.1` mock upstream for offline reproducibility; Git worktree rollback latencies vary by OS, filesystem, SSD speed, and repository size.

---

## 6. When NOT to Choose SSANJ Code

Choose a peer tool instead when:

- **You want the largest open-source community, free models, 200+ providers, or a mobile app today** → Choose **OpenCode**.
- **You want the smoothest all-in-one IDE Tab autocomplete experience** → Choose **Cursor**.
- **You want managed, zero-infra cloud VMs triggered directly from Slack/Linear/PRs** → Choose **OpenAI Codex cloud** or **Devin**.
- **You are building solo prototypes with no secrets, no CI compliance requirement, and no regulated code** → The 5-layer containment overhead of SSANJ Code is unnecessary.


---

## 7. Layer 2 Paired Public-Repo Solve Suite (`hard-github-20`)

For exact real-repo paired head-to-head results against OpenCode `1.19.3` on `nvidia/nemotron-3.5-super-vl-120b-a12b` (full `4774623` run: OpenCode `7/20` vs. SSANJ `3/20`, avg `204.4 s` vs. `269.8 s`, timeouts `3/20` vs. `6/20`; post-`176945a` 8-issue reliability re-run: tied `1/8` vs. `1/8`, `superjson#353` `126s` vs. `162s`), see root [`BENCHMARKS.md`](../../BENCHMARKS.md).
