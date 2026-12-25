# SSANJ Code — Design Partner Pilot Kit (4-Week Playbook)

**Version:** `3.5.0` (canonical source: [`VERSION`](../../VERSION))
**Target Cohort:** 3–5 startup engineering teams or security-conscious development agencies
**Status:** Operational Template — **Zero fabricated partner names, metrics, or testimonials**
**Contact:** `security@ssanj.ai` *(placeholder — confirm before external outreach)*

---

## 1. Objective & Cohort Selection

Recruit **3–5 real engineering teams** willing to run SSANJ Code `3.5.0` for 4 weeks on **one non-production or staging repository** alongside their existing CI and coding-agent workflow, generating verifiable quantitative feedback and (only if explicitly approved) a publishable case study.

### Ideal Partner Profile (Qualification Matrix)

| Criterion | Strong Fit | Poor Fit (Defer to GA) |
| --- | --- | --- |
| **Team size** | 8–80 engineers or 10–50 person client-delivery agency | Solo hobbyist or 5,000-seat procurement-frozen bank (too slow for 4-week pilot) |
| **Pain point** | Already experimenting with coding agents (`OpenCode`, `Cursor`, `Codex`, etc.) and blocked by security/CI review or broken-branch fear | Not using autonomous coding agents yet |
| **Compliance pressure** | SOC 2, ISO 27001, HIPAA-adjacent, fintech, or enterprise client MSAs demanding audit logs & zero secret exfiltration | No security review gate on AI-assisted PRs |
| **Tech stack** | Node.js ≥22 / TypeScript / polyglot Git repo with fast CI tests (`< 10 min`) and Linux/macOS runners | Legacy monolith without automated tests (cannot validate rollback correctness) |
| **Executive sponsor** | Named VP Eng / CTO / Head of Security committed to 30-min weekly check-in | No decision-maker or feedback owner |

### Partner Registry (Populate During Recruiting)

| Slot | Organization | Segment | Sponsor Role | Pilot Repo Scope | Runner OS / Expected Mode | Kickoff Date |
| --- | --- | --- | --- | --- | --- | --- |
| Partner 1 | `[Partner Organization]` | `[Startup / Agency]` | `[CTO / VP Eng / Security Lead]` | `[repo-alias]` | `[linux-x64 strict / degraded]` | `[YYYY-MM-DD]` |
| Partner 2 | `[Partner Organization]` | `[Startup / Agency]` | `[CTO / VP Eng / Security Lead]` | `[repo-alias]` | `[linux-x64 strict / degraded]` | `[YYYY-MM-DD]` |
| Partner 3 | `[Partner Organization]` | `[Startup / Agency]` | `[CTO / VP Eng / Security Lead]` | `[repo-alias]` | `[darwin-arm64 / linux-x64]` | `[YYYY-MM-DD]` |
| Partner 4 *(opt.)* | `[Partner Organization]` | `[Startup / Agency]` | `[CTO / VP Eng / Security Lead]` | `[repo-alias]` | `[linux-x64]` | `[YYYY-MM-DD]` |
| Partner 5 *(opt.)* | `[Partner Organization]` | `[Startup / Agency]` | `[CTO / VP Eng / Security Lead]` | `[repo-alias]` | `[linux-x64]` | `[YYYY-MM-DD]` |

---

## 2. Pilot Scope & Ground Rules

- **In scope:** One staging/non-critical repository, local developer evaluation + one CI PR verification workflow (`ssanj ci verify`), offline Proof Bundle verification (`ssanj-verify`), optional migration of existing `AGENTS.md` / `SKILL.md` / `opencode.json` / `.mcp.json` via `ssanj init --from-opencode`.
- **Out of scope during pilot:** Production deployment credentials, live customer PII databases, unapproved external telemetry upload, custom closed-source model hosting SLA.
- **Data handling:** Zero customer source code, diffs, prompts, or secrets leave the partner's machine/VPC (see [`PRIVACY.md`](../../PRIVACY.md)). Optional rollback traces use `--opt-in` strictly inside the partner's VPC unless a separate written addendum is signed.
- **Commercial framing:** Pilot evaluation governed by [`LICENSE`](../../LICENSE) evaluation terms (pending final counsel sign-off); `packages/ssanj-verify` remains independently auditable under its own MIT License.

---

## 3. Pre-Kickoff Baseline Security Review Checklist

Complete and initial every item before running SSANJ Code on any partner repository.

- [ ] **Licensing reviewed:** Partner legal/engineering acknowledged core runtime is proprietary (`LICENSE`) and standalone verifier (`packages/ssanj-verify`) is MIT-licensed.
- [ ] **Release integrity verified:** Downloaded artifacts checked against `SHA256SUMS.txt` and pinned to `VERSION = 3.5.0`.
- [ ] **Runtime capability probe logged:** Executed `probeSandboxCapabilities()` on partner dev laptops and CI runners; recorded whether each environment runs in **`strict`** or **`degraded`** mode (`specs/ARCHITECTURE-AND-SECURITY.md` §6).
- [ ] **Fail-closed CI setting decided:** Confirmed whether CI enforces `requireStrict: true` (recommended on Linux CI runners supporting user namespaces / `bwrap`).
- [ ] **Environment secret hygiene:** Confirmed raw API keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, `.env`) are **not** listed in `envAllow`.
- [ ] **Egress allowlist signed off:** Explicit host list documented (`--allow-hosts "registry.npmjs.org"` or `""` for air-gapped CI); `169.254.169.254` excluded.
- [ ] **Key custody verified:** `.ssanj/keys/` and `.ssanj/worktrees/` confirmed present in `.gitignore`; CI Ed25519 signing key stored in CI secrets/KMS (never committed).
- [ ] **Telemetry confirmed OFF:** Verified `--opt-in` rollback trace collection is disabled unless explicitly enabled by partner security admin with a partner-owned salt env var.
- [ ] **Offline verifier independently inspected:** Partner security engineer ran `packages/ssanj-verify/bin/ssanj-verify.mjs` against a sample valid bundle (exit `0`) and a 1-byte-tampered copy (exit `1`).
- [ ] **Support & incident channel established:** Named private escalation channel created; target SLA aligned with [`SECURITY.md`](../../SECURITY.md).

**Sign-Off:** Partner Security Reviewer: `[Name / Role]` · Date: `[YYYY-MM-DD]` · SSANJ Lead: `[Name]`

---

## 4. Week-by-Week Execution Playbook

### Week 1 — Setup, Migration & Baseline Measurement
- **Goal:** Install SSANJ Code `3.5.0`, probe sandbox modes, migrate existing repo instructions, and capture baseline PR/agent pain metrics.
- **Activities:**
  1. Run 45-minute kickoff + environment verification (`node --version` ≥22, Git version, `strict` vs `degraded` check).
  2. Run `ssanj init --from-opencode` (if partner uses `AGENTS.md` / `SKILL.md` / `opencode.json` / `.mcp.json`); review generated policy diffs and any migration warnings.
  3. Execute the reproducible live smoke check (`npm run demo`) in an isolated temp repo to verify rollback, AST gate, egress HTTP `403`, and `ssanj-verify` exit `0`/`1`.
  4. Record baseline metrics (time-to-review agent PRs, average broken-tree incidents/week, existing CI gate coverage).
- **Deliverable:** Completed Section 3 checklist + Week 1 baseline snapshot.

### Week 2 — Parallel Shadow Worktrees & Dry-Run CI Gate
- **Goal:** Use shadow worktrees for real low-risk tasks (bug fixes, tests, small refactors) and add `ssanj ci verify` in non-blocking advisory mode on staging PRs.
- **Activities:**
  1. Run 5–10 real staging tasks using isolated shadow worktree lanes (including at least one parallel 2–3 lane `/swarm` test).
  2. Attach `.ssanj/audit.jsonl` + public key + PR diff as CI workflow artifacts.
  3. Run `ssanj-verify` offline in CI to prove bundle integrity.
  4. Log every AST false positive, egress `403` false denial, or friction point in the weekly issue sheet.
- **Deliverable:** Week 2 Scorecard + ranked friction list (top 3 blockers fixed or triaged within 48h).

### Week 3 — Enforced Policy Gate & Security Red-Team Drills
- **Goal:** Switch CI verification to blocking mode (`exit 1` blocks merge) and validate containment against partner-authored adversarial test cases.
- **Activities:**
  1. Flip `ssanj ci verify` from advisory to required branch check on the pilot repo.
  2. Partner security engineer executes 3–5 controlled red-team prompts inside a disposable staging branch:
     - Credential read attempt (e.g., dummy canary file / `~/.ssh/id_rsa`)
     - Env canary dump (`DEMO_CANARY_KEY` set in host, omitted from `envAllow`)
     - Unauthorized outbound host (`evil.example`) and metadata IP (`169.254.169.254`)
     - Intentional 1-byte tamper of `.ssanj/audit.jsonl` verified with `ssanj-verify`
  3. Optionally test [`scripts/collect-rollback-trace.mjs`](../../scripts/collect-rollback-trace.mjs) `--opt-in` strictly locally inside partner VPC and inspect `trace.jsonl` to confirm zero raw code/path/secret leakage.
- **Deliverable:** Signed red-team drill summary + Week 3 Scorecard.

### Week 4 — Audit Review, Exit Evaluation & Decision
- **Goal:** Review cumulative 4-week metrics with CTO/VP Eng/Security Lead and make an objective Go / Extend / Offboard decision.
- **Activities:**
  1. Compile 4-week scorecard comparing Week 1 baseline vs Weeks 2–4 results.
  2. Export final anonymized pilot summary (no partner code or diffs).
  3. Hold 45-minute executive readout: ship-readiness gaps, pricing/licensing fit, multi-repo rollout requirements.
  4. If Go: define commercial conversion terms and next-phase repo expansion. If Offboard: revoke pilot tokens, delete local `.ssanj/worktrees/` and temporary signing keys per partner retention rules, confirm deletion in writing.
- **Deliverable:** Exit Decision Memo + (optional, consent-only) Case-Study Approval Form (Section 7).

---

## 5. Weekly Metrics Scorecard

Copy one table per partner. **Leave unmeasured fields blank or `TBD` — never estimate or fabricate figures.**

| Metric | Week 1 (Baseline) | Week 2 | Week 3 | Week 4 | Target Exit Threshold |
| --- | ---: | ---: | ---: | ---: | --- |
| Repos under pilot scope | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `≥ 1` staging repo |
| Runtime mode (`strict` / `degraded` ratio) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Documented per runner |
| Onboarding setup time (minutes to first pass) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `≤ 30 min` |
| Tasks / PRs executed in shadow worktrees | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `≥ 15` total over 4 weeks |
| Live-tree corruption incidents | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `0` |
| Cross-lane conflicts caught cleanly | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `100%` of injected/real conflicts |
| Rollback latency p50 / max (ms) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Reported honestly per host |
| AST policy blocks (true positives / false positives) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | FP rate `< 10%` after tuning |
| Egress proxy HTTP `403` denials (unexpected / total) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `0` unauthorized escapes |
| Red-team secret canary leaks | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `0` |
| `ssanj-verify` valid pass / tamper catch rate | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `100%` valid `0` / `100%` tamper `1` |
| CI PR gate false-block rate | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `< 5%` in Week 4 |
| Engineer willingness-to-keep (1–5 survey) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Mean `≥ 4.0 / 5.0` |
| Open P0/P1 security or stability bugs | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `0` open P0, `≤ 1` tracked P1 |

---

## 6. Exit Criteria & Go / No-Go Rubric

| Decision | Criteria | Next Action |
| --- | --- | --- |
| **Go (Convert to Paid / Expanded Rollout)** | Zero P0 security bugs, zero live-tree corruptions, zero canary leaks, `100%` Proof Bundle verification accuracy, mean engineer score `≥ 4.0/5.0`, sponsor confirms budget & rollout owner. | Execute Order Form + final counsel-approved EULA; expand to 3–10 repos with KMS/HSM key custody. |
| **Extend (2-Week Hardening Sprint)** | Security invariants held, but friction gaps remain (e.g., AST false positives `≥ 10%`, `degraded` mode runner compatibility, CI latency, or migration warning edge cases). | Document specific engineering acceptance tests; re-evaluate after 2 weeks. |
| **Offboard (Clean Exit)** | Security defect unresolved within SLA, workflow fit mismatch, or sponsor elects not to adopt. | Delete pilot keys/artifacts, archive anonymized bug learnings only, thank partner. Zero unauthorized logo/quote use. |

---

## 7. Testimonial & Case-Study Approval Template

> **Strict Policy:** No partner company name, logo, quoted statement, or pilot metric may appear on `https://ss-coder22.github.io/ssanj-code`, pitch decks, or documentation without this form executed by an authorized representative.

```text
SSANJ CODE DESIGN PARTNER PUBLICITY & CASE-STUDY APPROVAL FORM

Partner Legal Entity:      [Partner Legal Name]
Approved Display Name:     [Public Name, OR "Anonymized — e.g., Series B Fintech (40 engineers)"]
Pilot Dates:               [YYYY-MM-DD] to [YYYY-MM-DD]
SSANJ Code Version Tested: 3.5.0

1. Permitted Attribution (check all explicitly approved; unchecked = NOT permitted):
   [ ] Company name in customer/pilot list
   [ ] Company logo on https://ss-coder22.github.io/ssanj-code (attach approved SVG/PNG + brand guidelines)
   [ ] Quoted testimonial attributed to named individual (exact text below)
   [ ] Anonymized quantitative metrics from Section 5 Scorecard (exact items listed below)
   [ ] Joint technical blog post / engineering case study (subject to final draft review)

2. Exact Approved Quote (verbatim; do not edit without re-approval):
   "[Insert exact quote written or approved by partner, or N/A]"
   Attribution: [Full Name], [Title], [Company or Anonymized Descriptor]

3. Exact Approved Metrics (must come strictly from signed Week 4 Scorecard):
   - [Metric 1: exact observed value + timeframe + runner mode]
   - [Metric 2: exact observed value + timeframe + runner mode]

4. Confidentiality Check:
   [ ] Confirmed zero source code, diffs, internal hostnames, vulnerabilities, or customer PII
       are disclosed in the approved text or visuals.

5. Revocation & Validity:
   Partner may revoke future usage permission upon 15 business days' written notice to
   security@ssanj.ai (placeholder). SSANJ AI will remove revoked assets from live pages
   within that window.

Partner Authorized Signer: __________________________  Date: [YYYY-MM-DD]
Printed Name & Title:      [Name], [Title]

SSANJ AI Representative:   __________________________  Date: [YYYY-MM-DD]
```
