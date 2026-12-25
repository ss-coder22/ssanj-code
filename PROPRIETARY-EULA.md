# SSANJ Code — Proprietary End-User License Agreement (EULA)

> **DRAFT COMMERCIAL TEMPLATE — PENDING LEGAL COUNSEL REVIEW.**
> This document states the proprietary licensing posture of **SSANJ Code** (`v3.5.0`). Before executing binding enterprise contracts, replace bracketed placeholders (`[JURISDICTION]`, `[ENTITY]`, and contact mailboxes) with counsel-approved language.

**Version:** `3.5.0`
**Effective Date:** December 25, 2026
**Licensor:** Sanjai Suri / SSANJ AI (`[LEGAL ENTITY NAME — TO BE INSERTED BY LEGAL COUNSEL]`)
**Current Hosting:** `https://ss-coder22.github.io/ssanj-code` *(custom domain cutover pending)*
**Contact:** `legal@ssanj.ai` *(placeholder pending final domain mailbox provisioning)*

---

## 1. Supersession of Stray Open-Source Notices

This Agreement expressly supersedes and revokes any accidental, stale, or erroneous open-source license notice that may have appeared in earlier drafts, static site pages, mirrors, or archives.

No prior site notice or unverified mirror grants any open-source, MIT, Apache, or other permissive license to the SSANJ Code proprietary core.

---

## 2. Proprietary Scope vs. Open-Source Verifier Exception

### 2.1 Proprietary Core — All Rights Reserved

Except for the explicitly excluded open-source component identified in Section 2.2 and third-party notices in Section 7, **SSANJ Code** — including but not limited to the core runtime and CLI (`packages/ssanj-code`, `cli/`), headless daemon and CI runner (`packages/ssanj-daemon`), OS sandbox wrapper and egress proxy (`packages/ssanj-sandbox`), OpenCode migration layer (`packages/ssanj-migrate`), TypeScript and Python SDKs (`packages/ssanj-sdk-ts`, `packages/ssanj-sdk-py`), IDE extension (`extensions/ssanj-vscode` / `ssanj-code-acp`), packaging scripts, schemas, specifications, documentation, UI assets, trademarks, and brand assets — is **proprietary, confidential, and closed-source software**.

**Copyright © 2026 Sanjai Suri / SSANJ AI. All Rights Reserved.**

### 2.2 Standalone Open-Source Verifier Exception (`packages/ssanj-verify`)

The standalone Proof Bundle verifier located at `packages/ssanj-verify/` is **separately licensed under the MIT License** (see [`packages/ssanj-verify/LICENSE`](./packages/ssanj-verify/LICENSE)) so that enterprise security teams, auditors, and regulators can independently inspect, compile, and run cryptographic verification of `.ssanj/audit.jsonl` Proof Bundles offline without relying on the proprietary runtime.

The MIT License on `packages/ssanj-verify` applies **solely** to files inside `packages/ssanj-verify/` and does not extend to, relicense, or encumber any other package, binary, extension, or asset in SSANJ Code.

### 2.3 Decoupled Optional Utilities

Non-core companion utilities and legacy helpers documented in [`legacy-plugins/README.md`](./legacy-plugins/README.md) are excluded from the core SSANJ Code product and are not covered by this Agreement unless licensed separately.

---

## 3. License Grant (Evaluation & Commercial)

Subject to your compliance with this Agreement and payment of any applicable fees under an executed Order Form or commercial subscription:

1. **Individual Evaluation License:** Individual developers may download and execute one unmodified copy locally on their workstation solely for personal evaluation, non-commercial testing, and local development.
2. **Design-Partner Pilot License:** For authorized design-partner evaluations, SSANJ AI grants a limited, non-exclusive, non-transferable, revocable, royalty-free license to install and run SSANJ Code internally solely to evaluate its functionality and security controls for the evaluation term specified in writing.
3. **Commercial Subscription License:** Upon execution of an Order Form, SSANJ AI grants a limited, non-exclusive, non-transferable, non-sublicensable license for the authorized number of seats, runners, or environments to install and use SSANJ Code strictly for your internal software engineering and CI/CD operations.

---

## 4. Restrictions

Unless expressly authorized in writing by SSANJ AI (or permitted by applicable mandatory law or the MIT License for `packages/ssanj-verify` alone), you shall not:

1. Copy, modify, adapt, translate, or create derivative works of the proprietary components of SSANJ Code.
2. Reverse engineer, decompile, disassemble, or otherwise attempt to derive the source code or internal trade secrets of any proprietary binary or artifact.
3. Distribute, resell, rent, lease, sublicense, publish, or make SSANJ Code available to third parties as a standalone product, managed service, or hosted API.
4. Remove, obscure, or alter any proprietary, copyright, trademark, or attribution notices, or re-label the proprietary core under an open-source license.
5. Bypass, tamper with, or disable license checks or cryptographic attribution markers on distributed binaries.

---

## 5. Customer Data & Local-First Operation

SSANJ Code operates local-first inside your workstation, runner, or VPC. You retain all right, title, and interest in your source code, Git repositories, diffs, prompts, policies, and generated Proof Bundles. Data handling and opt-in telemetry rules are governed by [`PRIVACY.md`](./PRIVACY.md).

---

## 6. Intellectual Property

Sanjai Suri / SSANJ AI and its licensors retain all right, title, and interest, including all copyrights, patents, trade secrets, trademarks, and other intellectual property rights, in and to SSANJ Code and all proprietary components thereof. All rights not expressly granted in this Agreement are reserved.

---

## 7. Third-Party Components

SSANJ Code targets standard Node.js runtime environments and interacts with user-configured tools (such as Git, OS containment primitives, and user-chosen model providers). Third-party open-source assets bundled with documentation remain governed solely by their own licenses:

- **Inter Typeface** — SIL Open Font License 1.1 (`docs/inter-license.txt`)
- **Lucide Icons** — MIT License (icons only)

---

## 8. Disclaimer of Warranties

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, SSANJ CODE IS PROVIDED **"AS IS"** AND **"AS AVAILABLE,"** WITHOUT WARRANTY OF ANY KIND, EXPRESS, IMPLIED, OR STATUTORY, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE, OR NON-INFRINGEMENT. SSANJ AI DOES NOT WARRANT THAT EXECUTION WILL BE UNINTERRUPTED, ERROR-FREE, OR IMMUNE FROM HOST KERNEL OR CONFIGURATION VULNERABILITIES.

---

## 9. Limitation of Liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, IN NO EVENT SHALL SSANJ AI BE LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, EXEMPLARY, OR PUNITIVE DAMAGES, OR ANY LOSS OF PROFITS, REVENUE, DATA, OR GOODWILL, ARISING OUT OF OR RELATED TO THIS AGREEMENT OR USE OF SSANJ CODE. EXCEPT WHERE PROHIBITED BY LAW OR OTHERWISE SPECIFIED IN A SIGNED ENTERPRISE ORDER FORM, SSANJ AI'S AGGREGATE LIABILITY SHALL NOT EXCEED THE AMOUNTS ACTUALLY PAID BY YOU FOR SSANJ CODE IN THE TWELVE (12) MONTHS PRECEDING THE CLAIM (OR USD \$100 FOR NO-FEE EVALUATIONS).

---

## 10. Term and Termination

This Agreement remains in effect until terminated. SSANJ AI may terminate your license immediately upon written notice if you materially breach this Agreement and fail to cure within thirty (30) days (or immediately for willful IP or redistribution breaches). Upon termination, you must cease using and destroy all copies of proprietary SSANJ Code components. Sections 1, 2, 4, 5, 6, 8, 9, and 11 survive termination.

---

## 11. Governing Law & Disputes (Placeholder)

This Agreement shall be governed by and construed in accordance with the laws of **[JURISDICTION — TO BE INSERTED BY LEGAL COUNSEL]**, without regard to conflict-of-laws principles, and any disputes shall be subject to the exclusive jurisdiction of the courts located in **[VENUE — TO BE INSERTED BY LEGAL COUNSEL]**.

---

## 12. Contact

For commercial licensing, enterprise Order Forms, custom redistribution permissions, or legal inquiries, contact `legal@ssanj.ai` *(placeholder pending final domain mailbox provisioning)*.
