// Copyright (c) 2026 Sanjai Suri. All Rights Reserved.
// Canonical Proof Bundle Writer for SSANJ Code v3.5.0.
// Dynamically wraps @ssanj/verify (packages/ssanj-verify/src/index.mjs) to emit
// Ed25519-signed hash-chained audit.jsonl, public.pem, patch.diff, and report.json.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

let cachedVerifyPkg = null;

/**
 * Dynamically imports @ssanj/verify from the workspace monorepo package.
 */
export async function loadVerifyPackage() {
  if (cachedVerifyPkg) return cachedVerifyPkg;
  try {
    const mod = await import("../packages/ssanj-verify/src/index.mjs");
    if (
      typeof mod?.createAuditChain !== "function" ||
      typeof mod?.generateSigningKeyPair !== "function" ||
      typeof mod?.sha256Hex !== "function"
    ) {
      throw new Error("@ssanj/verify package is missing expected exports (createAuditChain, generateSigningKeyPair, sha256Hex).");
    }
    cachedVerifyPkg = mod;
    return cachedVerifyPkg;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to load @ssanj/verify from ../packages/ssanj-verify/src/index.mjs: ${msg}`);
  }
}

function sanitizeRunId(raw) {
  const cleaned = String(raw || "")
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || `run-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
}

function normalizeEgressLog(entries) {
  if (!Array.isArray(entries)) return [];
  const out = [];
  for (const e of entries) {
    if (!e || typeof e !== "object") continue;
    const host = String(e.host || e.hostname || "").trim();
    if (!host) continue;
    const rec = {
      host,
      allowed: Boolean(e.allowed),
      status: Number.isInteger(e.status) && e.status >= 0 && e.status <= 599 ? e.status : (e.allowed ? 200 : 403),
    };
    if (Number.isInteger(e.port) && e.port >= 1 && e.port <= 65535) rec.port = e.port;
    if (typeof e.reason === "string" && e.reason.length > 0) rec.reason = e.reason;
    out.push(rec);
  }
  return out;
}

/**
 * Buffers audit events (including policy_violation and egress telemetry) during a run,
 * then writes a canonical Ed25519-signed Proof Bundle passing @ssanj/verify strictly.
 */
export class ProofWriter {
  constructor({ workspaceRoot, runId = null, bundleOut = null, keyPair = null } = {}) {
    this.workspaceRoot = path.resolve(workspaceRoot || process.cwd());
    this.runId = sanitizeRunId(runId);
    this.bundleOut = bundleOut ? path.resolve(bundleOut) : null;
    this.keyPair = keyPair;
    this.bufferedEvents = [];
    this.policyViolations = [];
    this.egressLog = [];
  }

  getBundleDir() {
    return this.bundleOut || path.join(this.workspaceRoot, ".ssanj", "bundles", this.runId);
  }

  recordEvent({ action, astVerdict = null, egressLog = [], timestamp = undefined } = {}) {
    const cleanAction = String(action || "tool_event").trim() || "tool_event";
    const verdict = astVerdict && typeof astVerdict === "object"
      ? {
          allowed: Boolean(astVerdict.allowed),
          engine: String(astVerdict.engine || "ssanj-cli"),
          findings: Array.isArray(astVerdict.findings)
            ? astVerdict.findings.filter((f) => f && typeof f === "object" && !Array.isArray(f))
            : [],
          ...(typeof astVerdict.riskLevel === "string" && ["low", "medium", "high", "critical"].includes(astVerdict.riskLevel)
            ? { riskLevel: astVerdict.riskLevel }
            : {}),
        }
      : { allowed: true, engine: "ssanj-cli", findings: [] };

    const normEgress = normalizeEgressLog(egressLog);
    if (normEgress.length > 0) {
      this.egressLog.push(...normEgress);
    }

    this.bufferedEvents.push({
      action: cleanAction,
      ast_verdict: verdict,
      egress_log: normEgress,
      ...(timestamp ? { timestamp } : {}),
    });
  }

  recordPolicyViolation(violation = {}) {
    const entry = {
      ruleId: String(violation.ruleId || "PROTECTED_PATH_WRITE"),
      severity: String(violation.severity || "high"),
      relPath: String(violation.relPath || ""),
      matchedPattern: String(violation.matchedPattern || ""),
      message: String(violation.message || "Blocked policy violation."),
      timestamp: violation.timestamp || new Date().toISOString(),
    };
    this.policyViolations.push(entry);
    this.recordEvent({
      action: "policy_violation",
      timestamp: entry.timestamp,
      astVerdict: {
        allowed: false,
        engine: "protected-paths",
        riskLevel: "high",
        findings: [entry],
      },
      egressLog: [],
    });
  }

  recordEgressEntries(entries = []) {
    const norm = normalizeEgressLog(entries);
    if (norm.length > 0) this.egressLog.push(...norm);
  }

  /**
   * Finalizes the hash-chained Ed25519 audit log and writes:
   *   - audit.jsonl
   *   - public.pem
   *   - patch.diff
   *   - report.json
   */
  async writeBundle({
    diffText = "",
    changedFiles = [],
    score = 0,
    locked = true,
    reasons = [],
    statusPill = null,
    tests = null,
    lspErrors = 0,
    astViolations = 0,
    adversarial = null,
    sandboxMode = "degraded (worktree+proxy)",
    version = "3.5.0",
    verifyLoader = loadVerifyPackage,
  } = {}) {
    const verifyPkg = await verifyLoader();
    const kp = this.keyPair || verifyPkg.generateSigningKeyPair();
    this.keyPair = kp;

    const exactDiff = typeof diffText === "string" ? diffText : String(diffText || "");
    const diffSha256 = verifyPkg.sha256Hex(exactDiff);
    const hasChanges = Array.isArray(changedFiles) && changedFiles.length > 0;

    // Preserve Track A honest empty-diff rules
    const effectiveScore = hasChanges ? Number(score || 0) : 0;
    const effectiveLocked = hasChanges ? Boolean(locked) : true;
    const effectiveReasons = hasChanges
      ? (Array.isArray(reasons) ? [...reasons] : [])
      : ["No files staged in shadow worktree — nothing verified."];
    const effectiveStatusPill = !hasChanges
      ? "NO CHANGES · 0/100"
      : (statusPill || (effectiveLocked ? `HARD LOCK · ${effectiveScore}/100` : `GREEN · ${effectiveScore}/100`));

    const testsReport = tests && typeof tests === "object"
      ? {
          ran: Boolean(tests.ran ?? (tests.exitCode !== null && tests.exitCode !== undefined)),
          ok: tests.ok === undefined ? null : Boolean(tests.ok),
          exitCode: tests.exitCode === undefined ? null : tests.exitCode,
          cmd: tests.cmd ? String(tests.cmd) : null,
          label: tests.label
            ? String(tests.label)
            : tests.exitCode === 0
              ? "exit 0"
              : tests.exitCode !== null && tests.exitCode !== undefined
                ? `exit ${tests.exitCode}`
                : "not run",
        }
      : { ran: false, ok: null, exitCode: null, cmd: null, label: "not run" };

    const chain = verifyPkg.createAuditChain({
      privateKeyPem: kp.privateKeyPem,
      keyId: kp.keyId,
    });

    for (const ev of this.bufferedEvents) {
      chain.append({
        action: ev.action,
        ast_verdict: ev.ast_verdict,
        egress_log: ev.egress_log,
        diff_sha256: diffSha256,
        ...(ev.timestamp ? { timestamp: ev.timestamp } : {}),
      });
    }

    const adversarialFindings = Array.isArray(adversarial?.findings) ? adversarial.findings : [];
    const finalAllowed =
      hasChanges &&
      Number(astViolations || 0) === 0 &&
      Number(lspErrors || 0) === 0 &&
      this.policyViolations.length === 0 &&
      adversarial?.status !== "FAIL";

    chain.append({
      action: hasChanges ? "proof_bundle_finalized" : "proof_bundle_no_changes",
      ast_verdict: {
        allowed: finalAllowed,
        engine: "ssanj-proof-writer",
        riskLevel: finalAllowed ? "low" : (this.policyViolations.length > 0 || Number(astViolations || 0) > 0 || adversarial?.status === "FAIL" ? "high" : "medium"),
        findings: adversarialFindings.slice(0, 50),
      },
      egress_log: normalizeEgressLog(this.egressLog),
      diff_sha256: diffSha256,
    });

    const summary = chain.finalize();
    const auditJsonl = chain.toJsonl();
    const bundleDir = this.getBundleDir();
    fs.mkdirSync(bundleDir, { recursive: true });

    const auditPath = path.join(bundleDir, "audit.jsonl");
    const pubkeyPath = path.join(bundleDir, "public.pem");
    const diffPath = path.join(bundleDir, "patch.diff");
    const reportPath = path.join(bundleDir, "report.json");

    const report = {
      schemaVersion: "3.5.0",
      version,
      runId: this.runId,
      createdAt: new Date().toISOString(),
      keyId: kp.keyId,
      headHash: summary.headHash,
      eventCount: summary.eventCount,
      diffSha256,
      hasChanges,
      score: effectiveScore,
      statusPill: effectiveStatusPill,
      locked: effectiveLocked,
      reasons: effectiveReasons,
      sandboxMode,
      changedFiles: Array.isArray(changedFiles) ? changedFiles : [],
      lspErrors: Number(lspErrors || 0),
      astViolations: Number(astViolations || 0),
      tests: testsReport,
      adversarial: adversarial || {
        status: "PASS",
        findings: [],
        mutation_score: null,
        mutations_attempted: 0,
        mutations_killed: 0,
      },
      policyViolations: this.policyViolations,
      egressEventCount: this.egressLog.length,
      bundleDir,
    };

    fs.writeFileSync(auditPath, auditJsonl, "utf8");
    fs.writeFileSync(pubkeyPath, kp.publicKeyPem, "utf8");
    fs.writeFileSync(diffPath, exactDiff, "utf8");
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n", "utf8");

    return {
      bundleDir,
      auditPath,
      pubkeyPath,
      diffPath,
      reportPath,
      auditJsonl,
      publicKeyPem: kp.publicKeyPem,
      headHash: summary.headHash,
      keyId: kp.keyId,
      eventCount: summary.eventCount,
      diffSha256,
      report,
    };
  }
}

/**
 * Convenience helper for writing a canonical Proof Bundle in one call.
 */
export async function writeProofBundle({ workspaceRoot, runId, bundleOut = null, keyPair = null, ...bundleOpts } = {}) {
  const writer = new ProofWriter({ workspaceRoot, runId, bundleOut, keyPair });
  return writer.writeBundle(bundleOpts);
}
