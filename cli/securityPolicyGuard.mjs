// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Core local security & proprietary-boundary enforcement primitives for SSANJ Code (Phases 02, 04, 05, 06, 07, 08).

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export function sha256(input) {
  return crypto.createHash("sha256").update(String(input ?? "")).digest("hex");
}

/**
 * SEC-02-04: Fail-closed startup/binding validator. Never falls back to static tokens or paid routes.
 */
export function validateRequiredBindings(envObj, requiredNames) {
  const missing = [];
  for (const name of requiredNames) {
    const val = envObj && envObj[name];
    if (val === undefined || val === null || String(val).trim() === "") {
      missing.push(name);
    }
  }
  if (missing.length > 0) {
    return {
      ok: false,
      status: 503,
      code: "SERVICE_UNAVAILABLE_MISSING_BINDING",
      missingNames: missing,
      message: `Affected route disabled: ${missing.length} required binding(s) not configured.`,
    };
  }
  return { ok: true, status: 200, missingNames: [] };
}

/**
 * SEC-04-04 / SEC-04-05 / SEC-04-06: Atomic spend reservation, idempotency, global ceiling, and zero-paid-fallback pause.
 */
export class AtomicSpendLedger {
  constructor({ globalCeilingCents = 1000, zeroPaidFallback = true, paused = false } = {}) {
    this.globalCeilingCents = globalCeilingCents;
    this.zeroPaidFallback = zeroPaidFallback;
    this.paused = paused;
    this.spentCents = 0;
    this.reservedCents = 0;
    this.tenantBalances = new Map();
    this.idempotency = new Map();
  }

  setTenantBudget(tenantId, budgetCents) {
    this.tenantBalances.set(tenantId, { budgetCents, spentCents: 0, reservedCents: 0 });
  }

  setPaused(flag) {
    this.paused = Boolean(flag);
  }

  reserve({ actorId, tenantId, projectId, operation, idempotencyKey, worstCaseCents, isPaidRoute = true }) {
    if (isPaidRoute && (this.paused || this.zeroPaidFallback)) {
      return { ok: false, code: this.paused ? "SPEND_PAUSED" : "ZERO_PAID_FALLBACK_ACTIVE" };
    }
    const idemScope = `${actorId}:${tenantId}:${projectId}:${operation}:${idempotencyKey}`;
    if (this.idempotency.has(idemScope)) {
      const existing = this.idempotency.get(idemScope);
      return { ok: true, idempotentReplay: true, reservationId: idemScope, state: existing.state, reservedCents: existing.reservedCents };
    }
    const tenant = this.tenantBalances.get(tenantId);
    if (!tenant) return { ok: false, code: "UNKNOWN_TENANT" };
    const cost = Math.max(0, Number(worstCaseCents) || 0);
    if (this.spentCents + this.reservedCents + cost > this.globalCeilingCents) {
      return { ok: false, code: "GLOBAL_CEILING_EXCEEDED" };
    }
    if (tenant.spentCents + tenant.reservedCents + cost > tenant.budgetCents) {
      return { ok: false, code: "TENANT_QUOTA_EXCEEDED" };
    }
    this.reservedCents += cost;
    tenant.reservedCents += cost;
    this.idempotency.set(idemScope, { state: "PENDING", tenantId, reservedCents: cost, settledCents: 0 });
    return { ok: true, idempotentReplay: false, reservationId: idemScope, reservedCents: cost };
  }

  reconcile(reservationId, actualCents) {
    const rec = this.idempotency.get(reservationId);
    if (!rec) return { ok: false, code: "UNKNOWN_RESERVATION" };
    if (rec.state === "SETTLED") return { ok: true, idempotentReplay: true, settledCents: rec.settledCents };
    const actual = Math.min(rec.reservedCents, Math.max(0, Number(actualCents) || 0));
    const tenant = this.tenantBalances.get(rec.tenantId);
    this.reservedCents -= rec.reservedCents;
    this.spentCents += actual;
    if (tenant) {
      tenant.reservedCents -= rec.reservedCents;
      tenant.spentCents += actual;
    }
    rec.state = "SETTLED";
    rec.settledCents = actual;
    return { ok: true, idempotentReplay: false, settledCents: actual };
  }
}

/**
 * SEC-05-03: Cryptographically bound, single-use human approval store.
 */
export class BoundHumanApprovalStore {
  constructor() {
    this.grants = new Map();
  }

  issue({ actorId, action, args, resourceRevision, destination, policyRevision, ttlMs = 60_000 }) {
    const tokenId = crypto.randomUUID();
    const bindingDigest = sha256(JSON.stringify({ actorId, action, args, resourceRevision, destination, policyRevision }));
    this.grants.set(tokenId, { bindingDigest, expiresAt: Date.now() + ttlMs, consumed: false });
    return tokenId;
  }

  consume(tokenId, { actorId, action, args, resourceRevision, destination, policyRevision }) {
    const grant = this.grants.get(tokenId);
    if (!grant) return { ok: false, code: "APPROVAL_NOT_FOUND" };
    if (grant.consumed) return { ok: false, code: "APPROVAL_ALREADY_CONSUMED" };
    if (Date.now() > grant.expiresAt) return { ok: false, code: "APPROVAL_EXPIRED" };
    const digest = sha256(JSON.stringify({ actorId, action, args, resourceRevision, destination, policyRevision }));
    if (!crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(grant.bindingDigest))) {
      return { ok: false, code: "APPROVAL_BINDING_MISMATCH" };
    }
    grant.consumed = true;
    return { ok: true };
  }
}

/**
 * SEC-05-05 / SEC-06-02: Realpath-checked workspace boundary rejecting symlink/traversal escapes and protected paths.
 */
export class WorkspacePathBoundary {
  constructor(workspaceRoot, protectedPatterns = [/^\.git[\\/]/, /^\.env(\.|$)/i, /^\.ssanj[\\/]policy/i, /USER_NOTES\.md$/i]) {
    this.workspaceRoot = fs.realpathSync(workspaceRoot);
    this.protectedPatterns = protectedPatterns;
  }

  resolveSafeWrite(candidateRelOrAbs) {
    const resolved = path.resolve(this.workspaceRoot, candidateRelOrAbs);
    const parentDir = path.dirname(resolved);
    let realParent;
    try {
      realParent = fs.realpathSync(parentDir);
    } catch {
      return { ok: false, code: "PARENT_MISSING" };
    }
    const relFromRoot = path.relative(this.workspaceRoot, realParent);
    if (relFromRoot.startsWith("..") || path.isAbsolute(relFromRoot)) {
      return { ok: false, code: "OUTSIDE_WORKSPACE_ROOT" };
    }
    let finalTarget = path.join(realParent, path.basename(resolved));
    if (fs.existsSync(finalTarget)) {
      const realLeaf = fs.realpathSync(finalTarget);
      const leafRel = path.relative(this.workspaceRoot, realLeaf);
      if (leafRel.startsWith("..") || path.isAbsolute(leafRel)) {
        return { ok: false, code: "SYMLINK_ESCAPE_BLOCKED" };
      }
      finalTarget = realLeaf;
    }
    const workspaceRel = path.relative(this.workspaceRoot, finalTarget);
    for (const rx of this.protectedPatterns) {
      if (rx.test(workspaceRel)) {
        return { ok: false, code: "PROTECTED_PATH_BLOCKED", workspaceRel };
      }
    }
    return { ok: true, resolvedPath: finalTarget, workspaceRel };
  }
}

/**
 * SEC-05-01 / SEC-05-02 / SEC-05-04: Default-deny tool & MCP policy gate with instruction/content separation.
 */
export class ToolAndMcpPolicyGate {
  constructor() {
    this.registeredTools = new Map();
    this.mcpGrants = new Map();
  }

  registerTool(name, { readOnly = false, validateArgs = () => true } = {}) {
    this.registeredTools.set(name, { readOnly, validateArgs });
  }

  grantMcp(serverId, capabilities) {
    this.mcpGrants.set(serverId, new Set(capabilities));
  }

  revokeMcp(serverId) {
    this.mcpGrants.delete(serverId);
  }

  authorize({ toolName, args, source = "user", mcpServerId = null, approvalResult = null }) {
    if (source === "content") return { ok: false, code: "UNTRUSTED_CONTENT_CANNOT_EXECUTE" };
    const spec = this.registeredTools.get(toolName);
    if (!spec) return { ok: false, code: "UNKNOWN_TOOL_DENIED" };
    if (!spec.validateArgs(args)) return { ok: false, code: "INVALID_ARGUMENTS" };
    if (mcpServerId) {
      const caps = this.mcpGrants.get(mcpServerId);
      if (!caps || !caps.has(toolName)) return { ok: false, code: "MCP_GRANT_DENIED_OR_REVOKED" };
    }
    if (!spec.readOnly && (!approvalResult || approvalResult.ok !== true)) {
      return { ok: false, code: "HUMAN_APPROVAL_REQUIRED" };
    }
    return { ok: true };
  }
}

/**
 * SEC-05-06 / SEC-04-03: Tenant-isolated Project DNA store separating proposed vs approved rules and enforcing deletion.
 */
export class ProjectDnaStore {
  constructor() {
    this.rules = new Map();
  }

  propose({ tenantId, projectId, ruleText, provenance }) {
    const ruleId = crypto.randomUUID();
    this.rules.set(ruleId, { ruleId, tenantId, projectId, ruleText, provenance, status: "proposed", deleted: false });
    return ruleId;
  }

  approve(ruleId, { tenantId, approverRole }) {
    const r = this.rules.get(ruleId);
    if (!r || r.tenantId !== tenantId) return { ok: false, code: "NOT_FOUND" };
    if (approverRole !== "owner" && approverRole !== "maintainer") return { ok: false, code: "FORBIDDEN" };
    r.status = "approved";
    return { ok: true };
  }

  delete(ruleId, { tenantId }) {
    const r = this.rules.get(ruleId);
    if (!r || r.tenantId !== tenantId) return { ok: false, code: "NOT_FOUND" };
    r.deleted = true;
    return { ok: true };
  }

  listEffective({ tenantId, projectId }) {
    return [...this.rules.values()].filter(
      (r) => !r.deleted && r.status === "approved" && r.tenantId === tenantId && r.projectId === projectId
    );
  }
}

/**
 * SEC-06-01 & SEC-06-03: Structured minimal-env sandbox runner & owned process-group tree termination.
 * Fails closed into REVIEW_ONLY_NO_SANDBOX when OS isolation is unavailable.
 */
export function buildMinimalEnv(disposableHome) {
  return {
    PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
    HOME: disposableHome,
    TMPDIR: disposableHome,
    LANG: "C.UTF-8",
    SSANJ_SANDBOX: "1",
  };
}

export function killOwnedProcessTree(pid) {
  if (!pid || pid <= 0) return;
  try {
    if (process.platform !== "win32") {
      // Negative PID targets the entire detached POSIX process group created by detached:true
      process.kill(-pid, "SIGTERM");
      setTimeout(() => {
        try { process.kill(-pid, "SIGKILL"); } catch {}
      }, 150).unref();
    } else {
      spawn("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore", shell: false });
    }
  } catch {
    try { process.kill(pid, "SIGKILL"); } catch {}
  }
}

export async function runInRestrictedRunner({
  command,
  args = [],
  workspaceDir,
  sandboxAvailable = true,
  approvedExecutables = new Set([process.execPath, "node", "python3"]),
  timeoutMs = 5000,
  signal = null,
}) {
  if (!sandboxAvailable) {
    return {
      ok: false,
      code: "REVIEW_ONLY_NO_SANDBOX",
      status: "UNAVAILABLE_SANDBOX",
      message: "OS isolation is unavailable; execution disabled (review-only mode).",
    };
  }
  if (!approvedExecutables.has(command)) {
    return { ok: false, code: "UNAPPROVED_EXECUTABLE_DENIED" };
  }
  const realWs = fs.realpathSync(workspaceDir);
  const disposableHome = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-sbx-home-"));
  const env = buildMinimalEnv(disposableHome);

  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: realWs,
      env,
      shell: false,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    let finished = false;
    let terminatedReason = null;

    child.stdout.on("data", (d) => { stdout += d.toString("utf8").slice(0, 65536); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8").slice(0, 65536); });

    const cleanup = () => {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      try { fs.rmSync(disposableHome, { recursive: true, force: true }); } catch {}
    };

    const onAbort = () => {
      if (finished) return;
      terminatedReason = "CANCELLED";
      killOwnedProcessTree(child.pid);
    };
    if (signal) {
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort, { once: true });
    }

    const timer = setTimeout(() => {
      if (finished) return;
      terminatedReason = "TIMEOUT";
      killOwnedProcessTree(child.pid);
    }, timeoutMs);

    child.on("close", (code, sig) => {
      if (finished) return;
      finished = true;
      cleanup();
      resolve({
        ok: code === 0 && !terminatedReason,
        exitCode: code,
        signal: sig,
        terminatedReason,
        pid: child.pid,
        stdout,
        stderr,
      });
    });

    child.on("error", (err) => {
      if (finished) return;
      finished = true;
      cleanup();
      resolve({ ok: false, code: "SPAWN_ERROR", message: err.message });
    });
  });
}

/**
 * SEC-05-08 / SEC-02-08 / SEC-08-03: Selective undo preserving human edits & sanitized log/support records.
 */
export function safeSelectiveUndo(filePath, { preAgentContent, expectedPostAgentSha256 }) {
  const current = fs.readFileSync(filePath, "utf8");
  const currentSha = sha256(current);
  if (currentSha !== expectedPostAgentSha256) {
    return { ok: false, code: "HUMAN_EDIT_CONFLICT_PRESERVED", currentSha };
  }
  fs.writeFileSync(filePath, preAgentContent, "utf8");
  return { ok: true, restoredSha: sha256(preAgentContent) };
}

const REDACT_KEYS = /authorization|cookie|token|secret|api[_-]?key|password|prompt|clipboard|screenshot|fileContent/i;

export function sanitizeRecord(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (REDACT_KEYS.test(k)) continue;
    if (typeof v === "string") {
      out[k] = v
        .replace(/\/home\/[^/\s]+/g, "/home/<redacted>")
        .replace(/[A-Za-z]:\\Users\\[^\\\s]+/g, "C:\\Users\\<redacted>")
        .replace(/\?[^\s]+/g, "?<redacted>")
        .replace(/\b(SSANJ_SYNTHETIC_[A-Z0-9_]+|gsk_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_]+)\b/g, "[REDACTED]")
        .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]");
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      out[k] = sanitizeRecord(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * SEC-08-04: Tamper-evident local hash chain + independent external sink checkpoint with explicit outage visibility.
 */
export class TamperEvidentAuditPipeline {
  constructor({ externalSink = null } = {}) {
    this.externalSink = externalSink;
    this.chain = [];
    this.lastHash = "GENESIS";
    this.pendingCheckpoints = [];
  }

  async record(rawEvent) {
    const clean = sanitizeRecord(rawEvent);
    const entry = {
      seq: this.chain.length + 1,
      ts: new Date().toISOString(),
      prevHash: this.lastHash,
      event: clean,
    };
    entry.hash = sha256(JSON.stringify(entry));
    this.lastHash = entry.hash;
    this.chain.push(entry);

    if (!this.externalSink) {
      this.pendingCheckpoints.push(entry.hash);
      return {
        localRecorded: true,
        independentVerification: "LOCAL_ONLY_NO_EXTERNAL_SINK",
        hash: entry.hash,
      };
    }

    try {
      await this.externalSink.append({ seq: entry.seq, ts: entry.ts, hash: entry.hash, prevHash: entry.prevHash });
      return {
        localRecorded: true,
        independentVerification: "CONFIRMED",
        hash: entry.hash,
      };
    } catch {
      this.pendingCheckpoints.push(entry.hash);
      return {
        localRecorded: true,
        independentVerification: "DEGRADED_SINK_UNAVAILABLE",
        hash: entry.hash,
      };
    }
  }
}

/**
 * SEC-08-05: Threshold-based local alert router (zero external delivery in test mode).
 */
export class AlertRouter {
  constructor({ sink, thresholds = { policyDenials: 3, crossTenantDenials: 1, quotaExhausted: 1 } } = {}) {
    this.sink = sink;
    this.thresholds = thresholds;
    this.counts = { policyDenials: 0, crossTenantDenials: 0, quotaExhausted: 0 };
  }

  emit(category, details = {}) {
    const clean = sanitizeRecord(details);
    if (category in this.counts) {
      this.counts[category] += 1;
      if (this.counts[category] >= this.thresholds[category]) {
        const alert = { severity: category === "crossTenantDenials" ? "CRITICAL" : "HIGH", category, count: this.counts[category], details: clean };
        if (this.sink) this.sink(alert);
        return { triggered: true, alert };
      }
    }
    return { triggered: false };
  }
}

/**
 * SEC-07-06: Publisher & channel update verifier retaining current version on failure.
 */
export function verifyUpdateManifest(manifest, { expectedPublisher, expectedChannel, expectedProduct, currentVersion }) {
  if (!manifest || manifest.publisher !== expectedPublisher) {
    return { ok: false, code: "PUBLISHER_MISMATCH", activeVersion: currentVersion };
  }
  if (manifest.channel !== expectedChannel || manifest.product !== expectedProduct) {
    return { ok: false, code: "CHANNEL_OR_PRODUCT_MISMATCH", activeVersion: currentVersion };
  }
  if (!manifest.signatureValid) {
    return { ok: false, code: "INVALID_SIGNATURE", activeVersion: currentVersion };
  }
  if (String(manifest.version).localeCompare(String(currentVersion), undefined, { numeric: true }) <= 0) {
    return { ok: false, code: "DOWNGRADE_OR_STALE_REJECTED", activeVersion: currentVersion };
  }
  return { ok: true, activeVersion: manifest.version };
}
