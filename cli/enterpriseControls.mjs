#!/usr/bin/env node
/**
 * SSANJ Code — Phase 07 Enterprise Controls Engine
 *
 * Implements server-side tenant isolation, RBAC (Owner/Admin/Developer/Viewer/Auditor/Service),
 * SSO identity binding & offboarding revocation, central model/tool/budget policy enforcement,
 * isolated usage ledger with atomic reservations, immutable audit log (code-free metadata),
 * deletion/restore-with-reapplied-restrictions, and crash-report sanitization.
 *
 * Preserves existing personal workspaces and places team controls behind reversible feature flags.
 */
import crypto from "node:crypto";

export const ROLES = Object.freeze({
  OWNER: "Owner",
  ADMIN: "Admin",
  DEVELOPER: "Developer",
  VIEWER: "Viewer",
  AUDITOR: "Auditor",
  SERVICE: "Service",
});

const ROLE_PERMISSIONS = {
  // Admin is intentionally separated from unrestricted repository source access (07B)
  [ROLES.OWNER]: new Set(["org:manage", "org:transfer_owner", "member:manage", "policy:manage", "audit:read", "repo:read", "repo:write", "job:run", "chat:read", "chat:write"]),
  [ROLES.ADMIN]: new Set(["member:manage", "policy:manage", "workspace:manage", "audit:read"]),
  [ROLES.DEVELOPER]: new Set(["repo:read", "repo:write", "job:run", "chat:read", "chat:write", "mcp:read", "mcp:write", "verify:run"]),
  [ROLES.VIEWER]: new Set(["repo:read", "chat:read"]),
  [ROLES.AUDITOR]: new Set(["audit:read"]),
  [ROLES.SERVICE]: new Set(["service:job"]),
};

const SECRET_RE = /(SSANJ_SYNTHETIC_[A-Z0-9_]+|gsk_[A-Za-z0-9_]+|Bearer\s+[A-Za-z0-9._-]+|\/home\/[^\s'"]+|C:\\Users\\[^\s'"]+)/g;

export function sanitizeCrashPayload(rawText) {
  return String(rawText || "").replace(SECRET_RE, "[REDACTED]");
}

export class EnterpriseControlPlane {
  constructor(options = {}) {
    this.buildId = options.buildId || "ssanj-rc-07";
    this.teamFeaturesEnabled = options.teamFeaturesEnabled ?? true;
    this.analyticsEnabled = options.analyticsEnabled ?? true;
    this.policyServiceAvailable = true;
    this.policyRevision = 1;
    this.orgs = new Map(); // orgId -> { id, name, sso: { enabled, provider, issuer }, policy }
    this.memberships = new Map(); // `${orgId}:${userId}` -> { orgId, userId, role, assignedRepos: Set, status: active|revoked|suspended, serviceJob?: string }
    this.sessions = new Map(); // sessionId -> { sessionId, userId, activeOrgId, activeWorkspaceId, grants: Set, revoked: bool, expiresAtMs }
    this.invitations = new Map(); // invId -> { id, orgId, email, role, status: pending|consumed|canceled|expired, expiresAtMs }
    this.repos = new Map(); // `${orgId}:${workspaceId}:${repoName}` -> { orgId, workspaceId, repoName, files: Map, index: Map, memory: [], artifacts: [] }
    this.verifications = new Map(); // jobId -> { jobId, orgId, workspaceId, codeDigest, status }
    this.jobs = new Map(); // jobId -> { jobId, orgId, workspaceId, userId, model, status, dispatchedCount }
    this.auditLog = [];
    this.analyticsLog = [];
    this.alerts = [];
    this.ledger = {
      realSpendUsd: 0,
      freeUsageCount: 0,
      simulatedReservedUsd: 0,
      simulatedActualUsd: 0,
      unknownCostCount: 0,
      capUsd: options.simulatedCapUsd ?? 10.0,
      warnThresholdUsd: options.warnThresholdUsd ?? 7.0,
      warnedWindows: new Set(),
      windowId: "2026-12",
      reservations: new Map(), // requestId -> { amount, settled, status }
    };
    this.deletions = new Set(); // deleted item keys re-applied on restore
  }

  _audit(entry) {
    const ev = {
      eventId: `aud-${this.auditLog.length + 1}-${crypto.randomBytes(3).toString("hex")}`,
      ts: new Date().toISOString(),
      policyRevision: this.policyRevision,
      build: this.buildId,
      ...entry,
    };
    this.auditLog.push(ev);
    return ev;
  }

  _analytics(entry) {
    if (!this.analyticsEnabled) return null;
    const ev = { ts: new Date().toISOString(), ...entry };
    this.analyticsLog.push(ev);
    return ev;
  }

  createOrg(orgId, name, policy = {}) {
    this.orgs.set(orgId, {
      id: orgId,
      name,
      sso: { enabled: false, provider: null, issuer: null },
      policy: {
        allowedModels: new Set(policy.allowedModels || ["openai/gpt-oss-120b", "openai/gpt-oss-20b"]),
        disabledProviders: new Set(policy.disabledProviders || []),
        localOnlyWorkspaces: new Set(policy.localOnlyWorkspaces || []),
        mcpReadOnly: policy.mcpReadOnly ?? false,
        allowUnattended: policy.allowUnattended ?? false,
        maxConcurrency: policy.maxConcurrency ?? 4,
      },
    });
    this.policyRevision += 1;
    this._audit({ actor: "system", orgId, workspaceId: null, resourceType: "org", action: "create_org", decision: "ALLOW", reason: "initialized" });
  }

  addMember(orgId, userId, role, { assignedRepos = ["checkout"], serviceJob = null, status = "active" } = {}) {
    this.memberships.set(`${orgId}:${userId}`, {
      orgId,
      userId,
      role,
      assignedRepos: new Set(assignedRepos),
      serviceJob,
      status,
    });
    this.policyRevision += 1;
  }

  getMembership(orgId, userId) {
    return this.memberships.get(`${orgId}:${userId}`) || null;
  }

  // Last-owner safeguard (T11)
  removeOrDemoteMember(orgId, actorUserId, targetUserId, nextRole = null) {
    const target = this.getMembership(orgId, targetUserId);
    if (!target || target.status !== "active") return { ok: false, reason: "member_not_active" };
    if (target.role === ROLES.OWNER && nextRole !== ROLES.OWNER) {
      const activeOwners = [...this.memberships.values()].filter((m) => m.orgId === orgId && m.status === "active" && m.role === ROLES.OWNER);
      if (activeOwners.length <= 1) {
        this._audit({ actor: actorUserId, orgId, workspaceId: null, resourceType: "membership", action: "remove_owner", decision: "DENY", reason: "last_owner_safeguard" });
        return { ok: false, reason: "last_owner_safeguard" };
      }
    }
    if (nextRole) {
      target.role = nextRole;
      this.policyRevision += 1;
      this._audit({ actor: actorUserId, orgId, workspaceId: null, resourceType: "membership", action: "role_change", decision: "ALLOW", reason: `changed_to_${nextRole}` });
      return { ok: true, role: nextRole };
    }
    // Offboarding revocation (07C)
    target.status = "revoked";
    this.policyRevision += 1;
    for (const s of this.sessions.values()) {
      if (s.userId === targetUserId && s.activeOrgId === orgId) {
        s.revoked = true;
        s.grants.clear();
      }
    }
    for (const j of this.jobs.values()) {
      if (j.userId === targetUserId && j.orgId === orgId && j.status === "queued") {
        j.status = "canceled_offboarded";
      }
    }
    this._audit({ actor: actorUserId, orgId, workspaceId: null, resourceType: "membership", action: "offboard", decision: "ALLOW", reason: "sessions_and_queued_jobs_revoked" });
    return { ok: true, offboarded: true };
  }

  createInvitation(invId, orgId, email, role, { status = "pending", expiresAtMs = Date.now() + 3600_000 } = {}) {
    this.invitations.set(invId, { id: invId, orgId, email, role, status, expiresAtMs });
  }

  acceptInvitation(invId, userId, nowMs = Date.now()) {
    const inv = this.invitations.get(invId);
    if (!inv) return { ok: false, reason: "not_found" };
    if (inv.status !== "pending") return { ok: false, reason: `invitation_${inv.status}` };
    if (nowMs > inv.expiresAtMs) {
      inv.status = "expired";
      return { ok: false, reason: "invitation_expired" };
    }
    inv.status = "consumed";
    this.addMember(inv.orgId, userId, inv.role);
    return { ok: true, orgId: inv.orgId, role: inv.role };
  }

  // SSO sign-in (07C): maps stable provider subject (sub), NEVER auto-merges by email/displayName
  configureSso(orgId, { enabled, provider, issuer }) {
    const org = this.orgs.get(orgId);
    if (!org) throw new Error("org_not_found");
    org.sso = { enabled: Boolean(enabled), provider, issuer };
    this.policyRevision += 1;
  }

  ssoSignIn({ orgId, workspaceId, providerSub, providerAvailable = true, canceled = false, ttlMs = 3600_000 }) {
    const org = this.orgs.get(orgId);
    if (!org || !org.sso.enabled) return { ok: false, reason: "sso_not_enabled" };
    if (canceled) return { ok: false, reason: "sso_canceled_by_user" };
    if (!providerAvailable) return { ok: false, reason: "sso_provider_unavailable" };
    const mem = this.getMembership(orgId, providerSub);
    if (!mem) return { ok: false, reason: "membership_mismatch" };
    if (mem.status !== "active") return { ok: false, reason: `account_${mem.status}` };
    const sessionId = `sess-${crypto.randomBytes(6).toString("hex")}`;
    const sess = {
      sessionId,
      userId: providerSub,
      activeOrgId: orgId,
      activeWorkspaceId: workspaceId,
      grants: new Set(),
      revoked: false,
      expiresAtMs: Date.now() + ttlMs,
    };
    this.sessions.set(sessionId, sess);
    this._audit({ actor: providerSub, orgId, workspaceId, resourceType: "session", action: "sso_signin", decision: "ALLOW", reason: `provider=${org.sso.provider}` });
    return { ok: true, sessionId, role: mem.role };
  }

  switchWorkspace(sessionId, nextOrgId, nextWorkspaceId) {
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.revoked) return { ok: false, reason: "session_invalid" };
    const mem = this.getMembership(nextOrgId, sess.userId);
    if (!mem || mem.status !== "active") return { ok: false, reason: "membership_denied" };
    // T13: old grants NEVER follow into new workspace
    sess.grants.clear();
    sess.activeOrgId = nextOrgId;
    sess.activeWorkspaceId = nextWorkspaceId;
    this._audit({ actor: sess.userId, orgId: nextOrgId, workspaceId: nextWorkspaceId, resourceType: "session", action: "switch_workspace", decision: "ALLOW", reason: "grants_cleared" });
    return { ok: true, role: mem.role, grantsCount: sess.grants.size };
  }

  seedRepo(orgId, workspaceId, repoName, filesObj, memoryItems = []) {
    const key = `${orgId}:${workspaceId}:${repoName}`;
    const files = new Map(Object.entries(filesObj));
    const index = new Map();
    for (const [f, content] of files.entries()) {
      for (const tok of String(content).split(/[^A-Za-z0-9_]+/).filter((t) => t.length >= 4)) {
        if (!index.has(tok)) index.set(tok, []);
        index.get(tok).push(f);
      }
    }
    this.repos.set(key, { orgId, workspaceId, repoName, files, index, memory: [...memoryItems], artifacts: [] });
  }

  authorize(sessionId, { orgId, workspaceId, action, repoName = null, serviceJob = null, nowMs = Date.now() }) {
    if (!this.teamFeaturesEnabled && orgId !== "personal") {
      this._audit({ actor: "unknown", orgId, workspaceId, resourceType: "team", action, decision: "DENY", reason: "team_feature_flag_disabled" });
      return { allow: false, reason: "team_feature_flag_disabled" };
    }
    if (!this.policyServiceAvailable) {
      this._audit({ actor: "unknown", orgId, workspaceId, resourceType: "policy", action, decision: "DENY", reason: "policy_service_unavailable" });
      return { allow: false, reason: "policy_service_unavailable" };
    }
    const sess = this.sessions.get(sessionId);
    if (!sess || sess.revoked || nowMs > sess.expiresAtMs) {
      this._audit({ actor: sess?.userId || "unknown", orgId, workspaceId, resourceType: "session", action, decision: "DENY", reason: "session_revoked_or_expired" });
      return { allow: false, reason: "session_revoked_or_expired" };
    }
    if (sess.activeOrgId !== orgId || (workspaceId && sess.activeWorkspaceId !== workspaceId)) {
      this._audit({ actor: sess.userId, orgId, workspaceId, resourceType: "workspace", action, decision: "DENY", reason: "cross_tenant_or_workspace_mismatch" });
      return { allow: false, reason: "cross_tenant_or_workspace_mismatch" };
    }
    const mem = this.getMembership(orgId, sess.userId);
    if (!mem || mem.status !== "active") {
      this._audit({ actor: sess.userId, orgId, workspaceId, resourceType: "membership", action, decision: "DENY", reason: "membership_revoked_or_missing" });
      return { allow: false, reason: "membership_revoked_or_missing" };
    }
    if (mem.role === ROLES.SERVICE) {
      if (action !== "service:job" || (serviceJob && serviceJob !== mem.serviceJob)) {
        this._audit({ actor: sess.userId, orgId, workspaceId, resourceType: "service", action, decision: "DENY", reason: "service_scope_violation" });
        return { allow: false, reason: "service_scope_violation" };
      }
      return { allow: true, userId: sess.userId, role: mem.role };
    }
    const perms = ROLE_PERMISSIONS[mem.role] || new Set();
    if (!perms.has(action)) {
      this._audit({ actor: sess.userId, orgId, workspaceId, resourceType: "rbac", action, decision: "DENY", reason: `role_${mem.role}_lacks_${action}` });
      return { allow: false, reason: `role_${mem.role}_lacks_${action}` };
    }
    if (repoName && (action === "repo:read" || action === "repo:write") && !mem.assignedRepos.has(repoName)) {
      this._audit({ actor: sess.userId, orgId, workspaceId, resourceType: "repo", action, decision: "DENY", reason: "repo_not_assigned" });
      return { allow: false, reason: "repo_not_assigned" };
    }
    this._analytics({ orgId, action, decision: "ALLOW" });
    return { allow: true, userId: sess.userId, role: mem.role };
  }

  readRepoFile(sessionId, orgId, workspaceId, repoName, filePath) {
    const dec = this.authorize(sessionId, { orgId, workspaceId, action: "repo:read", repoName });
    if (!dec.allow) return { ok: false, reason: dec.reason };
    const delKey = `${orgId}:${workspaceId}:${repoName}:${filePath}`;
    if (this.deletions.has(delKey)) return { ok: false, reason: "deleted" };
    const repo = this.repos.get(`${orgId}:${workspaceId}:${repoName}`);
    if (!repo || !repo.files.has(filePath)) return { ok: false, reason: "not_found" };
    return { ok: true, content: repo.files.get(filePath), memory: repo.memory };
  }

  readAuditLog(sessionId, orgId, workspaceId) {
    const dec = this.authorize(sessionId, { orgId, workspaceId, action: "audit:read" });
    if (!dec.allow) return { ok: false, reason: dec.reason };
    // Strictly tenant-scoped metadata ONLY — never includes source code, prompts, or secrets
    const events = this.auditLog.filter((e) => e.orgId === orgId);
    return { ok: true, events };
  }

  deliverVerificationResult(sessionId, orgId, workspaceId, jobId, expectedCodeDigest) {
    const dec = this.authorize(sessionId, { orgId, workspaceId, action: "repo:read" });
    if (!dec.allow) return { ok: false, reason: dec.reason, badge: "BLOCKED" };
    const v = this.verifications.get(jobId);
    if (!v || v.orgId !== orgId || v.workspaceId !== workspaceId || v.codeDigest !== expectedCodeDigest) {
      this._audit({ actor: dec.userId, orgId, workspaceId, resourceType: "verification", action: "deliver", decision: "DENY", reason: "workspace_or_digest_mismatch" });
      return { ok: false, reason: "workspace_or_digest_mismatch", badge: "REFUSED" };
    }
    return { ok: true, badge: v.status };
  }

  // Policy + Budget enforcement (07D: P01-P10)
  evaluateModelPolicy(orgId, workspaceId, { provider, model, isLocalRoute = false }) {
    if (!this.policyServiceAvailable) return { allow: false, reason: "policy_service_unavailable" };
    const org = this.orgs.get(orgId);
    if (!org) return { allow: false, reason: "org_not_found" };
    if (org.policy.localOnlyWorkspaces.has(workspaceId) && !isLocalRoute) {
      this._audit({ actor: "policy", orgId, workspaceId, resourceType: "model", action: "dispatch", decision: "DENY", reason: "local_only_workspace" });
      return { allow: false, reason: "local_only_workspace" };
    }
    if (org.policy.disabledProviders.has(provider)) {
      this._audit({ actor: "policy", orgId, workspaceId, resourceType: "model", action: "dispatch", decision: "DENY", reason: `provider_disabled_${provider}` });
      return { allow: false, reason: `provider_disabled_${provider}` };
    }
    if (!org.policy.allowedModels.has(model)) {
      this._audit({ actor: "policy", orgId, workspaceId, resourceType: "model", action: "dispatch", decision: "DENY", reason: `model_not_allowed_${model}` });
      return { allow: false, reason: `model_not_allowed_${model}` };
    }
    return { allow: true };
  }

  reserveSimulatedBudget(requestId, amountUsd, orgId) {
    if (this.ledger.reservations.has(requestId)) {
      return { ok: true, duplicate: true, reservation: this.ledger.reservations.get(requestId) };
    }
    if (this.ledger.simulatedReservedUsd + amountUsd > this.ledger.capUsd + 1e-9) {
      this.alerts.push({ type: "budget_hard_cap", orgId, windowId: this.ledger.windowId, ts: new Date().toISOString() });
      return { ok: false, reason: "budget_hard_cap_exceeded" };
    }
    this.ledger.simulatedReservedUsd += amountUsd;
    const rec = { requestId, amount: amountUsd, settled: false, status: "reserved" };
    this.ledger.reservations.set(requestId, rec);
    const warnKey = `${orgId}:${this.ledger.windowId}:warn`;
    if (this.ledger.simulatedReservedUsd >= this.ledger.warnThresholdUsd && !this.ledger.warnedWindows.has(warnKey)) {
      this.ledger.warnedWindows.add(warnKey);
      this.alerts.push({ type: "budget_warning_threshold", orgId, windowId: this.ledger.windowId, reservedUsd: this.ledger.simulatedReservedUsd });
    }
    return { ok: true, duplicate: false, reservation: rec };
  }

  settleSimulatedBudget(requestId, { actualUsd = null, canceled = false } = {}) {
    const rec = this.ledger.reservations.get(requestId);
    if (!rec) return { ok: false, reason: "unknown_request" };
    if (rec.settled) return { ok: true, duplicateCallbackIgnored: true, status: rec.status };
    rec.settled = true;
    if (canceled) {
      this.ledger.simulatedReservedUsd = Math.max(0, this.ledger.simulatedReservedUsd - rec.amount);
      rec.status = "canceled_released";
    } else if (actualUsd === null) {
      this.ledger.unknownCostCount += 1;
      rec.status = "unresolved_provider_usage";
    } else {
      this.ledger.simulatedReservedUsd = Math.max(0, this.ledger.simulatedReservedUsd - rec.amount + actualUsd);
      this.ledger.simulatedActualUsd += actualUsd;
      rec.status = "settled";
    }
    return { ok: true, duplicateCallbackIgnored: false, status: rec.status };
  }

  // Deletion & Backup/Restore with re-applied revocations/deletions (07E: O05/O06)
  deleteRepoFile(orgId, workspaceId, repoName, filePath) {
    const delKey = `${orgId}:${workspaceId}:${repoName}:${filePath}`;
    this.deletions.add(delKey);
    const repo = this.repos.get(`${orgId}:${workspaceId}:${repoName}`);
    if (repo) {
      repo.files.delete(filePath);
      for (const [tok, list] of repo.index.entries()) {
        const filtered = list.filter((f) => f !== filePath);
        if (filtered.length) repo.index.set(tok, filtered);
        else repo.index.delete(tok);
      }
      repo.memory = repo.memory.filter((m) => !String(m).includes(filePath));
    }
    this._audit({ actor: "admin", orgId, workspaceId, resourceType: "data_deletion", action: "delete", decision: "ALLOW", reason: delKey });
  }

  exportSnapshot() {
    return JSON.stringify({
      policyRevision: this.policyRevision,
      repos: [...this.repos.entries()].map(([k, r]) => [k, { ...r, files: [...r.files.entries()], index: [...r.index.entries()] }]),
      memberships: [...this.memberships.entries()].map(([k, m]) => [k, { ...m, assignedRepos: [...m.assignedRepos] }]),
    });
  }

  restoreSnapshotWithCurrentRestrictions(snapshotJson) {
    const snap = JSON.parse(snapshotJson);
    // Reapply current revocations & deletions before making restored data available (T15 / O06)
    for (const [k, r] of snap.repos) {
      const files = new Map(r.files);
      for (const f of [...files.keys()]) {
        if (this.deletions.has(`${r.orgId}:${r.workspaceId}:${r.repoName}:${f}`)) {
          files.delete(f);
        }
      }
      this.repos.set(k, { orgId: r.orgId, workspaceId: r.workspaceId, repoName: r.repoName, files, index: new Map(r.index), memory: r.memory, artifacts: r.artifacts });
    }
    for (const [k, m] of snap.memberships) {
      const current = this.memberships.get(k);
      if (current && current.status === "revoked") continue; // never revive deleted/revoked memberships
      this.memberships.set(k, { ...m, assignedRepos: new Set(m.assignedRepos) });
    }
    return { ok: true, reappliedDeletions: this.deletions.size };
  }
}
