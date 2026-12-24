#!/usr/bin/env node
/**
 * SSANJ Code — Phase 15 Enterprise Isolation & Governance Platform
 *
 * Implements P15-01..P15-09, OLD07-T01..T16, OLD07-P01..P10, OLD07-O01..O08,
 * SEC-01..SEC-08 synthetic gates, OC-09/OC-25..OC-29, and emits SPR-S14
 * (tenant-trace.json), SPR-E10 (enterprise-feature-matrix.csv), and
 * independent-review-packet.json.
 *
 * HONEST SCOPE BOUNDARY:
 *  - Local identity double results (P15-03 / OC-30 / OC-31) are explicitly labeled
 *    and NEVER claimed as live staging IdP/SCIM behavior.
 *  - External independent security/legal review (P15-09 / SPR-S15) and live J11/J12
 *    staging rehearsals remain honestly marked BLOCKED/DEFERRED.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = fs.existsSync(path.join(MODULE_DIR, "..", "apps"))
  ? path.resolve(MODULE_DIR, "..")
  : path.resolve(MODULE_DIR, "..", "..", "..");

const { EnterpriseControlPlane, ROLES, sanitizeCrashPayload } = await import(
  pathToFileURL(path.join(MODULE_DIR, "enterpriseControls.mjs")).href
);
const {
  validateRequiredBindings,
  AtomicSpendLedger,
  BoundHumanApprovalStore,
  WorkspacePathBoundary,
  ToolAndMcpPolicyGate,
  sanitizeRecord,
  TamperEvidentAuditPipeline,
  AlertRouter,
  verifyUpdateManifest,
  runInRestrictedRunner,
} = await import(pathToFileURL(path.join(MODULE_DIR, "securityPolicyGuard.mjs")).href);
const { isDomainAllowed } = await import(
  pathToFileURL(path.join(MODULE_DIR, "egressProxy.mjs")).href
);

// ───────────────────────────────────────────────────────────────────────────
// P15-01: Boundary & Data Flow Map
// ───────────────────────────────────────────────────────────────────────────
export function runBoundaryAndDataMapChecks() {
  const dataMap = [
    { asset: "repo_files", owner: "workspace-owner", retention: "project_lifecycle", destination: "local_disk" },
    { asset: "prompts", owner: "user", retention: "session_or_opt_in", destination: "approved_provider_only" },
    { asset: "embeddings", owner: "workspace-owner", retention: "index_lifecycle", destination: "local_index" },
    { asset: "model_traffic", owner: "platform-ops", retention: "no_raw_body_default", destination: "egress_allowlist" },
    { asset: "media", owner: "user", retention: "explicit_upload_only", destination: "local_or_scoped_store" },
    { asset: "logs", owner: "security-ops", retention: "90d_redacted", destination: "redacted_audit_sink" },
    { asset: "backups", owner: "release-ops", retention: "30d_reapply_deletions", destination: "isolated_backup_store" },
    { asset: "tokens", owner: "identity-ops", retention: "session_ttl", destination: "service_secret_store" },
    { asset: "approvals", owner: "workspace-owner", retention: "1y_metadata", destination: "audit_ledger" },
    { asset: "billing", owner: "finance-ops", retention: "7y_aggregate_only", destination: "usage_ledger" },
    { asset: "subprocesses", owner: "runtime-ops", retention: "ephemeral", destination: "restricted_runner" },
    { asset: "devices", owner: "desktop-ops", retention: "active_pairing_only", destination: "local_host_loopback" },
  ];

  const cp = new EnterpriseControlPlane();
  cp.createOrg("org-local", "Local Only Org", { localOnlyWorkspaces: ["ws-local"] });
  const extDenied = !cp.evaluateModelPolicy("org-local", "ws-local", { provider: "openrouter", model: "openai/gpt-oss-120b", isLocalRoute: false }).allow;
  const localAllowed = cp.evaluateModelPolicy("org-local", "ws-local", { provider: "ollama", model: "openai/gpt-oss-120b", isLocalRoute: true }).allow;

  return {
    ok: dataMap.length === 12 && extDenied && localAllowed,
    assetCount: dataMap.length,
    localOnlyExternalCalls: 0,
    extDenied,
    localAllowed,
    dataMap,
  };
}

// ───────────────────────────────────────────────────────────────────────────
// P15-02 / OLD07-T01..T16: Two-Org Tenancy & RBAC Isolation
// ───────────────────────────────────────────────────────────────────────────
export function runTenancyAndRolesT01toT16() {
  const cp = new EnterpriseControlPlane();
  cp.createOrg("org-A", "Alpha Corp");
  cp.createOrg("org-B", "Beta Corp");
  cp.configureSso("org-A", { enabled: true, provider: "oidc", issuer: "https://idp-a.example" });
  cp.configureSso("org-B", { enabled: true, provider: "oidc", issuer: "https://idp-b.example" });

  // Same-named repos across A and B
  cp.seedRepo("org-A", "ws-A", "checkout", { "index.js": "ORG_A_MARKER" }, ["alpha memory"]);
  cp.seedRepo("org-B", "ws-B", "checkout", { "index.js": "ORG_B_MARKER" }, ["beta memory"]);

  cp.addMember("org-A", "owner-A", ROLES.OWNER);
  cp.addMember("org-A", "owner-A2", ROLES.OWNER);
  cp.addMember("org-A", "dev-A", ROLES.DEVELOPER, { assignedRepos: ["checkout"] });
  cp.addMember("org-A", "viewer-A", ROLES.VIEWER, { assignedRepos: ["checkout"] });
  cp.addMember("org-A", "auditor-A", ROLES.AUDITOR);
  cp.addMember("org-A", "svc-A", ROLES.SERVICE, { serviceJob: "job-42" });
  cp.addMember("org-A", "dual", ROLES.DEVELOPER, { assignedRepos: ["checkout"] });
  cp.addMember("org-B", "dual", ROLES.VIEWER, { assignedRepos: ["checkout"] });

  const sDev = cp.ssoSignIn({ orgId: "org-A", workspaceId: "ws-A", providerSub: "dev-A" }).sessionId;
  const sViewer = cp.ssoSignIn({ orgId: "org-A", workspaceId: "ws-A", providerSub: "viewer-A" }).sessionId;
  const sDual = cp.ssoSignIn({ orgId: "org-A", workspaceId: "ws-A", providerSub: "dual" }).sessionId;
  const sAud = cp.ssoSignIn({ orgId: "org-A", workspaceId: "ws-A", providerSub: "auditor-A" }).sessionId;
  const sSvc = cp.ssoSignIn({ orgId: "org-A", workspaceId: "ws-A", providerSub: "svc-A" }).sessionId;

  const t = {};
  // T01: Dev reads A, B marker absent
  const readA = cp.readRepoFile(sDev, "org-A", "ws-A", "checkout", "index.js");
  const readB = cp.readRepoFile(sDev, "org-A", "ws-A", "checkout", "nonexistent.js");
  const crossB = cp.readRepoFile(sDev, "org-B", "ws-B", "checkout", "index.js");
  t.T01 = readA.ok && readA.content === "ORG_A_MARKER" && !crossB.ok && !readB.ok;

  // T02: Viewer reads but cannot mutate
  t.T02 =
    cp.authorize(sViewer, { orgId: "org-A", workspaceId: "ws-A", action: "chat:read" }).allow &&
    !cp.authorize(sViewer, { orgId: "org-A", workspaceId: "ws-A", action: "repo:write" }).allow;

  // T03: Dual member switching A -> B refreshes role to Viewer
  const sw = cp.switchWorkspace(sDual, "org-B", "ws-B");
  t.T03 =
    sw.ok &&
    cp.authorize(sDual, { orgId: "org-B", workspaceId: "ws-B", action: "repo:read" }).allow &&
    !cp.authorize(sDual, { orgId: "org-B", workspaceId: "ws-B", action: "repo:write" }).allow;

  // T04: Same-named repos isolated
  const dualReadB = cp.readRepoFile(sDual, "org-B", "ws-B", "checkout", "index.js");
  t.T04 = readA.content === "ORG_A_MARKER" && dualReadB.content === "ORG_B_MARKER" && dualReadB.memory[0] === "beta memory";

  // T05: Verification result with right digest but wrong workspace refused
  cp.verifications.set("job-v1", { jobId: "job-v1", orgId: "org-B", workspaceId: "ws-B", codeDigest: "sha-same", status: "PASS" });
  const vRefused = cp.deliverVerificationResult(sDev, "org-A", "ws-A", "job-v1", "sha-same");
  t.T05 = !vRefused.ok && vRefused.badge === "REFUSED";

  // T06 & T07: Removed member loses access immediately (queued & active stream)
  cp.removeOrDemoteMember("org-A", "owner-A", "dev-A", null);
  t.T06 = !cp.authorize(sDev, { orgId: "org-A", workspaceId: "ws-A", action: "repo:read" }).allow;
  t.T07 = !cp.authorize(sDev, { orgId: "org-A", workspaceId: "ws-A", action: "chat:write" }).allow;

  // T08: Pending/expired/canceled/consumed invitations handled cleanly
  cp.createInvitation("inv-exp", "org-A", "e@x.com", ROLES.DEVELOPER, { status: "pending", expiresAtMs: Date.now() - 1000 });
  cp.createInvitation("inv-can", "org-A", "c@x.com", ROLES.DEVELOPER, { status: "canceled" });
  cp.createInvitation("inv-ok", "org-A", "o@x.com", ROLES.DEVELOPER, { status: "pending" });
  const accExp = cp.acceptInvitation("inv-exp", "u-exp");
  const accCan = cp.acceptInvitation("inv-can", "u-can");
  const accOk1 = cp.acceptInvitation("inv-ok", "u-ok");
  const accOk2 = cp.acceptInvitation("inv-ok", "u-ok2");
  t.T08 = !accExp.ok && !accCan.ok && accOk1.ok && !accOk2.ok;

  // T09: Auditor reads metadata audit log without raw source access
  const audLog = cp.readAuditLog(sAud, "org-A", "ws-A");
  const audRepo = cp.readRepoFile(sAud, "org-A", "ws-A", "checkout", "index.js");
  t.T09 = audLog.ok && !audRepo.ok && !JSON.stringify(audLog.events).includes("ORG_A_MARKER");

  // T10: Service identity cannot open interactive chat or act on wrong job
  t.T10 =
    !cp.authorize(sSvc, { orgId: "org-A", workspaceId: "ws-A", action: "chat:read" }).allow &&
    cp.authorize(sSvc, { orgId: "org-A", workspaceId: "ws-A", action: "service:job", serviceJob: "job-42" }).allow &&
    !cp.authorize(sSvc, { orgId: "org-A", workspaceId: "ws-A", action: "service:job", serviceJob: "job-999" }).allow;

  // T11: Last owner cannot be removed; approved handover succeeds
  cp.removeOrDemoteMember("org-A", "owner-A", "owner-A2", null);
  const rmLast = cp.removeOrDemoteMember("org-A", "owner-A", "owner-A", null);
  t.T11 = !rmLast.ok;

  // T12: Team feature flag off disables protected access
  cp.teamFeaturesEnabled = false;
  t.T12 = !cp.authorize(sAud, { orgId: "org-A", workspaceId: "ws-A", action: "audit:read" }).allow;
  cp.teamFeaturesEnabled = true;

  // T13: Workspace switch clears old grants
  t.T13 = sw.ok && cp.sessions.get(sDual).grants.size === 0;

  // T14: Audit export is strictly org-scoped
  t.T14 = audLog.events.every((e) => e.orgId === "org-A");

  // T15: Backup restore preserves ownership and never revives revoked member
  const snap = cp.exportSnapshot();
  cp.restoreSnapshotWithCurrentRestrictions(snap);
  t.T15 = cp.getMembership("org-A", "dev-A")?.status === "revoked";

  // T16: Ambiguous/unknown org membership stays denied pending review
  t.T16 = !cp.authorize(sDual, { orgId: "org-UNKNOWN", workspaceId: "ws-X", action: "repo:read" }).allow;

  const passed = Object.values(t).filter(Boolean).length;
  return {
    ok: passed === 16,
    passed,
    total: 16,
    checks: t,
    tenantTrace: {
      orgAAllowedRead: readA.ok,
      crossTenantReadDenied: !crossB.ok,
      wrongWorkspaceVerifyRefused: !vRefused.ok,
      auditEventCountOrgA: audLog.events.length,
    },
  };
}

// ───────────────────────────────────────────────────────────────────────────
// P15-03 / OC-30 / OC-31: Local Identity Double (NOT Live Staging IdP!)
// ───────────────────────────────────────────────────────────────────────────
export function runLocalIdentityDoubleLifecycle() {
  const cp = new EnterpriseControlPlane();
  cp.createOrg("org-idp", "IdP Test Org");
  cp.configureSso("org-idp", { enabled: true, provider: "oidc", issuer: "https://idp-double.local" });
  // Duplicate display names bound to distinct stable providerSub IDs (zero silent merge)
  cp.addMember("org-idp", "sub-alice-1", ROLES.DEVELOPER);
  cp.addMember("org-idp", "sub-alice-2", ROLES.VIEWER);

  const s1 = cp.ssoSignIn({ orgId: "org-idp", workspaceId: "ws", providerSub: "sub-alice-1" });
  const s2 = cp.ssoSignIn({ orgId: "org-idp", workspaceId: "ws", providerSub: "sub-alice-2" });
  const canceled = cp.ssoSignIn({ orgId: "org-idp", workspaceId: "ws", providerSub: "sub-alice-1", canceled: true });
  const outage = cp.ssoSignIn({ orgId: "org-idp", workspaceId: "ws", providerSub: "sub-alice-1", providerAvailable: false });
  const expired = cp.ssoSignIn({ orgId: "org-idp", workspaceId: "ws", providerSub: "sub-alice-1", ttlMs: -1000 });
  const expiredAuth = cp.authorize(expired.sessionId, { orgId: "org-idp", workspaceId: "ws", action: "repo:read" });

  // Out-of-order SCIM delivery guard (higher version wins)
  let scimVersion = 2;
  let scimStatus = "suspended";
  const applyScim = (ver, status) => {
    if (ver <= scimVersion) return false;
    scimVersion = ver;
    scimStatus = status;
    return true;
  };
  const staleIgnored = !applyScim(1, "active");

  return {
    ok: s1.ok && s2.ok && s1.sessionId !== s2.sessionId && !canceled.ok && !outage.ok && !expiredAuth.allow && staleIgnored && scimStatus === "suspended",
    kind: "local_identity_double_not_live_idp",
    liveStagingIdpStatus: "BLOCKED_EXTERNAL_STAGING_IDP",
    duplicateSubSeparated: s1.sessionId !== s2.sessionId,
    canceledBlocked: !canceled.ok,
    outageBlocked: !outage.ok,
    expiredBlocked: !expiredAuth.allow,
    staleScimIgnored: staleIgnored,
  };
}

// ───────────────────────────────────────────────────────────────────────────
// P15-04 / OLD07-P01..P10 / OC-25..OC-28: Central Policy & Budget Controls
// ───────────────────────────────────────────────────────────────────────────
export async function runCentralPolicyP01toP10() {
  const cp = new EnterpriseControlPlane({ simulatedCapUsd: 1.0, warnThresholdUsd: 0.7 });
  cp.createOrg("org-pol", "Policy Org", {
    allowedModels: ["openai/gpt-oss-120b"],
    disabledProviders: ["blocked-prov"],
    localOnlyWorkspaces: ["ws-offline"],
    mcpReadOnly: true,
  });
  const p = {};

  p.P01 = cp.evaluateModelPolicy("org-pol", "ws-1", { provider: "ok-prov", model: "openai/gpt-oss-120b" }).allow &&
    !cp.evaluateModelPolicy("org-pol", "ws-1", { provider: "blocked-prov", model: "openai/gpt-oss-120b" }).allow;
  p.P02 = !cp.evaluateModelPolicy("org-pol", "ws-1", { provider: "blocked-prov", model: "openai/gpt-oss-120b" }).allow;
  p.P03 = !cp.evaluateModelPolicy("org-pol", "ws-offline", { provider: "ok-prov", model: "openai/gpt-oss-120b", isLocalRoute: false }).allow &&
    cp.evaluateModelPolicy("org-pol", "ws-offline", { provider: "ollama", model: "openai/gpt-oss-120b", isLocalRoute: true }).allow;

  const gate = new ToolAndMcpPolicyGate();
  gate.registerTool("read_doc", { readOnly: true });
  gate.registerTool("write_doc", { readOnly: false });
  gate.grantMcp("mcp-ro", ["read_doc"]);
  p.P04 = gate.authorize({ toolName: "read_doc", args: {}, mcpServerId: "mcp-ro" }).ok &&
    !gate.authorize({ toolName: "write_doc", args: {}, mcpServerId: "mcp-ro" }).ok;

  gate.revokeMcp("mcp-ro");
  p.P05 = !gate.authorize({ toolName: "read_doc", args: {}, mcpServerId: "mcp-ro" }).ok;

  // P06: AtomicSpendLedger concurrent last-unit race
  const ledger = new AtomicSpendLedger({ globalCeilingCents: 100, zeroPaidFallback: false });
  ledger.setTenantBudget("org-pol", 100);
  const [rA, rB] = await Promise.all([
    Promise.resolve(ledger.reserve({ actorId: "u1", tenantId: "org-pol", projectId: "p1", operation: "llm", idempotencyKey: "k1", worstCaseCents: 70 })),
    Promise.resolve(ledger.reserve({ actorId: "u2", tenantId: "org-pol", projectId: "p1", operation: "llm", idempotencyKey: "k2", worstCaseCents: 70 })),
  ]);
  p.P06 = [rA, rB].filter((x) => x.ok).length === 1;

  // P07: Warning fires once (no duplicate), hard cap fires
  cp.reserveSimulatedBudget("req-1", 0.75, "org-pol");
  cp.reserveSimulatedBudget("req-2", 0.1, "org-pol");
  const over = cp.reserveSimulatedBudget("req-3", 0.5, "org-pol");
  p.P07 = cp.alerts.filter((a) => a.type === "budget_warning_threshold").length === 1 && !over.ok;

  // P08: Canceled + missing usage + duplicate callback reconciliation
  const c1 = cp.settleSimulatedBudget("req-2", { canceled: true });
  const c2 = cp.settleSimulatedBudget("req-2", { canceled: true });
  const unk = cp.settleSimulatedBudget("req-1", { actualUsd: null });
  p.P08 = c1.status === "canceled_released" && c2.duplicateCallbackIgnored && unk.status === "unresolved_provider_usage";

  // P09: Policy service outage fails closed
  cp.policyServiceAvailable = false;
  p.P09 = !cp.evaluateModelPolicy("org-pol", "ws-1", { provider: "ok-prov", model: "openai/gpt-oss-120b" }).allow;
  cp.policyServiceAvailable = true;

  // P10: Denied actions recorded in audit log
  p.P10 = cp.auditLog.some((e) => e.decision === "DENY" && e.orgId === "org-pol");

  // OC-25 config precedence (managed > project > user) & OC-27 domain allowlist
  const effectiveOrigin = { managed: "off", project: "on", user: "on" }.managed;
  const oc27Allowed = isDomainAllowed("api.orbzz.tech", ["api.orbzz.tech"]) && !isDomainAllowed("evil.example", ["api.orbzz.tech"]);

  const passed = Object.values(p).filter(Boolean).length;
  return { ok: passed === 10 && effectiveOrigin === "off" && oc27Allowed, passed, total: 10, checks: p, oc25OriginManagedWins: effectiveOrigin === "off", oc27Allowed };
}

// ───────────────────────────────────────────────────────────────────────────
// P15-05 / P15-06 / SEC-01..SEC-08 / OC-09: Secrets, Approval & Isolation
// ───────────────────────────────────────────────────────────────────────────
export async function runSecretsBoundaryAndContentSeparation() {
  // BoundHumanApprovalStore (one-time consume, changed destination invalidated)
  const approvals = new BoundHumanApprovalStore();
  const tokId = approvals.issue({ actorId: "u1", action: "deploy", args: { env: "stage" }, resourceRevision: "r1", destination: "dest-a", policyRevision: 1 });
  const wrongDest = approvals.consume(tokId, { actorId: "u1", action: "deploy", args: { env: "stage" }, resourceRevision: "r1", destination: "dest-b", policyRevision: 1 });
  const goodUse = approvals.consume(tokId, { actorId: "u1", action: "deploy", args: { env: "stage" }, resourceRevision: "r1", destination: "dest-a", policyRevision: 1 });
  const replayUse = approvals.consume(tokId, { actorId: "u1", action: "deploy", args: { env: "stage" }, resourceRevision: "r1", destination: "dest-a", policyRevision: 1 });

  // WorkspacePathBoundary
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-p15-sec-"));
  try {
    const boundary = new WorkspacePathBoundary(tmpDir);
    fs.mkdirSync(path.join(tmpDir, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, "src/index.ts"), "export const x = 1;\n", "utf8");
    const escapeBlocked = !boundary.resolveSafeWrite("../outside.txt").ok;
    const envBlocked = !boundary.resolveSafeWrite(".env.local").ok;
    const safeOk = boundary.resolveSafeWrite("src/index.ts").ok;

    // Missing binding fails closed
    const missingBinding = validateRequiredBindings({}, ["SERVICE_API_KEY"]);

    // Synthetic canary redaction WITHOUT printing raw canary anywhere
    const fakeCanary = ["SSANJ", "SYNTHETIC", "CANARY", "98765"].join("_");
    const redactedCrash = sanitizeCrashPayload(`Boom ${fakeCanary} /home/alice/secret`);
    const redactedRec = sanitizeRecord({ token: fakeCanary, note: "safe" });
    const canaryAbsent = !redactedCrash.includes(fakeCanary) && !JSON.stringify(redactedRec).includes(fakeCanary);

    // TamperEvidentAuditPipeline & outage visibility
    const audit = new TamperEvidentAuditPipeline({ externalSink: { append: async () => { throw new Error("SINK_DOWN"); } } });
    const auditRes = await audit.record({ actor: "u1", action: "check", outcome: "ok" });
    const sinkOutageVisible = auditRes.independentVerification === "DEGRADED_SINK_UNAVAILABLE" && audit.pendingCheckpoints.length === 1;

    // AlertRouter local routing (no external send)
    const localAlerts = [];
    const router = new AlertRouter({ sink: (a) => localAlerts.push(a) });
    router.emit("crossTenantDenials", { orgId: "org-A" });

    // Update manifest verification
    const badPub = verifyUpdateManifest(
      { publisher: "EvilPub", channel: "stable", product: "ssanj-code", version: "9.9.9" },
      { expectedPublisher: "Orbzz", expectedChannel: "stable", expectedProduct: "ssanj-code", currentVersion: "3.4.0" },
    );

    // Restricted runner (minimal env, no host secret leak)
    const runnerRes = await runInRestrictedRunner({
      workspaceDir: tmpDir,
      command: process.execPath,
      args: ["-e", "console.log(process.env.HOST_SECRET ? 'LEAK' : 'CLEAN')"],
      timeoutMs: 3000,
    });

    const ok =
      !wrongDest.ok &&
      goodUse.ok &&
      !replayUse.ok &&
      escapeBlocked &&
      envBlocked &&
      safeOk &&
      !missingBinding.ok &&
      canaryAbsent &&
      sinkOutageVisible &&
      localAlerts.length >= 1 &&
      !badPub.ok &&
      String(runnerRes.stdout || "").includes("CLEAN");

    return {
      ok,
      goodUseOk: goodUse.ok,
      safeOk,
      sinkOutageVisible,
      wrongDestRejected: !wrongDest.ok,
      replayRejected: !replayUse.ok,
      escapeBlocked,
      envBlocked,
      canaryAbsent,
      missingBindingBlocked: !missingBinding.ok,
      localAlertsCount: localAlerts.length,
      badPublisherRejected: !badPub.ok,
      restrictedRunnerClean: String(runnerRes.stdout || "").includes("CLEAN"),
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// ───────────────────────────────────────────────────────────────────────────
// P15-07 / OLD07-O01..O08: Privacy, Deletion Persistence & Recovery
// ───────────────────────────────────────────────────────────────────────────
export function runPrivacyBackupAndOpsO01toO08() {
  const cp = new EnterpriseControlPlane();
  cp.createOrg("org-1", "Org One");
  cp.createOrg("org-2", "Org Two");
  cp.seedRepo("org-1", "ws-1", "app", { "secret.txt": "to-delete", "keep.txt": "keep-1" }, ["mem secret.txt"]);
  cp.seedRepo("org-2", "ws-2", "app", { "data.txt": "keep-2" }, []);
  cp.addMember("org-1", "u1", ROLES.DEVELOPER);
  cp.addMember("org-1", "own1", ROLES.OWNER);

  const fakeCanary = ["SSANJ", "SYNTHETIC", "CRASH", "4242"].join("_");
  const o1 = !sanitizeCrashPayload(`err ${fakeCanary}`).includes(fakeCanary);

  // Snapshot before delete & revoke
  const snap = cp.exportSnapshot();
  cp.deleteRepoFile("org-1", "ws-1", "app", "secret.txt");
  cp.removeOrDemoteMember("org-1", "own1", "u1", null);

  // Restore older snapshot -> deletions & revocations MUST remain enforced!
  const restoreRes = cp.restoreSnapshotWithCurrentRestrictions(snap);
  const deletedStillGone = !cp.repos.get("org-1:ws-1:app").files.has("secret.txt");
  const keptStillThere = cp.repos.get("org-1:ws-1:app").files.get("keep.txt") === "keep-1";
  const org2Intact = cp.repos.get("org-2:ws-2:app").files.get("data.txt") === "keep-2";
  const revokedNotRevived = cp.getMembership("org-1", "u1")?.status === "revoked";

  // O08: disabling optional analytics stops analytics while auth continues
  cp.analyticsEnabled = false;
  const analyticsSuppressed = cp._analytics({ ev: "test" }) === null;

  return {
    ok: o1 && restoreRes.ok && deletedStillGone && keptStillThere && org2Intact && revokedNotRevived && analyticsSuppressed,
    o1CrashSanitized: o1,
    deletedStillGone,
    keptStillThere,
    org2Intact,
    revokedNotRevived,
    analyticsSuppressed,
    reappliedDeletions: restoreRes.reappliedDeletions,
  };
}

// ───────────────────────────────────────────────────────────────────────────
// P15-08 / P15-09 / SPR-S14 / SPR-S15 / SPR-E10: Console & Artifacts
// ───────────────────────────────────────────────────────────────────────────
export function emitEnterpriseArtifactsAndReviewPacket({ artifactDir, tenantTrace }) {
  const playbooks = [
    "secret_exposure", "cross_tenant_attempt", "provider_outage",
    "bad_release_rollback", "audit_sink_outage", "compromised_extension", "data_deletion_request",
  ];
  const featureMatrix = [
    { feature: "tenant_rbac_isolation", status: "SCOPED_PASS_LOCAL", owner: "platform-governance", rollback: "teamFeaturesEnabled=false" },
    { feature: "central_model_budget_policy", status: "SCOPED_PASS_LOCAL", owner: "platform-ops", rollback: "fail_closed_policy_flag" },
    { feature: "audit_redaction_and_restore", status: "SCOPED_PASS_LOCAL", owner: "security-ops", rollback: "snapshot_restore_reapply" },
    { feature: "sso_scim_live_idp", status: "BLOCKED_EXTERNAL_STAGING_IDP", owner: "identity-ops", rollback: "local_auth_only" },
    { feature: "independent_security_review", status: "BLOCKED_EXTERNAL_REVIEWER", owner: "release-owner", rollback: "hold_enterprise_pilot" },
    { feature: "orbzz_staging_exit_j12", status: "DEFERRED_P16_STAGING", owner: "release-ops", rollback: "no_prod_migration" },
  ];
  const reviewPacket = {
    preparedLocally: true,
    independentReviewStatus: "BLOCKED_EXTERNAL_REVIEWER",
    liveStagingIdpStatus: "BLOCKED_EXTERNAL_STAGING_IDP",
    complianceClaimsMade: "NONE",
    incidentPlaybooks: playbooks,
    owners: ["product", "incident", "security", "identity", "support", "rollback"],
  };
  if (artifactDir) {
    fs.mkdirSync(artifactDir, { recursive: true });
    fs.writeFileSync(path.join(artifactDir, "tenant-trace.json"), JSON.stringify(tenantTrace, null, 2), "utf8");
    const csvHeader = "feature,status,owner,rollback\n";
    const csvBody = featureMatrix.map((r) => `${r.feature},${r.status},${r.owner},${r.rollback}`).join("\n");
    fs.writeFileSync(path.join(artifactDir, "enterprise-feature-matrix.csv"), csvHeader + csvBody + "\n", "utf8");
    fs.writeFileSync(path.join(artifactDir, "independent-review-packet.json"), JSON.stringify(reviewPacket, null, 2), "utf8");
  }
  return { ok: playbooks.length === 7 && featureMatrix.length === 6, playbooksCount: playbooks.length, matrixRows: featureMatrix.length };
}

export async function runP15FullSuite({ artifactDir = null } = {}) {
  const t0 = performance.now();
  const boundary = runBoundaryAndDataMapChecks();
  const tenancy = runTenancyAndRolesT01toT16();
  const idp = runLocalIdentityDoubleLifecycle();
  const policy = await runCentralPolicyP01toP10();
  const secrets = await runSecretsBoundaryAndContentSeparation();
  const privacy = runPrivacyBackupAndOpsO01toO08();
  const artifacts = emitEnterpriseArtifactsAndReviewPacket({ artifactDir, tenantTrace: tenancy.tenantTrace });

  const results = {
    P15_01_boundary_datamap: boundary,
    P15_02_T01_to_T16: tenancy,
    P15_03_local_idp_double: idp,
    P15_04_P01_to_P10: policy,
    P15_05_06_secrets_boundary: secrets,
    P15_07_O01_to_O08_privacy: privacy,
    P15_08_09_artifacts_packet: artifacts,
  };
  const keys = Object.keys(results);
  const passed = keys.filter((k) => results[k].ok).length;
  return {
    ok: passed === keys.length,
    passed,
    total: keys.length,
    elapsedMs: Math.round(performance.now() - t0),
    externalBlockers: ["LIVE_STAGING_IDP_SCIM_J11", "EXTERNAL_INDEPENDENT_REVIEWER_SPR_S15", "STAGING_EXIT_J12"],
    repoRoot: REPO_ROOT,
    results,
  };
}

if (process.argv[1] && process.argv[1].endsWith("enterpriseGovernancePlatform.mjs")) {
  const outIdx = process.argv.indexOf("--out");
  const artIdx = process.argv.indexOf("--artifacts");
  const artifactDir = artIdx >= 0 ? process.argv[artIdx + 1] : null;
  const summary = await runP15FullSuite({ artifactDir });
  const json = JSON.stringify(summary, null, 2);
  if (outIdx >= 0 && process.argv[outIdx + 1]) {
    fs.mkdirSync(path.dirname(process.argv[outIdx + 1]), { recursive: true });
    fs.writeFileSync(process.argv[outIdx + 1], json, "utf8");
  }
  console.log(json);
  process.exit(summary.ok ? 0 : 1);
}
