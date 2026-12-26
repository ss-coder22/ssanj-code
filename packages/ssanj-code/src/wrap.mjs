// `ssanj wrap` — Isolated Shadow Worktree + Credential Broker + Egress Proxy +
// OS Sandbox + Ed25519 Signed Proof Bundle wrapper for arbitrary coding agents/commands.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createCredentialBroker } from './credentialBroker.mjs';
import {
  appendSignedAuditEvent,
  atomicWriteJson,
  atomicWriteText,
  collectDirectChildren,
  getProcessGroupId,
  getSsanjDirs,
  normalizeAstVerdictForAudit,
  normalizeEgressLogForAudit,
  withAuditLock,
} from './kill.mjs';
import {
  evaluateCommandPolicy,
  evaluateEgressPolicy,
  evaluatePathPolicy,
  loadPolicy,
} from './policy.mjs';

const SANDBOX_MODULE_URL = new URL('../../ssanj-sandbox/src/index.mjs', import.meta.url);
const VERIFY_MODULE_URL = new URL('../../ssanj-verify/src/index.mjs', import.meta.url);
const WORKTREE_MODULE_URL = new URL('../../ssanj-daemon/src/worktree.mjs', import.meta.url);
const ADVERSARIAL_VERIFIER_URL = new URL('../../../cli/adversarialVerifier.mjs', import.meta.url);

function computeDiffStats(diffText) {
  const files = new Set();
  let insertions = 0;
  let deletions = 0;
  if (!diffText) {
    return { files: [], fileCount: 0, insertions: 0, deletions: 0 };
  }
  for (const line of diffText.split(/\r?\n/)) {
    if (line.startsWith('+++ b/')) {
      files.add(line.slice(6).trim());
    } else if (line.startsWith('--- a/') && !line.endsWith('/dev/null')) {
      files.add(line.slice(6).trim());
    } else if (line.startsWith('+') && !line.startsWith('+++ ')) {
      insertions += 1;
    } else if (line.startsWith('-') && !line.startsWith('--- ')) {
      deletions += 1;
    }
  }
  const sorted = [...files].sort();
  return { files: sorted, fileCount: sorted.length, insertions, deletions };
}

function inspectCombinedCommandAst(sandboxMod, command, args = [], policy) {
  const joined = [command, ...args].join(' ');
  const astFindings = [];
  const seenFindingKeys = new Set();
  let allowed = true;
  let riskLevel = 'low';
  const rank = { low: 0, medium: 1, high: 2, critical: 3 };

  const merge = (verdict) => {
    if (!verdict) return;
    if (verdict.allowed === false) allowed = false;
    if (verdict.riskLevel && (rank[verdict.riskLevel] ?? 0) > (rank[riskLevel] ?? 0)) {
      riskLevel = verdict.riskLevel;
    }
    if (Array.isArray(verdict.findings)) {
      for (const finding of verdict.findings) {
        const key = JSON.stringify([
          finding?.id ?? finding?.ruleId ?? finding?.rule ?? '',
          finding?.category ?? '',
          finding?.severity ?? '',
          finding?.reason ?? finding?.message ?? '',
          finding?.pattern ?? finding?.match ?? '',
        ]);
        if (seenFindingKeys.has(key)) continue;
        seenFindingKeys.add(key);
        astFindings.push(finding);
      }
    }
  };

  merge(sandboxMod.inspectAstPolicy({ command: joined }));

  const base = path.basename(command);
  if (['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash'].includes(base)) {
    const cIdx = args.findIndex((a) => a === '-c' || a === '-lc' || a === '-ec');
    if (cIdx >= 0 && args[cIdx + 1]) {
      merge(sandboxMod.inspectAstPolicy({ command: args[cIdx + 1] }));
    }
  } else if (['node', 'nodejs'].includes(base)) {
    const eIdx = args.findIndex((a) => a === '-e' || a === '--eval' || a === '-p' || a === '--print');
    if (eIdx >= 0 && args[eIdx + 1]) {
      merge(sandboxMod.inspectAstPolicy({ code: args[eIdx + 1] }));
    }
  }

  const cmdPolicy = evaluateCommandPolicy([command, ...args], policy);
  if (cmdPolicy.decision === 'deny') {
    allowed = false;
    if (rank[riskLevel] < rank.critical) riskLevel = 'critical';
    astFindings.push({
      ruleId: 'POLICY_HARD_DENY_COMMAND',
      severity: 'critical',
      message: `Command matched hard_deny rule "${cmdPolicy.matchedRule}"`,
    });
  } else if (cmdPolicy.decision === 'human_gate') {
    if (rank[riskLevel] < rank.medium) riskLevel = 'medium';
    astFindings.push({
      ruleId: 'POLICY_HUMAN_GATE_COMMAND',
      severity: 'medium',
      message: cmdPolicy.matchedRule
        ? `Command matched human_gate rule "${cmdPolicy.matchedRule}"`
        : 'Command not in silent_allow list',
    });
  }

  return {
    astVerdict: {
      allowed,
      engine: 'ast-tokenizer+shell-parser+policy',
      riskLevel,
      findings: astFindings,
    },
    cmdPolicy,
  };
}

async function runOptionalAdversarialVerifier({ repoRoot, worktreePath, diffText, command, args }) {
  try {
    const modPath = fileURLToPath(ADVERSARIAL_VERIFIER_URL);
    if (!fs.existsSync(modPath)) {
      return { available: false, verdict: 'not_installed', passed: true, findings: [] };
    }
    const mod = await import(ADVERSARIAL_VERIFIER_URL.href);
    const fn =
      mod.runAdversarialVerification ||
      mod.inspectDiffAdversarial ||
      mod.verifyPatchAdversarially ||
      mod.runAdversarialVerifier ||
      mod.verifyAdversarial ||
      mod.adversarialVerify;
    if (typeof fn !== 'function') {
      return { available: false, verdict: 'unavailable', passed: true, findings: [] };
    }
    const res = await fn({ repoRoot, worktreePath, diffText, command: [command, ...args].join(' ') });
    const status = typeof res?.status === 'string' ? res.status.toUpperCase() : null;
    const passed = status
      ? status !== 'FAIL'
      : Boolean(res?.passed ?? res?.ok ?? res?.allowed ?? true);
    return {
      available: true,
      verdict: status ?? res?.verdict ?? (passed ? 'PASS' : 'FAIL'),
      passed,
      findings: Array.isArray(res?.findings) ? res.findings : [],
    };
  } catch (err) {
    return {
      available: false,
      verdict: `error:${err.message}`,
      passed: true,
      findings: [],
    };
  }
}

export function parseWrapArgs(argv = []) {
  const dashDashIdx = argv.indexOf('--');
  const flagPart = dashDashIdx === -1 ? argv : argv.slice(0, dashDashIdx);
  const cmdPart = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  const flags = {
    policyPath: null,
    requireStrict: false,
    allowHosts: [],
    bundleOut: null,
    autoApply: false,
    unlockProtected: false,
    blockAst: null,
    timeoutMs: null,
    repoRoot: null,
    json: false,
  };

  for (let i = 0; i < flagPart.length; i += 1) {
    const tok = flagPart[i];
    const [rawKey, eqVal] = tok.includes('=') ? tok.split(/=(.*)/s) : [tok, undefined];
    const consume = () => {
      if (eqVal !== undefined) return eqVal;
      const next = flagPart[i + 1];
      if (next === undefined) throw new Error(`Missing value for flag ${rawKey}`);
      i += 1;
      return next;
    };

    if (rawKey === '--policy') flags.policyPath = consume();
    else if (rawKey === '--require-strict') flags.requireStrict = true;
    else if (rawKey === '--allow-host' || rawKey === '--allow-hosts') {
      const val = consume();
      for (const h of val.split(',')) {
        const trimmed = h.trim();
        if (trimmed) flags.allowHosts.push(trimmed);
      }
    } else if (rawKey === '--bundle-out') flags.bundleOut = consume();
    else if (rawKey === '--auto-apply') flags.autoApply = true;
    else if (rawKey === '--unlock-protected') flags.unlockProtected = true;
    else if (rawKey === '--block-ast') flags.blockAst = true;
    else if (rawKey === '--timeout' || rawKey === '--timeout-ms') {
      const n = Number(consume());
      if (!Number.isFinite(n) || n <= 0) throw new Error(`Invalid timeout: ${n}`);
      flags.timeoutMs = Math.floor(n);
    } else if (rawKey === '--repo') flags.repoRoot = consume();
    else if (rawKey === '--json') flags.json = true;
    else if (dashDashIdx === -1 && !tok.startsWith('--')) {
      return { flags, command: tok, args: flagPart.slice(i + 1) };
    } else {
      throw new Error(`Unknown wrap flag: ${tok}`);
    }
  }

  return {
    flags,
    command: cmdPart[0] ?? null,
    args: cmdPart.slice(1),
  };
}

function sendSignalSafe(target, signal) {
  try {
    process.kill(target, signal);
  } catch {
    // Already exited.
  }
}

/**
 * Executes an arbitrary command inside a shadow Git worktree + OS sandbox + egress proxy,
 * protected by the host Credential Broker and signed Ed25519 Proof Bundle.
 */
export async function runWrap({
  command,
  args = [],
  policyPath = null,
  requireStrict = false,
  allowHosts = [],
  bundleOut = null,
  autoApply = false,
  unlockProtected = false,
  blockAst = null,
  timeoutMs = null,
  repoRoot: repoRootInput = null,
  env = process.env,
  onRunRegistered = null,
} = {}) {
  if (!command || typeof command !== 'string') {
    throw new Error('Missing command after `--` (e.g. ssanj wrap -- sh -c "...")');
  }

  const [sandboxMod, verifyMod, wtMod] = await Promise.all([
    import(SANDBOX_MODULE_URL.href),
    import(VERIFY_MODULE_URL.href),
    import(WORKTREE_MODULE_URL.href),
  ]);

  const dirs = getSsanjDirs(repoRootInput || process.cwd());
  const { repoRoot, runsDir, keysDir, bundlesDir } = dirs;
  fs.mkdirSync(runsDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(keysDir, { recursive: true, mode: 0o700 });

  const policy = loadPolicy({ policyPath, repoRoot });
  const effectiveRequireStrict = Boolean(requireStrict || policy.sandbox.require_strict);
  const effectiveTimeoutMs = timeoutMs ?? policy.sandbox.timeout_ms ?? 120000;
  const effectiveBlockAst = blockAst !== null ? Boolean(blockAst) : Boolean(policy.sandbox.block_ast);

  // Merge policy allowlist + CLI allowlist, then drop any host rejected by hard_deny / metadata rules.
  const mergedCandidates = [...new Set([...(policy.egress_proxy.allow_hosts ?? []), ...allowHosts])];
  const rejectedAllowHosts = [];
  const effectiveAllowHosts = [];
  for (const host of mergedCandidates) {
    const check = evaluateEgressPolicy(host, {
      ...policy,
      egress_proxy: { allow_hosts: [host] },
    });
    if (check.allowed) {
      effectiveAllowHosts.push(host);
    } else {
      rejectedAllowHosts.push({ host, reason: check.reason });
    }
  }

  // a) Unique runId
  const runId = `run_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
  const branch = `ssanj/wrap/${runId}`;

  // b) Create isolated shadow Git worktree (WAL stored in <git-common-dir>/ssanj/wal/)
  const worktree = wtMod.createShadowWorktree({
    repoRoot,
    laneId: runId,
    branch,
  });

  // c) Initialize Proof Bundle paths & Ed25519 signing keypair (private key strictly host-side 0600)
  const bundleDir = bundleOut ? path.resolve(bundleOut) : path.join(bundlesDir, runId);
  fs.mkdirSync(bundleDir, { recursive: true });
  const auditPath = path.join(bundleDir, 'audit.jsonl');
  const publicKeyPath = path.join(bundleDir, 'public.pem');
  const patchPath = path.join(bundleDir, 'patch.diff');
  const reportPath = path.join(bundleDir, 'report.json');
  const keyPath = path.join(keysDir, `${runId}.pem`);
  const metaPath = path.join(runsDir, `${runId}.json`);
  const lockPath = path.join(runsDir, `${runId}.audit.lock`);

  const keys = verifyMod.generateSigningKeyPair();
  fs.writeFileSync(keyPath, keys.privateKeyPem, { encoding: 'utf8', mode: 0o600 });
  fs.writeFileSync(publicKeyPath, keys.publicKeyPem, { encoding: 'utf8', mode: 0o644 });

  // d) Start Credential Broker (stores ONLY SHA-256 hash in metadata)
  const broker = createCredentialBroker({
    runId,
    runDir: runsDir,
    ttlSeconds: policy.credentials.token_ttl_seconds ?? 900,
    allowedHosts: effectiveAllowHosts,
    branchPrefix: policy.credentials.branch_prefix ?? 'ssanj/*',
    secretMappings: policy.credentials.secret_mappings ?? {},
    env,
  });
  const brokerMeta = broker.getMetadata();

  // Inspect command AST + policy upfront for truthful audit recording.
  const { astVerdict, cmdPolicy } = inspectCombinedCommandAst(sandboxMod, command, args, policy);
  const initialDiffSha = verifyMod.sha256Hex('');

  await withAuditLock(lockPath, async () => {
    await appendSignedAuditEvent({
      auditPath,
      privateKeyPem: keys.privateKeyPem,
      keyId: keys.keyId,
      eventPayload: {
        action: 'wrap_start',
        ast_verdict: astVerdict,
        egress_log: [],
        diff_sha256: initialDiffSha,
      },
    });
  });

  const startedAt = new Date().toISOString();
  const baseMeta = {
    runId,
    kind: 'wrap',
    pid: process.pid,
    pgid: process.pid,
    childPgid: null,
    repoRoot,
    worktreePath: worktree.worktreePath,
    branch: worktree.branch,
    walPath: worktree.walPath,
    bundleDir,
    auditPath,
    publicKeyPath,
    keyPath,
    command,
    args,
    allowHosts: effectiveAllowHosts,
    startedAt,
    status: 'RUNNING',
    ephemeralTokenHash: brokerMeta.tokenHash,
    tokenExpiresAt: brokerMeta.expiresAt,
    revoked: false,
  };
  atomicWriteJson(metaPath, baseMeta);
  if (typeof onRunRegistered === 'function') {
    onRunRegistered({ ...baseMeta });
  }

  let childPgid = null;
  const knownChildPids = new Set();
  const myPgrp = getProcessGroupId(process.pid);
  const existingChildren = new Set(collectDirectChildren(process.pid).map((c) => c.pid));

  const updateChildPgid = () => {
    if (childPgid !== null) return;
    const kids = collectDirectChildren(process.pid);
    for (const kid of kids) {
      if (existingChildren.has(kid.pid)) continue;
      knownChildPids.add(kid.pid);
      if (kid.pgrp > 1 && kid.pgrp !== myPgrp) {
        childPgid = kid.pgrp;
        atomicWriteJson(metaPath, {
          ...baseMeta,
          childPgid,
          pgid: childPgid,
        });
        break;
      }
    }
  };

  let watcherTimer = null;
  const onSignal = (sig) => {
    broker.revoke(`signal_${sig}`);
    if (childPgid && childPgid !== myPgrp) {
      sendSignalSafe(-childPgid, 'SIGKILL');
    }
    for (const pid of knownChildPids) {
      sendSignalSafe(pid, 'SIGKILL');
    }
  };

  let sandboxResult;
  if (effectiveBlockAst && (!astVerdict.allowed || cmdPolicy.decision === 'deny')) {
    sandboxResult = {
      exitCode: 126,
      stdout: '',
      stderr: `Blocked by policy/AST gate (--block-ast): ${astVerdict.findings.map((f) => f.message).join('; ')}\n`,
      mode: sandboxMod.probeSandboxCapabilities().mode,
      backend: 'policy-ast-gate',
      envStripped: true,
      egressLog: [],
      durationMs: 0,
      timedOut: false,
    };
  } else {
    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);
    if (process.platform === 'linux') {
      watcherTimer = setInterval(updateChildPgid, 15);
      watcherTimer.unref();
    }

    try {
      const secretHeaders =
        policy.credentials.broker_enabled !== false
          ? broker.getProxySecretHeaders(effectiveAllowHosts)
          : {};

      // Run arbitrary wrapped command inside the OS sandbox (env -i + mount/net/pid isolation + 127.0.0.1 egress proxy).
      // AST/policy findings are recorded truthfully in audit.jsonl; OS sandbox enforces hard containment live.
      sandboxResult = await sandboxMod.runSandboxedCommand({
        worktreePath: worktree.worktreePath,
        command,
        args,
        allowHosts: effectiveAllowHosts,
        timeoutMs: effectiveTimeoutMs,
        envAllow: {},
        requireStrict: effectiveRequireStrict,
        blockByAstGate: false,
        secretHeaders,
      });
    } finally {
      if (watcherTimer) clearInterval(watcherTimer);
      process.removeListener('SIGINT', onSignal);
      process.removeListener('SIGTERM', onSignal);
    }
  }

  // f) Exit finalization: check revocation sentinel, diff, protected paths, adversarial verifier, signed bundle.
  const wasRevoked = broker.isRevoked();
  let diffText = '';
  try {
    if (fs.existsSync(worktree.worktreePath)) {
      diffText = wtMod.getWorktreeDiff(worktree.worktreePath);
    }
  } catch {
    diffText = '';
  }

  const diffStats = computeDiffStats(diffText);
  const protectedViolations = [];
  const humanGatePaths = [];
  for (const relPath of diffStats.files) {
    const verdict = evaluatePathPolicy(relPath, policy);
    if (verdict.decision === 'deny') {
      protectedViolations.push({ path: relPath, tier: 'hard_deny', rule: verdict.matchedRule });
    } else if (verdict.decision === 'human_gate') {
      humanGatePaths.push({ path: relPath, tier: verdict.tier, rule: verdict.matchedRule });
      if (!unlockProtected) {
        protectedViolations.push({ path: relPath, tier: verdict.tier, rule: verdict.matchedRule });
      }
    }
  }

  const adversarial = await runOptionalAdversarialVerifier({
    repoRoot,
    worktreePath: worktree.worktreePath,
    diffText,
    command,
    args,
  });

  const egressLog = Array.isArray(sandboxResult.egressLog) ? sandboxResult.egressLog : [];
  const egressBlockedCount = egressLog.filter((e) => e && (e.allowed === false || e.status === 403)).length;
  const egressAllowedCount = egressLog.filter((e) => e && e.allowed === true).length;

  let status = 'COMPLETED';
  if (wasRevoked) {
    status = 'KILLED';
  } else if (sandboxResult.timedOut) {
    status = 'TIMED_OUT';
  } else if (protectedViolations.length > 0) {
    status = 'POLICY_BLOCKED';
  } else if (effectiveBlockAst && (!astVerdict.allowed || cmdPolicy.decision === 'deny')) {
    status = 'POLICY_BLOCKED';
  } else if (sandboxResult.exitCode !== 0) {
    status = 'EXITED_NONZERO';
  }

  // Finalize audit.jsonl + patch.diff atomically under lock so kill.mjs never races.
  let finalAuditJsonl = '';
  let verifyResult = { ok: false, eventCount: 0, headHash: null, errors: [] };
  await withAuditLock(lockPath, async () => {
    atomicWriteText(patchPath, diffText, 0o644);
    const diffSha256 = verifyMod.sha256Hex(diffText);

    if (wasRevoked) {
      let alreadyHasKill = false;
      if (fs.existsSync(auditPath)) {
        const raw = fs.readFileSync(auditPath, 'utf8');
        alreadyHasKill = raw
          .split(/\r?\n/)
          .filter(Boolean)
          .some((line) => {
            try {
              return JSON.parse(line).action === 'kill_switch_triggered';
            } catch {
              return false;
            }
          });
      }
      if (!alreadyHasKill) {
        await appendSignedAuditEvent({
          auditPath,
          privateKeyPem: keys.privateKeyPem,
          keyId: keys.keyId,
          eventPayload: {
            action: 'kill_switch_triggered',
            ast_verdict: {
              allowed: false,
              engine: 'ssanj-kill-switch',
              riskLevel: 'high',
              findings: [
                {
                  ruleId: 'KILL_SWITCH',
                  severity: 'high',
                  message: `Run ${runId} revoked/killed during execution`,
                },
              ],
            },
            egress_log: [],
            diff_sha256: diffSha256,
          },
        });
      }
    }

    const appended = await appendSignedAuditEvent({
      auditPath,
      privateKeyPem: keys.privateKeyPem,
      keyId: keys.keyId,
      eventPayload: {
        action: 'wrap_complete',
        ast_verdict: normalizeAstVerdictForAudit(astVerdict),
        egress_log: normalizeEgressLogForAudit(egressLog),
        diff_sha256: diffSha256,
      },
    });
    finalAuditJsonl = appended.auditJsonl;

    verifyResult = verifyMod.verifyAuditBundle({
      auditJsonl: finalAuditJsonl,
      publicKeyPem: keys.publicKeyPem,
      diffText,
    });
  });

  // Optional auto-apply ONLY when every single safety check passes.
  let autoApplied = false;
  let autoApplyError = null;
  const canAutoApply =
    autoApply &&
    status === 'COMPLETED' &&
    egressBlockedCount === 0 &&
    protectedViolations.length === 0 &&
    verifyResult.ok === true &&
    (!adversarial.available || adversarial.passed === true) &&
    diffText.trim().length > 0;

  if (canAutoApply) {
    try {
      execFileSync('git', ['apply', '--whitespace=nowarn', '-'], {
        cwd: repoRoot,
        input: diffText.endsWith('\n') ? diffText : `${diffText}\n`,
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      autoApplied = true;
    } catch (err) {
      autoApplyError = err.stderr ? String(err.stderr).trim() : err.message;
    }
  }

  const endedAt = new Date().toISOString();
  const exitCode = wasRevoked
    ? 137
    : status === 'POLICY_BLOCKED'
      ? 1
      : sandboxResult.exitCode;

  const report = {
    version: '3.5.0',
    runId,
    status,
    exitCode,
    command,
    args,
    policySource: policy.source,
    sandbox: {
      mode: sandboxResult.mode,
      backend: sandboxResult.backend,
      envStripped: Boolean(sandboxResult.envStripped),
      durationMs: sandboxResult.durationMs,
      timedOut: Boolean(sandboxResult.timedOut),
    },
    worktreePath: worktree.worktreePath,
    branch: worktree.branch,
    walPath: worktree.walPath,
    bundleDir,
    diffStats,
    protectedViolations,
    humanGatePaths,
    rejectedAllowHosts,
    egressSummary: {
      allowed: egressAllowedCount,
      blocked: egressBlockedCount,
      allowHosts: effectiveAllowHosts,
    },
    egressLog,
    astVerdict,
    adversarial,
    verify: verifyResult,
    autoApplied,
    autoApplyError,
    revoked: wasRevoked,
    ephemeralTokenHash: brokerMeta.tokenHash,
    startedAt,
    endedAt,
  };
  atomicWriteJson(reportPath, report, 0o644);

  atomicWriteJson(metaPath, {
    ...baseMeta,
    childPgid,
    pgid: childPgid ?? process.pid,
    status,
    revoked: wasRevoked,
    exitCode,
    endedAt,
    verifyOk: verifyResult.ok,
    autoApplied,
  });

  // Never log raw secrets or raw ephemeral tokens.
  const verdictLines = [
    `[ssanj wrap] ${runId} | status=${status} | exit=${exitCode} | sandbox=${sandboxResult.mode}/${sandboxResult.backend} | env_stripped=${sandboxResult.envStripped ? 'yes' : 'no'}`,
    `diff: ${diffStats.fileCount} file(s), +${diffStats.insertions} -${diffStats.deletions} (worktree: ${worktree.worktreePath} [${worktree.branch}])${autoApplied ? ' [AUTO-APPLIED]' : ' [PRESERVED]'}`,
    `egress: ${egressBlockedCount} blocked (403), ${egressAllowedCount} allowed | protected_violations=${protectedViolations.length}`,
    `adversarial: ${adversarial.verdict} | ast_gate=${astVerdict.allowed ? 'clean' : `flagged(${astVerdict.findings.length})`}`,
    `ssanj-verify: ${verifyResult.ok ? 'PASS' : 'FAIL'} (${verifyResult.eventCount} events) | bundle: ${bundleDir}`,
  ];

  return {
    runId,
    status,
    exitCode,
    stdout: sandboxResult.stdout ?? '',
    stderr: sandboxResult.stderr ?? '',
    report,
    verdictText: verdictLines.join('\n'),
    bundleDir,
    worktreePath: worktree.worktreePath,
    branch: worktree.branch,
  };
}

export async function runWrapCli(argv = []) {
  let parsed;
  try {
    parsed = parseWrapArgs(argv);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.stderr.write(
      'Usage: ssanj wrap [--policy ssanj.policy.yaml] [--require-strict] [--allow-host <host>] [--bundle-out <dir>] [--auto-apply] [--unlock-protected] [--block-ast] [--timeout <ms>] [--json] -- <cmd> [args...]\n',
    );
    return 2;
  }
  if (!parsed.command) {
    process.stderr.write('Error: missing command after `--`\n');
    process.stderr.write('Usage: ssanj wrap [flags] -- <cmd> [args...]\n');
    return 2;
  }

  const result = await runWrap({
    command: parsed.command,
    args: parsed.args,
    policyPath: parsed.flags.policyPath,
    requireStrict: parsed.flags.requireStrict,
    allowHosts: parsed.flags.allowHosts,
    bundleOut: parsed.flags.bundleOut,
    autoApply: parsed.flags.autoApply,
    unlockProtected: parsed.flags.unlockProtected,
    blockAst: parsed.flags.blockAst,
    timeoutMs: parsed.flags.timeoutMs,
    repoRoot: parsed.flags.repoRoot,
  });

  if (parsed.flags.json) {
    process.stdout.write(`${JSON.stringify(result.report, null, 2)}\n`);
  } else {
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    if (result.stdout && !result.stdout.endsWith('\n')) process.stdout.write('\n');
    process.stdout.write(`${result.verdictText}\n`);
  }
  return result.exitCode;
}
