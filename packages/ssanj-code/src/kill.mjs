// Kill switch, process-tree terminator, run registry inspection (`ssanj ps`),
// and lock-protected signed audit event appender for SSANJ Code v3.5.0.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { writeRevocationSentinel, getRevocationSentinelPath } from './credentialBroker.mjs';

const VERIFY_MODULE_URL = new URL('../../ssanj-verify/src/index.mjs', import.meta.url);
const WORKTREE_MODULE_URL = new URL('../../ssanj-daemon/src/worktree.mjs', import.meta.url);
const GENESIS_PREV_HASH = '0'.repeat(64);
const VALID_RISK_LEVELS = new Set(['low', 'medium', 'high', 'critical']);

export function resolveRepoAndCommonDir(cwd = process.cwd()) {
  const start = path.resolve(cwd);
  try {
    const repoRoot = execFileSync('git', ['rev-parse', '--show-toplevel'], {
      cwd: start,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    const commonDirRaw = execFileSync('git', ['rev-parse', '--git-common-dir'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    const gitCommonDir = path.resolve(repoRoot, commonDirRaw);
    return { repoRoot: fs.realpathSync(repoRoot), gitCommonDir, isGitRepo: true };
  } catch {
    return {
      repoRoot: start,
      gitCommonDir: path.join(start, '.ssanj-state'),
      isGitRepo: false,
    };
  }
}

export function getSsanjDirs(repoOrCwd = process.cwd()) {
  const { repoRoot, gitCommonDir, isGitRepo } = resolveRepoAndCommonDir(repoOrCwd);
  const ssanjRoot = path.join(gitCommonDir, 'ssanj');
  return {
    repoRoot,
    gitCommonDir,
    isGitRepo,
    ssanjRoot,
    runsDir: path.join(ssanjRoot, 'runs'),
    keysDir: path.join(ssanjRoot, 'keys'),
    bundlesDir: path.join(ssanjRoot, 'bundles'),
    walDir: path.join(ssanjRoot, 'wal'),
  };
}

export function atomicWriteJson(filePath, data, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, { encoding: 'utf8', mode });
  fs.renameSync(tmpPath, filePath);
}

export function atomicWriteText(filePath, text, mode = 0o644) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, text, { encoding: 'utf8', mode });
  fs.renameSync(tmpPath, filePath);
}

export function normalizeAstVerdictForAudit(verdict) {
  const out = {
    allowed: Boolean(verdict?.allowed ?? true),
    engine:
      typeof verdict?.engine === 'string' && verdict.engine.trim()
        ? verdict.engine.trim()
        : 'ast-tokenizer+shell-parser',
    findings: Array.isArray(verdict?.findings)
      ? verdict.findings.filter((item) => item && typeof item === 'object' && !Array.isArray(item))
      : [],
  };
  if (VALID_RISK_LEVELS.has(verdict?.riskLevel)) {
    out.riskLevel = verdict.riskLevel;
  }
  return out;
}

export function normalizeEgressLogForAudit(entries) {
  if (!Array.isArray(entries)) return [];
  return entries
    .filter((entry) => entry && typeof entry === 'object')
    .map((entry) => {
      const host = typeof entry.host === 'string' && entry.host.trim() ? entry.host.trim() : 'unknown';
      const status =
        Number.isInteger(entry.status) && entry.status >= 0 && entry.status <= 599 ? entry.status : 0;
      const out = {
        host,
        allowed: Boolean(entry.allowed),
        status,
      };
      if (Number.isInteger(entry.port) && entry.port >= 1 && entry.port <= 65535) {
        out.port = entry.port;
      }
      if (typeof entry.reason === 'string') {
        out.reason = entry.reason;
      }
      return out;
    });
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function withAuditLock(lockPath, fn, { timeoutMs = 2000, staleMs = 5000 } = {}) {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  const deadline = Date.now() + timeoutMs;
  let acquired = false;

  while (!acquired) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      fs.writeFileSync(fd, `${process.pid}\n`);
      fs.closeSync(fd);
      acquired = true;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > staleMs) {
          fs.rmSync(lockPath, { force: true });
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error(`Timed out acquiring audit lock: ${lockPath}`);
      }
      await sleepMs(8);
    }
  }

  try {
    return await fn();
  } finally {
    try {
      fs.rmSync(lockPath, { force: true });
    } catch {
      // Best-effort cleanup.
    }
  }
}

async function loadVerifyModule() {
  return import(VERIFY_MODULE_URL.href);
}

/**
 * Appends a single hash-chained, Ed25519-signed event to an existing (or new) `audit.jsonl`.
 * Caller should hold `withAuditLock(...)` when multiple processes may append concurrently.
 */
export async function appendSignedAuditEvent({ auditPath, privateKeyPem, keyId, eventPayload }) {
  const verifyMod = await loadVerifyModule();
  const privateKeyObj = crypto.createPrivateKey(privateKeyPem);
  const resolvedKeyId = keyId || verifyMod.computeKeyId(privateKeyObj);

  let existingLines = [];
  if (fs.existsSync(auditPath)) {
    const raw = fs.readFileSync(auditPath, 'utf8');
    existingLines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
  }

  let seq = 1;
  let prevHash = GENESIS_PREV_HASH;
  if (existingLines.length > 0) {
    const lastEvent = JSON.parse(existingLines[existingLines.length - 1]);
    seq = Number.isInteger(lastEvent.seq) ? lastEvent.seq + 1 : existingLines.length + 1;
    prevHash = typeof lastEvent.event_hash === 'string' ? lastEvent.event_hash : GENESIS_PREV_HASH;
  }

  const timestamp = eventPayload.timestamp ?? new Date().toISOString();
  const cleanPayload = JSON.parse(
    verifyMod.canonicalizeJson({
      seq,
      timestamp,
      action: eventPayload.action,
      ast_verdict: normalizeAstVerdictForAudit(eventPayload.ast_verdict),
      egress_log: normalizeEgressLogForAudit(eventPayload.egress_log),
      diff_sha256: eventPayload.diff_sha256,
      prev_hash: prevHash,
      key_id: resolvedKeyId,
    }),
  );

  const eventHash = verifyMod.sha256Hex(prevHash + verifyMod.canonicalizeJson(cleanPayload));
  const signature = crypto
    .sign(null, Buffer.from(eventHash, 'utf8'), privateKeyObj)
    .toString('base64');

  const event = {
    ...cleanPayload,
    event_hash: eventHash,
    signature,
  };
  const nextJsonl = `${[...existingLines, verifyMod.canonicalizeJson(event)].join('\n')}\n`;
  atomicWriteText(auditPath, nextJsonl, 0o644);
  return { event, auditJsonl: nextJsonl };
}

function readProcStat(pid) {
  try {
    const raw = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const closeParen = raw.lastIndexOf(')');
    if (closeParen === -1) return null;
    const fields = raw.slice(closeParen + 2).trim().split(/\s+/);
    // After ')': 0=state, 1=ppid, 2=pgrp
    const state = fields[0];
    const ppid = Number(fields[1]);
    const pgrp = Number(fields[2]);
    if (!Number.isInteger(ppid) || !Number.isInteger(pgrp)) return null;
    return { pid, state, ppid, pgrp };
  } catch {
    return null;
  }
}

export function getProcessGroupId(pid) {
  if (!Number.isInteger(pid) || pid <= 1) return null;
  if (process.platform === 'linux') {
    const stat = readProcStat(pid);
    if (stat) return stat.pgrp;
  }
  return null;
}

export function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (process.platform === 'linux') {
    const stat = readProcStat(pid);
    if (!stat) return false;
    // Zombie processes are already terminated awaiting waitpid.
    if (stat.state === 'Z' || stat.state === 'X') return false;
    return true;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}

export function readProcSnapshot() {
  const byPid = new Map();
  const childrenByPpid = new Map();
  if (process.platform !== 'linux') return { byPid, childrenByPpid };
  let entries;
  try {
    entries = fs.readdirSync('/proc');
  } catch {
    return { byPid, childrenByPpid };
  }
  for (const name of entries) {
    if (!/^\d+$/.test(name)) continue;
    const pid = Number(name);
    const stat = readProcStat(pid);
    if (!stat) continue;
    byPid.set(pid, stat);
    let list = childrenByPpid.get(stat.ppid);
    if (!list) {
      list = [];
      childrenByPpid.set(stat.ppid, list);
    }
    list.push(pid);
  }
  return { byPid, childrenByPpid };
}

export function collectDirectChildren(parentPid) {
  if (process.platform !== 'linux' || !Number.isInteger(parentPid) || parentPid <= 0) return [];
  const { byPid, childrenByPpid } = readProcSnapshot();
  const kids = childrenByPpid.get(parentPid) ?? [];
  return kids.map((pid) => byPid.get(pid)).filter(Boolean);
}

export function collectDescendantTree(rootPid) {
  const descendants = [];
  const pgrps = new Set();
  if (process.platform !== 'linux' || !Number.isInteger(rootPid) || rootPid <= 1) {
    return { descendants, pgrps };
  }
  const { byPid, childrenByPpid } = readProcSnapshot();
  const myPgrp = getProcessGroupId(process.pid);
  const visited = new Set([rootPid]);
  const queue = [rootPid];

  while (queue.length > 0) {
    const current = queue.shift();
    const kids = childrenByPpid.get(current) ?? [];
    for (const kidPid of kids) {
      if (visited.has(kidPid) || kidPid <= 1 || kidPid === process.pid) continue;
      visited.add(kidPid);
      const stat = byPid.get(kidPid);
      if (stat) {
        descendants.push(stat);
        if (stat.pgrp > 1 && stat.pgrp !== myPgrp) {
          pgrps.add(stat.pgrp);
        }
      }
      queue.push(kidPid);
    }
  }
  return { descendants, pgrps };
}

export function buildTaskkillArgs(pid) {
  return ['/PID', String(pid), '/T', '/F'];
}

export function killProcessTreeWin32(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    execFileSync('taskkill', buildTaskkillArgs(pid), { stdio: ['ignore', 'ignore', 'ignore'] });
    return true;
  } catch {
    return false;
  }
}

function sendSignalSafe(target, signal) {
  if (process.platform === 'win32' && signal === 'SIGKILL' && target > 0) {
    if (killProcessTreeWin32(target)) return true;
  }
  try {
    process.kill(target, signal);
    return true;
  } catch (err) {
    if (err.code === 'ESRCH') return false;
    return false;
  }
}

function readRunMeta(runsDir, runId) {
  const metaPath = path.join(runsDir, `${runId}.json`);
  if (!fs.existsSync(metaPath)) return null;
  return {
    metaPath,
    meta: JSON.parse(fs.readFileSync(metaPath, 'utf8')),
  };
}

export function listRuns({ repoRoot = process.cwd(), activeOnly = false } = {}) {
  const { runsDir } = getSsanjDirs(repoRoot);
  if (!fs.existsSync(runsDir)) return [];
  const files = fs.readdirSync(runsDir).filter((f) => f.endsWith('.json'));
  const runs = [];
  for (const file of files) {
    try {
      const meta = JSON.parse(fs.readFileSync(path.join(runsDir, file), 'utf8'));
      const alive = isPidAlive(meta.pid) || (meta.childPgid ? isPidAlive(meta.childPgid) : false);
      const revoked = Boolean(meta.revoked) || fs.existsSync(getRevocationSentinelPath(runsDir, meta.runId));
      const effectiveStatus = revoked && meta.status === 'RUNNING' ? 'KILLED' : meta.status;
      if (activeOnly && !alive && effectiveStatus !== 'RUNNING') continue;
      runs.push({
        ...meta,
        alive,
        revoked,
        effectiveStatus,
      });
    } catch {
      // Ignore malformed/partial files.
    }
  }
  runs.sort((a, b) => String(b.startedAt || '').localeCompare(String(a.startedAt || '')));
  return runs;
}

async function recordKillAuditEvent({ runsDir, meta }) {
  if (!meta.auditPath || !meta.keyPath) return false;
  if (!fs.existsSync(meta.keyPath)) return false;

  const lockPath = path.join(runsDir, `${meta.runId}.audit.lock`);
  return withAuditLock(lockPath, async () => {
    const verifyMod = await loadVerifyModule();
    const privateKeyPem = fs.readFileSync(meta.keyPath, 'utf8');

    // Preserve existing diff if wrap already wrote patch.diff; otherwise snapshot worktree diff.
    const patchPath = meta.bundleDir ? path.join(meta.bundleDir, 'patch.diff') : null;
    let diffText = '';
    if (patchPath && fs.existsSync(patchPath)) {
      diffText = fs.readFileSync(patchPath, 'utf8');
    } else if (meta.worktreePath && fs.existsSync(meta.worktreePath)) {
      try {
        const wtMod = await import(WORKTREE_MODULE_URL.href);
        diffText = wtMod.getWorktreeDiff(meta.worktreePath);
      } catch {
        diffText = '';
      }
      if (patchPath) {
        atomicWriteText(patchPath, diffText, 0o644);
      }
    } else if (patchPath) {
      atomicWriteText(patchPath, '', 0o644);
    }

    if (fs.existsSync(meta.auditPath)) {
      const existingRaw = fs.readFileSync(meta.auditPath, 'utf8');
      const alreadyHasKill = existingRaw
        .split(/\r?\n/)
        .filter(Boolean)
        .some((line) => {
          try {
            return JSON.parse(line).action === 'kill_switch_triggered';
          } catch {
            return false;
          }
        });
      if (alreadyHasKill) return true;
    }

    const diffSha256 = verifyMod.sha256Hex(diffText);
    await appendSignedAuditEvent({
      auditPath: meta.auditPath,
      privateKeyPem,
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
              message: `Run ${meta.runId} terminated via ssanj kill`,
            },
          ],
        },
        egress_log: [],
        diff_sha256: diffSha256,
      },
    });
    return true;
  });
}

/**
 * Immediately revokes the run's ephemeral credential token via sentinel file,
 * SIGKILLs the entire spawned process group/descendant tree, verifies death in <1000ms,
 * appends a signed `kill_switch_triggered` event to `audit.jsonl`, marks status KILLED,
 * and leaves the shadow worktree untouched for forensics.
 */
export async function killRun(runId, { repoRoot = process.cwd(), timeoutMs = 900 } = {}) {
  const startMs = Date.now();
  const { runsDir } = getSsanjDirs(repoRoot);
  const record = readRunMeta(runsDir, runId);
  if (!record) {
    throw new Error(`Run not found: ${runId} (searched ${runsDir})`);
  }
  const { metaPath, meta } = record;

  // 1. Write cross-process revocation sentinel immediately.
  const sentinelPath = writeRevocationSentinel(runsDir, runId, 'kill_switch_triggered');

  // 2. Collect live descendant tree and target process groups BEFORE sending SIGKILL.
  const myPid = process.pid;
  const myPgrp = getProcessGroupId(myPid);
  const isWrap = meta.kind === 'wrap';
  const wrapPid = Number.isInteger(meta.pid) ? meta.pid : null;
  const wrapPgrp = wrapPid ? getProcessGroupId(wrapPid) : null;
  const recordedChildPgid =
    Number.isInteger(meta.childPgid) && meta.childPgid > 1
      ? meta.childPgid
      : Number.isInteger(meta.pgid) && meta.pgid > 1 && meta.pgid !== wrapPid
        ? meta.pgid
        : null;

  const { descendants, pgrps } = wrapPid
    ? collectDescendantTree(wrapPid)
    : { descendants: [], pgrps: new Set() };

  const targetPgrps = new Set();
  const targetPids = new Set();

  if (recordedChildPgid && recordedChildPgid !== myPgrp && recordedChildPgid !== wrapPgrp) {
    targetPgrps.add(recordedChildPgid);
  }
  for (const pg of pgrps) {
    if (pg > 1 && pg !== myPgrp && (!isWrap || pg !== wrapPgrp)) {
      targetPgrps.add(pg);
    }
  }
  for (const d of descendants) {
    if (d.pid > 1 && d.pid !== myPid) {
      targetPids.add(d.pid);
    }
  }

  // If this entry is NOT a wrap supervisor (or pgid was set directly to the detached command group),
  // kill its process group and pid immediately.
  if (!isWrap) {
    if (Number.isInteger(meta.pgid) && meta.pgid > 1 && meta.pgid !== myPgrp) {
      targetPgrps.add(meta.pgid);
    }
    if (wrapPid && wrapPid > 1 && wrapPid !== myPid) {
      targetPids.add(wrapPid);
    }
  }

  // Also check if recordedChildPgid has its own descendants already detached.
  if (recordedChildPgid && recordedChildPgid !== myPgrp && recordedChildPgid !== wrapPgrp) {
    const sub = collectDescendantTree(recordedChildPgid);
    for (const d of sub.descendants) {
      if (d.pid > 1 && d.pid !== myPid) targetPids.add(d.pid);
    }
    for (const pg of sub.pgrps) {
      if (pg > 1 && pg !== myPgrp && pg !== wrapPgrp) targetPgrps.add(pg);
    }
  }

  // 3. Send SIGKILL to every target process group and PID.
  for (const pg of targetPgrps) {
    sendSignalSafe(-pg, 'SIGKILL');
  }
  for (const pid of targetPids) {
    if (process.platform === 'win32' && !isPidAlive(pid)) continue;
    sendSignalSafe(pid, 'SIGKILL');
  }

  // 4. Verify death of all child/descendant processes rapidly (<1000ms budget).
  const childDeadline = startMs + Math.min(450, Math.floor(timeoutMs * 0.55));
  while (Date.now() < childDeadline) {
    const anyChildAlive =
      [...targetPids].some((pid) => isPidAlive(pid)) ||
      (recordedChildPgid ? isPidAlive(recordedChildPgid) : false);
    if (!anyChildAlive) break;
    for (const pg of targetPgrps) sendSignalSafe(-pg, 'SIGKILL');
    for (const pid of targetPids) {
      if (isPidAlive(pid)) sendSignalSafe(pid, 'SIGKILL');
    }
    await sleepMs(10);
  }

  // If wrap supervisor is still alive, give it a brief window to notice child exit & finalize,
  // then escalate to direct SIGKILL on wrapPid (never killing shared test-runner pgrp).
  if (isWrap && wrapPid && wrapPid !== myPid && isPidAlive(wrapPid)) {
    const graceDeadline = startMs + Math.min(750, Math.floor(timeoutMs * 0.85));
    while (Date.now() < graceDeadline && isPidAlive(wrapPid)) {
      await sleepMs(15);
    }
    if (isPidAlive(wrapPid)) {
      sendSignalSafe(wrapPid, 'SIGKILL');
      const finalDeadline = startMs + timeoutMs;
      while (Date.now() < finalDeadline && isPidAlive(wrapPid)) {
        await sleepMs(10);
      }
    }
  }

  const aliveAfter = [];
  for (const pid of targetPids) {
    if (isPidAlive(pid)) aliveAfter.push(pid);
  }
  if (recordedChildPgid && isPidAlive(recordedChildPgid) && !aliveAfter.includes(recordedChildPgid)) {
    aliveAfter.push(recordedChildPgid);
  }
  if (!isWrap && wrapPid && isPidAlive(wrapPid) && !aliveAfter.includes(wrapPid)) {
    aliveAfter.push(wrapPid);
  }

  // 5. Append signed kill_switch_triggered event to audit.jsonl (lock-protected).
  let auditSigned = false;
  try {
    auditSigned = await recordKillAuditEvent({ runsDir, meta });
  } catch {
    auditSigned = false;
  }

  // 6. Update run metadata JSON while preserving the shadow worktree untouched for forensics.
  const killedInMs = Date.now() - startMs;
  const killedAt = new Date().toISOString();
  const latestMeta = readRunMeta(runsDir, runId)?.meta ?? meta;
  atomicWriteJson(metaPath, {
    ...latestMeta,
    status: 'KILLED',
    revoked: true,
    killedAt,
    killedInMs,
    killedPids: [...targetPids],
    killedPgrps: [...targetPgrps],
    auditSigned,
  });

  return {
    runId,
    killed: aliveAfter.length === 0,
    aliveAfter,
    killedInMs,
    killedPids: [...targetPids],
    killedPgrps: [...targetPgrps],
    revokedSentinelPath: sentinelPath,
    auditSigned,
    worktreePath: meta.worktreePath ?? null,
    status: 'KILLED',
  };
}

export async function killAllRuns({ repoRoot = process.cwd(), timeoutMs = 900 } = {}) {
  const runs = listRuns({ repoRoot, activeOnly: true });
  const results = [];
  for (const run of runs) {
    results.push(await killRun(run.runId, { repoRoot, timeoutMs }));
  }
  return results;
}

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (!tok.startsWith('--')) {
      positionals.push(tok);
      continue;
    }
    const eq = tok.indexOf('=');
    if (eq !== -1) {
      flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      continue;
    }
    const key = tok.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('--') && key !== 'all' && key !== 'json') {
      flags[key] = next;
      i += 1;
    } else {
      flags[key] = true;
    }
  }
  return { positionals, flags };
}

export async function runKillCli(argv = []) {
  const { positionals, flags } = parseArgs(argv);
  const repoRoot = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();

  if (flags.all) {
    const results = await killAllRuns({ repoRoot });
    if (flags.json) {
      process.stdout.write(`${JSON.stringify({ killed: results }, null, 2)}\n`);
    } else if (results.length === 0) {
      process.stdout.write('No active SSANJ runs to kill.\n');
    } else {
      for (const r of results) {
        process.stdout.write(
          `KILLED ${r.runId} in ${r.killedInMs}ms (pgrps=${r.killedPgrps.join(',') || '-'}, auditSigned=${r.auditSigned}, worktree preserved)\n`,
        );
      }
    }
    return results.every((r) => r.killed) ? 0 : 1;
  }

  const runId = positionals[0];
  if (!runId) {
    process.stderr.write('Usage: ssanj kill <run-id> | --all [--repo <path>] [--json]\n');
    return 2;
  }

  try {
    const res = await killRun(runId, { repoRoot });
    if (flags.json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      process.stdout.write(
        `KILLED ${res.runId} in ${res.killedInMs}ms (revoked=${Boolean(res.revokedSentinelPath)}, auditSigned=${res.auditSigned}, aliveAfter=${res.aliveAfter.length}, worktree=${res.worktreePath ?? '-'})\n`,
      );
    }
    return res.killed ? 0 : 1;
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 1;
  }
}

export async function runPsCli(argv = []) {
  const { flags } = parseArgs(argv);
  const repoRoot = typeof flags.repo === 'string' ? path.resolve(flags.repo) : process.cwd();
  const activeOnly = Boolean(flags.active);
  const runs = listRuns({ repoRoot, activeOnly });

  if (flags.json) {
    process.stdout.write(`${JSON.stringify({ runs }, null, 2)}\n`);
    return 0;
  }
  if (runs.length === 0) {
    process.stdout.write('No SSANJ runs found.\n');
    return 0;
  }
  const header = ['RUN_ID', 'STATUS', 'ALIVE', 'PID', 'PGID', 'COMMAND', 'WORKTREE'].join('\t');
  const lines = [header];
  for (const r of runs) {
    const cmd = [r.command, ...(Array.isArray(r.args) ? r.args : [])].join(' ').slice(0, 48);
    lines.push(
      [
        r.runId,
        r.effectiveStatus ?? r.status ?? 'UNKNOWN',
        r.alive ? 'yes' : 'no',
        r.pid ?? '-',
        r.childPgid ?? r.pgid ?? '-',
        cmd || '-',
        r.worktreePath ?? '-',
      ].join('\t'),
    );
  }
  process.stdout.write(`${lines.join('\n')}\n`);
  return 0;
}
