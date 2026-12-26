import { randomUUID } from 'node:crypto';
import path from 'node:path';
import {
  applyDiffToWorktree,
  applyEditsToWorktree,
  createShadowWorktree,
  detectLaneConflicts,
  extractAddedLinesByFile,
  getWorktreeDiff,
  rollbackShadowWorktree,
} from './worktree.mjs';

const SANDBOX_MODULE_URL = new URL('../../ssanj-sandbox/src/index.mjs', import.meta.url);

export class DaemonHttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'DaemonHttpError';
    this.status = status;
    this.code = code;
  }
}

export async function loadSandboxModule(override) {
  if (override) return override;
  try {
    return await import(SANDBOX_MODULE_URL.href);
  } catch (err) {
    throw new Error(
      `Failed to load @ssanj/sandbox from ${SANDBOX_MODULE_URL.pathname}: ${err.message}`
    );
  }
}

function summarizeFindings(verdicts) {
  const findings = [];
  let allowed = true;
  let engine = 'ast-tokenizer+shell-parser';
  let riskLevel = 'low';
  const rank = { low: 0, medium: 1, high: 2, critical: 3 };

  for (const verdict of verdicts) {
    if (!verdict) continue;
    if (verdict.engine) engine = verdict.engine;
    if (verdict.allowed === false) allowed = false;
    if (verdict.riskLevel && (rank[verdict.riskLevel] ?? 0) > (rank[riskLevel] ?? 0)) {
      riskLevel = verdict.riskLevel;
    }
    if (Array.isArray(verdict.findings)) {
      findings.push(...verdict.findings);
    }
  }

  return { allowed, engine, riskLevel, findings };
}

function formatHunk(hunk) {
  return {
    id: hunk.id,
    sessionId: hunk.sessionId,
    laneId: hunk.laneId,
    branch: hunk.branch,
    walPath: hunk.walPath,
    files: hunk.files,
    diffText: hunk.diffText,
    astVerdict: hunk.astVerdict,
    status: hunk.status,
    conflictFiles: hunk.conflictFiles ?? [],
    applied: hunk.applied ?? false,
    error: hunk.error ?? null,
    rollback: hunk.rollback ?? null,
    createdAt: hunk.createdAt,
    updatedAt: hunk.updatedAt,
    decidedAt: hunk.decidedAt ?? null,
  };
}

function formatSession(sess, hunksMap) {
  const hunks = sess.hunkIds
    .map((id) => hunksMap.get(id))
    .filter(Boolean)
    .map(formatHunk);

  return {
    id: sess.id,
    name: sess.name,
    repoRoot: sess.repoRoot,
    allowHosts: [...sess.allowHosts],
    metadata: sess.metadata,
    status: sess.status,
    laneIds: [...sess.laneIds],
    hunkIds: [...sess.hunkIds],
    hunks,
    walPaths: [...sess.walPaths],
    eventsCount: sess.events.length,
    createdAt: sess.createdAt,
    updatedAt: sess.updatedAt,
  };
}

/**
 * Creates a stateful in-memory swarm coordinator managing sessions, isolated shadow
 * worktrees, conflict detection, pending review hunks, WAL entries, and live event streams.
 */
export function createSwarmManager({ repoRoot, allowHosts = [], sandbox } = {}) {
  const defaultRepoRoot = repoRoot ? path.resolve(repoRoot) : process.cwd();
  const defaultAllowHosts = Array.isArray(allowHosts) ? [...allowHosts] : [];
  const sessions = new Map();
  const hunks = new Map();
  const subscribers = new Map();
  const walEntries = [];

  function emit(sessionId, type, payload = {}) {
    const sess = sessions.get(sessionId);
    if (!sess) return null;
    const now = new Date().toISOString();
    const event = {
      id: `evt_${randomUUID().replace(/-/g, '').slice(0, 12)}`,
      seq: sess.events.length + 1,
      sessionId,
      type,
      timestamp: now,
      payload,
    };
    sess.events.push(event);
    sess.updatedAt = now;

    const listeners = subscribers.get(sessionId);
    if (listeners) {
      for (const listener of listeners) {
        try {
          listener(event);
        } catch {
          // Never let a disconnected subscriber break event dispatch.
        }
      }
    }
    return event;
  }

  function createSession({ name, repoRoot: overrideRoot, allowHosts: overrideHosts, metadata = {} } = {}) {
    const id = `sess_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const now = new Date().toISOString();
    const resolvedRoot = overrideRoot ? path.resolve(overrideRoot) : defaultRepoRoot;
    const resolvedHosts = Array.isArray(overrideHosts) ? [...overrideHosts] : [...defaultAllowHosts];
    const sess = {
      id,
      name: typeof name === 'string' && name.trim() ? name.trim() : 'default',
      repoRoot: resolvedRoot,
      allowHosts: resolvedHosts,
      metadata: metadata && typeof metadata === 'object' ? metadata : {},
      status: 'active',
      laneIds: [],
      hunkIds: [],
      walPaths: [],
      events: [],
      createdAt: now,
      updatedAt: now,
    };
    sessions.set(id, sess);
    emit(id, 'session.created', {
      sessionId: id,
      name: sess.name,
      repoRoot: sess.repoRoot,
      allowHosts: sess.allowHosts,
    });
    return formatSession(sess, hunks);
  }

  function getSession(sessionId) {
    const sess = sessions.get(sessionId);
    if (!sess) return null;
    return formatSession(sess, hunks);
  }

  function getSessionCount() {
    return sessions.size;
  }

  function getSessionEvents(sessionId, { since = 0 } = {}) {
    const sess = sessions.get(sessionId);
    if (!sess) return null;
    const minSeq = Number.isFinite(Number(since)) ? Number(since) : 0;
    return sess.events.filter((evt) => evt.seq > minSeq);
  }

  function subscribe(sessionId, listener) {
    if (!sessions.has(sessionId)) {
      throw new DaemonHttpError(404, 'session_not_found', `Session not found: "${sessionId}"`);
    }
    let listeners = subscribers.get(sessionId);
    if (!listeners) {
      listeners = new Set();
      subscribers.set(sessionId, listeners);
    }
    listeners.add(listener);
    return () => {
      const current = subscribers.get(sessionId);
      if (!current) return;
      current.delete(listener);
      if (current.size === 0) {
        subscribers.delete(sessionId);
      }
    };
  }

  async function dispatchSwarm({ session, sessionId, lanes }) {
    const resolvedSessionId = typeof session === 'string' ? session : session?.id ?? sessionId;
    const sess = sessions.get(resolvedSessionId);
    if (!sess) {
      throw new DaemonHttpError(404, 'session_not_found', `Session not found: "${resolvedSessionId}"`);
    }
    if (!Array.isArray(lanes) || lanes.length === 0) {
      throw new DaemonHttpError(400, 'invalid_lanes', 'lanes must be a non-empty array.');
    }

    const sandboxMod = await loadSandboxModule(sandbox);
    emit(sess.id, 'swarm.started', { laneCount: lanes.length });

    const prepared = [];

    // Prepare each lane sequentially so concurrent `git worktree add` calls do not collide on repo locks.
    for (let i = 0; i < lanes.length; i += 1) {
      const laneSpec = lanes[i] ?? {};
      const laneId =
        typeof laneSpec.laneId === 'string' && laneSpec.laneId.trim()
          ? laneSpec.laneId.trim()
          : `lane-${i + 1}-${randomUUID().slice(0, 6)}`;

      let wt = null;
      let files = [];
      let diffText = '';
      let astVerdict = { allowed: true, engine: 'ast-tokenizer+shell-parser', riskLevel: 'low', findings: [] };
      let laneError = null;

      try {
        wt = createShadowWorktree({
          repoRoot: sess.repoRoot,
          laneId,
          baseRef: laneSpec.baseRef ?? 'HEAD',
        });
        sess.laneIds.push(wt.laneId);
        sess.walPaths.push(wt.walPath);
        walEntries.push({ sessionId: sess.id, laneId: wt.laneId, walPath: wt.walPath, status: 'active' });

        emit(sess.id, 'lane.started', {
          laneId: wt.laneId,
          branch: wt.branch,
          worktreePath: wt.worktreePath,
          baseCommit: wt.baseCommit,
          walPath: wt.walPath,
        });

        const touched = new Set();
        if (typeof laneSpec.diffText === 'string' && laneSpec.diffText.trim().length > 0) {
          for (const f of applyDiffToWorktree({ worktreePath: wt.worktreePath, diffText: laneSpec.diffText })) {
            touched.add(f);
          }
        }
        if (Array.isArray(laneSpec.edits) && laneSpec.edits.length > 0) {
          for (const f of applyEditsToWorktree({ worktreePath: wt.worktreePath, edits: laneSpec.edits })) {
            touched.add(f);
          }
        }
        files = [...touched].sort();
        diffText = getWorktreeDiff(wt.worktreePath);
        if (!diffText && typeof laneSpec.diffText === 'string') {
          diffText = laneSpec.diffText;
        }

        const verdicts = [];
        const addedByFile = extractAddedLinesByFile(diffText);
        for (const [filePath, addedLines] of addedByFile.entries()) {
          if (addedLines.length === 0) continue;
          verdicts.push(
            sandboxMod.inspectAstPolicy({
              code: addedLines.join('\n'),
              filePath,
            })
          );
        }

        const commands = [];
        if (typeof laneSpec.command === 'string' && laneSpec.command.trim()) {
          commands.push(laneSpec.command);
        }
        if (Array.isArray(laneSpec.commands)) {
          for (const cmd of laneSpec.commands) {
            if (typeof cmd === 'string' && cmd.trim()) commands.push(cmd);
          }
        }
        for (const cmd of commands) {
          verdicts.push(
            sandboxMod.inspectAstPolicy({
              code: '',
              command: cmd,
            })
          );
        }

        if (verdicts.length > 0) {
          astVerdict = summarizeFindings(verdicts);
        }

        emit(sess.id, 'lane.checked', {
          laneId: wt.laneId,
          files,
          astAllowed: astVerdict.allowed,
          riskLevel: astVerdict.riskLevel,
          findings: astVerdict.findings,
        });
      } catch (err) {
        laneError = err.message;
        if (err.code === 'PATH_TRAVERSAL') {
          astVerdict = {
            allowed: false,
            engine: 'worktree-path-guard',
            riskLevel: 'critical',
            findings: [
              {
                ruleId: 'PATH_TRAVERSAL',
                severity: 'critical',
                message: err.message,
              },
            ],
          };
        }
        emit(sess.id, 'lane.checked', {
          laneId: wt?.laneId ?? laneId,
          files,
          astAllowed: false,
          error: laneError,
          findings: astVerdict.findings,
        });
      }

      prepared.push({
        laneId: wt?.laneId ?? laneId,
        wt,
        files,
        diffText,
        astVerdict,
        error: laneError,
      });
    }

    const conflictResult = detectLaneConflicts(
      prepared.map((entry) => ({ laneId: entry.laneId, files: entry.files }))
    );

    const conflictsByLane = new Map();
    for (const conflict of conflictResult.conflicts) {
      for (const laneId of conflict.lanes) {
        let list = conflictsByLane.get(laneId);
        if (!list) {
          list = [];
          conflictsByLane.set(laneId, list);
        }
        list.push(conflict.file);
      }
    }

    const createdHunks = [];
    const laneSummaries = [];
    let pendingCount = 0;
    let conflictedCount = 0;
    let blockedCount = 0;

    for (const entry of prepared) {
      const conflictFiles = (conflictsByLane.get(entry.laneId) ?? []).sort();
      const isConflicted = conflictFiles.length > 0;
      const isBlocked = !entry.astVerdict.allowed;
      const isFailed = Boolean(entry.error) && !isBlocked;

      if (isConflicted) {
        conflictedCount += 1;
        emit(sess.id, 'lane.conflict', {
          laneId: entry.laneId,
          files: conflictFiles,
          conflicts: conflictResult.conflicts.filter((c) => c.lanes.includes(entry.laneId)),
        });
      }

      let status = 'pending';
      let rollback = null;

      if (isConflicted || isBlocked || isFailed) {
        status = isConflicted ? 'conflict' : isBlocked ? 'blocked' : 'failed';
        if (isBlocked) blockedCount += 1;
        if (entry.wt) {
          rollback = rollbackShadowWorktree({
            repoRoot: sess.repoRoot,
            worktreePath: entry.wt.worktreePath,
            branch: entry.wt.branch,
            walPath: entry.wt.walPath,
          });
          markWalRolledBack(entry.wt.walPath);
        }
      } else {
        pendingCount += 1;
      }

      const now = new Date().toISOString();
      const hunk = {
        id: `hunk_${randomUUID().replace(/-/g, '').slice(0, 12)}`,
        sessionId: sess.id,
        laneId: entry.laneId,
        branch: entry.wt?.branch ?? null,
        worktreePath: entry.wt?.worktreePath ?? null,
        walPath: entry.wt?.walPath ?? null,
        files: entry.files,
        diffText: entry.diffText,
        astVerdict: entry.astVerdict,
        status,
        conflictFiles,
        applied: false,
        error: entry.error,
        rollback,
        createdAt: now,
        updatedAt: now,
        decidedAt: status === 'pending' ? null : now,
      };
      hunks.set(hunk.id, hunk);
      sess.hunkIds.push(hunk.id);
      createdHunks.push(formatHunk(hunk));

      emit(sess.id, 'lane.completed', {
        laneId: entry.laneId,
        hunkId: hunk.id,
        status,
        files: entry.files,
        rolledBack: Boolean(rollback?.rolledBack),
      });

      laneSummaries.push({
        laneId: entry.laneId,
        hunkId: hunk.id,
        branch: hunk.branch,
        files: hunk.files,
        status,
        astAllowed: entry.astVerdict.allowed,
        conflictFiles,
        rollback,
        error: entry.error,
      });
    }

    emit(sess.id, 'swarm.completed', {
      totalLanes: prepared.length,
      pendingHunks: pendingCount,
      conflictedLanes: conflictedCount,
      blockedLanes: blockedCount,
      hasConflicts: conflictResult.hasConflicts,
      conflicts: conflictResult.conflicts,
    });

    return {
      sessionId: sess.id,
      conflicts: conflictResult,
      lanes: laneSummaries,
      hunks: createdHunks,
    };
  }

  function markWalRolledBack(walPath) {
    const entry = walEntries.find((w) => w.walPath === walPath);
    if (entry) entry.status = 'rolled_back';
  }

  function approveHunk({ hunkId, hunk, approved, apply = true } = {}) {
    const resolvedHunkId = typeof hunk === 'string' ? hunk : hunk?.id ?? hunkId;
    const record = hunks.get(resolvedHunkId);
    if (!record) {
      throw new DaemonHttpError(404, 'hunk_not_found', `Hunk not found: "${resolvedHunkId}"`);
    }
    if (typeof approved !== 'boolean') {
      throw new DaemonHttpError(400, 'invalid_approval', 'approved must be a boolean.');
    }
    if (record.status !== 'pending') {
      throw new DaemonHttpError(
        409,
        'hunk_not_pending',
        `Hunk "${resolvedHunkId}" cannot be modified from status "${record.status}".`
      );
    }

    const sess = sessions.get(record.sessionId);
    if (!sess) {
      throw new DaemonHttpError(404, 'session_not_found', `Session not found: "${record.sessionId}"`);
    }

    const now = new Date().toISOString();
    if (!approved) {
      const rollback = rollbackShadowWorktree({
        repoRoot: sess.repoRoot,
        worktreePath: record.worktreePath,
        branch: record.branch,
        walPath: record.walPath,
      });
      markWalRolledBack(record.walPath);
      record.status = 'rejected';
      record.applied = false;
      record.rollback = rollback;
      record.updatedAt = now;
      record.decidedAt = now;
      emit(sess.id, 'hunk.rejected', {
        hunkId: record.id,
        laneId: record.laneId,
        files: record.files,
        rollback,
      });
      return formatHunk(record);
    }

    let appliedFiles = [];
    if (apply !== false && record.diffText && record.diffText.trim().length > 0) {
      appliedFiles = applyDiffToWorktree({
        worktreePath: sess.repoRoot,
        diffText: record.diffText,
      });
    }

    const rollback = rollbackShadowWorktree({
      repoRoot: sess.repoRoot,
      worktreePath: record.worktreePath,
      branch: record.branch,
      walPath: record.walPath,
    });
    markWalRolledBack(record.walPath);

    record.status = 'approved';
    record.applied = apply !== false;
    record.rollback = rollback;
    record.updatedAt = now;
    record.decidedAt = now;

    emit(sess.id, 'hunk.approved', {
      hunkId: record.id,
      laneId: record.laneId,
      applied: record.applied,
      files: appliedFiles.length > 0 ? appliedFiles : record.files,
      rollback,
    });

    return formatHunk(record);
  }

  function cleanupPendingWorktrees() {
    const results = [];
    for (const record of hunks.values()) {
      if (record.status === 'pending' && record.worktreePath) {
        const sess = sessions.get(record.sessionId);
        const rollback = rollbackShadowWorktree({
          repoRoot: sess?.repoRoot,
          worktreePath: record.worktreePath,
          branch: record.branch,
          walPath: record.walPath,
        });
        markWalRolledBack(record.walPath);
        record.rollback = rollback;
        record.status = 'rolled_back';
        record.updatedAt = new Date().toISOString();
        results.push({ hunkId: record.id, rollback });
      }
    }
    return results;
  }

  return {
    createSession,
    getSession,
    getSessionCount,
    getSessionEvents,
    subscribe,
    dispatchSwarm,
    approveHunk,
    cleanupPendingWorktrees,
    getWalEntries: () => [...walEntries],
  };
}
