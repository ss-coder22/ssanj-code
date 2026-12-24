// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Phase 7 (P07): Real SQLite D1 Adapter, Project & Session Workspace Manager,
// Multi-Account Browser Isolation & Deterministic Multi-Tab Sync.
// Zero external dependencies (pure Node.js ESM).

import crypto from "node:crypto";

/**
 * Wraps Node 24's built-in `node:sqlite` DatabaseSync into Cloudflare D1's
 * async `.prepare().bind().first()/all()/run()` and transactional `.batch(stmts)` API.
 * Supports transient error injection (busy, quota, interrupt) for real-DB failure testing.
 */
export function createSqliteD1Adapter(sqliteDb) {
  let busyRemaining = 0;
  let quotaRemaining = 0;
  let interruptOnStmtIndex = null;
  let batchCount = 0;

  const wrapStmt = (sql, values = []) => ({
    sql,
    values,
    bind(...args) {
      return wrapStmt(sql, args.map((v) => (v === undefined ? null : v)));
    },
    async first() {
      const stmt = sqliteDb.prepare(sql);
      const row = stmt.get(...values);
      return row === undefined ? null : { ...row };
    },
    async all() {
      const stmt = sqliteDb.prepare(sql);
      const rows = stmt.all(...values);
      return { results: rows.map((r) => ({ ...r })) };
    },
    async run() {
      if (busyRemaining > 0) {
        busyRemaining -= 1;
        throw new Error("SQLITE_BUSY: database is locked");
      }
      if (quotaRemaining > 0) {
        quotaRemaining -= 1;
        throw new Error("D1_QUOTA_EXCEEDED: storage quota exceeded");
      }
      const stmt = sqliteDb.prepare(sql);
      const info = stmt.run(...values);
      return {
        success: true,
        meta: { changes: Number(info.changes ?? 0), last_row_id: Number(info.lastInsertRowid ?? 0) },
      };
    },
  });

  return {
    prepare(sql) {
      return wrapStmt(sql, []);
    },
    async batch(stmts) {
      batchCount += 1;
      if (busyRemaining > 0) {
        busyRemaining -= 1;
        throw new Error("SQLITE_BUSY: database is locked");
      }
      if (quotaRemaining > 0) {
        quotaRemaining -= 1;
        throw new Error("D1_QUOTA_EXCEEDED: storage quota exceeded");
      }

      const results = [];
      sqliteDb.exec("BEGIN IMMEDIATE");
      try {
        for (let i = 0; i < stmts.length; i++) {
          if (interruptOnStmtIndex !== null && i === interruptOnStmtIndex) {
            interruptOnStmtIndex = null;
            throw new Error("SQLITE_INTERRUPT: interrupted mid-batch replacement");
          }
          const s = stmts[i];
          const prepared = sqliteDb.prepare(s.sql);
          const info = prepared.run(...s.values);
          results.push({
            success: true,
            meta: { changes: Number(info.changes ?? 0), last_row_id: Number(info.lastInsertRowid ?? 0) },
          });
        }
        sqliteDb.exec("COMMIT");
        return results;
      } catch (err) {
        try {
          sqliteDb.exec("ROLLBACK");
        } catch {
          // ignore rollback errors if already aborted
        }
        throw err;
      }
    },
    injectBusyOnce() {
      busyRemaining += 1;
    },
    injectQuotaOnce() {
      quotaRemaining += 1;
    },
    injectInterruptOnStatement(idx) {
      interruptOnStmtIndex = idx;
    },
    getBatchCount() {
      return batchCount;
    },
  };
}

/**
 * P07-07 / CASE-U03 / CASE-U04: Complete Project & Session Workspace Manager.
 * Supports create, select, link, move, rename, pin, archive, duplicate, export,
 * delete, undo-delete, deep links, unavailable-project handling, per-project
 * unsent draft & attachment isolation, 101+ session pagination, and back/forward history.
 */
export class ProjectAndSessionWorkspaceManager {
  constructor() {
    this._projects = new Map();
    this._sessions = new Map();
    this._messages = new Map(); // sessionId -> []
    this._draftsByProject = new Map(); // projectId -> { text, attachments }
    this._undoTrash = new Map(); // sessionId -> { session, messages }
    this._navStack = [];
    this._navIndex = -1;
    this._activeProjectId = null;
    this._activeSessionId = null;
  }

  createProject({ id, name, kind = "real" }) {
    const pid = id || `proj_${crypto.randomBytes(6).toString("hex")}`;
    const project = {
      id: pid,
      name: String(name || "Untitled Project").trim(),
      kind, // "real" | "sample"
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    this._projects.set(pid, project);
    return { ...project };
  }

  selectProject(projectId) {
    const proj = this._projects.get(projectId);
    if (!proj) {
      return { ok: false, error: "project_unavailable", projectId };
    }
    this._activeProjectId = projectId;
    const draft = this._draftsByProject.get(projectId) || { text: "", attachments: [] };
    return { ok: true, project: { ...proj }, draft: { text: draft.text, attachments: [...draft.attachments] } };
  }

  renameProject(projectId, nextName) {
    const proj = this._projects.get(projectId);
    if (!proj) return { ok: false, error: "project_unavailable" };
    proj.name = String(nextName || proj.name).trim();
    proj.updatedAt = new Date().toISOString();
    return { ok: true, project: { ...proj } };
  }

  deleteProject(projectId, { confirmed = false } = {}) {
    if (!confirmed) return { ok: false, error: "confirmation_required" };
    if (!this._projects.has(projectId)) return { ok: false, error: "project_unavailable" };
    this._projects.delete(projectId);
    this._draftsByProject.delete(projectId);
    if (this._activeProjectId === projectId) this._activeProjectId = null;
    for (const s of this._sessions.values()) {
      if (s.projectId === projectId) s.projectId = null;
    }
    return { ok: true, deletedProjectId: projectId };
  }

  setProjectDraft(projectId, { text = "", attachments = [] }) {
    this._draftsByProject.set(projectId, {
      text: String(text),
      attachments: attachments.map((a) => ({ ...a })),
    });
  }

  getProjectDraft(projectId) {
    const d = this._draftsByProject.get(projectId);
    return d ? { text: d.text, attachments: d.attachments.map((a) => ({ ...a })) } : { text: "", attachments: [] };
  }

  createSession({ id, title, projectId = null, model = "ssanj/stealth-free", updatedAt = null }) {
    const sid = id || `sess_${crypto.randomBytes(6).toString("hex")}`;
    const ts = updatedAt || new Date().toISOString();
    const sess = {
      id: sid,
      title: String(title || "New Chat").trim(),
      projectId,
      model,
      pinned: false,
      archived: false,
      serverVersion: 1,
      deletedAt: null,
      createdAt: ts,
      updatedAt: ts,
    };
    this._sessions.set(sid, sess);
    this._messages.set(sid, []);
    return { ...sess };
  }

  addMessages(sessionId, msgs) {
    const list = this._messages.get(sessionId);
    if (!list) return { ok: false, error: "session_not_found" };
    for (const m of msgs) list.push({ ...m });
    const s = this._sessions.get(sessionId);
    s.updatedAt = new Date().toISOString();
    s.serverVersion += 1;
    return { ok: true, count: list.length };
  }

  openSession(sessionId, { pushHistory = true } = {}) {
    const s = this._sessions.get(sessionId);
    if (!s || s.deletedAt) return { ok: false, error: "session_not_found" };
    this._activeSessionId = sessionId;
    if (pushHistory) {
      this._navStack = this._navStack.slice(0, this._navIndex + 1);
      this._navStack.push(sessionId);
      this._navIndex = this._navStack.length - 1;
    }
    return { ok: true, session: { ...s }, messages: (this._messages.get(sessionId) || []).map((m) => ({ ...m })) };
  }

  navigateBack() {
    if (this._navIndex <= 0) return { ok: false, error: "at_start" };
    this._navIndex -= 1;
    return this.openSession(this._navStack[this._navIndex], { pushHistory: false });
  }

  navigateForward() {
    if (this._navIndex >= this._navStack.length - 1) return { ok: false, error: "at_end" };
    this._navIndex += 1;
    return this.openSession(this._navStack[this._navIndex], { pushHistory: false });
  }

  resolveDeepLink(uri) {
    const m = String(uri || "").match(/\/ai\/sessions\/([^/?#]+)(?:\?project=([^&#]+))?/);
    if (!m) return { ok: false, error: "invalid_deep_link" };
    const sid = decodeURIComponent(m[1]);
    const pid = m[2] ? decodeURIComponent(m[2]) : null;
    if (pid && !this._projects.has(pid)) {
      return { ok: false, error: "project_unavailable", projectId: pid };
    }
    return this.openSession(sid);
  }

  renameSession(sessionId, title) {
    const s = this._sessions.get(sessionId);
    if (!s) return { ok: false, error: "session_not_found" };
    s.title = String(title || s.title).trim();
    s.serverVersion += 1;
    s.updatedAt = new Date().toISOString();
    return { ok: true, session: { ...s } };
  }

  moveSessionToProject(sessionId, projectId) {
    const s = this._sessions.get(sessionId);
    if (!s) return { ok: false, error: "session_not_found" };
    if (projectId !== null && !this._projects.has(projectId)) {
      return { ok: false, error: "project_unavailable" };
    }
    s.projectId = projectId;
    s.serverVersion += 1;
    return { ok: true, session: { ...s } };
  }

  pinSession(sessionId, pinned = true) {
    const s = this._sessions.get(sessionId);
    if (!s) return { ok: false, error: "session_not_found" };
    s.pinned = Boolean(pinned);
    s.serverVersion += 1;
    return { ok: true, session: { ...s } };
  }

  archiveSession(sessionId, archived = true) {
    const s = this._sessions.get(sessionId);
    if (!s) return { ok: false, error: "session_not_found" };
    s.archived = Boolean(archived);
    s.serverVersion += 1;
    return { ok: true, session: { ...s } };
  }

  duplicateSession(sessionId) {
    const s = this._sessions.get(sessionId);
    if (!s) return { ok: false, error: "session_not_found" };
    const copyId = `${s.id}_copy_${crypto.randomBytes(3).toString("hex")}`;
    const copy = this.createSession({
      id: copyId,
      title: `${s.title} (Copy)`,
      projectId: s.projectId,
      model: s.model,
    });
    const origMsgs = this._messages.get(sessionId) || [];
    this._messages.set(copyId, origMsgs.map((m, idx) => ({ ...m, id: `${copyId}-m-${idx}` })));
    return { ok: true, session: copy };
  }

  exportSession(sessionId) {
    const s = this._sessions.get(sessionId);
    if (!s) return { ok: false, error: "session_not_found" };
    const msgs = this._messages.get(sessionId) || [];
    return {
      ok: true,
      session: { ...s },
      markdown: `# ${s.title}\n\n${msgs.map((m) => `### ${m.role}\n\n${m.content}`).join("\n\n")}`,
      messageCount: msgs.length,
    };
  }

  deleteSession(sessionId) {
    const s = this._sessions.get(sessionId);
    if (!s) return { ok: false, error: "session_not_found" };
    this._undoTrash.set(sessionId, {
      session: { ...s },
      messages: (this._messages.get(sessionId) || []).map((m) => ({ ...m })),
    });
    s.deletedAt = new Date().toISOString();
    s.serverVersion += 1;
    if (this._activeSessionId === sessionId) this._activeSessionId = null;
    return { ok: true, deletedId: sessionId, undoAvailable: true };
  }

  undoDelete(sessionId) {
    const saved = this._undoTrash.get(sessionId);
    if (!saved) return { ok: false, error: "nothing_to_undo" };
    this._sessions.set(sessionId, { ...saved.session, deletedAt: null, serverVersion: saved.session.serverVersion + 2 });
    this._messages.set(sessionId, saved.messages);
    this._undoTrash.delete(sessionId);
    return { ok: true, session: { ...this._sessions.get(sessionId) } };
  }

  listSessions({ query = "", projectId = undefined, includeArchived = false, page = 1, pageSize = 25 } = {}) {
    const q = String(query || "").trim().toLowerCase();
    const filtered = Array.from(this._sessions.values())
      .filter((s) => !s.deletedAt)
      .filter((s) => (includeArchived ? true : !s.archived))
      .filter((s) => (projectId === undefined ? true : s.projectId === projectId))
      .filter((s) => (!q ? true : s.title.toLowerCase().includes(q) || s.id.toLowerCase().includes(q)))
      .sort(
        (a, b) =>
          Number(b.pinned) - Number(a.pinned) ||
          (Date.parse(b.updatedAt) || 0) - (Date.parse(a.updatedAt) || 0) ||
          a.id.localeCompare(b.id),
      );
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const safePage = Math.max(1, Math.min(totalPages, page));
    const start = (safePage - 1) * pageSize;
    return { items: filtered.slice(start, start + pageSize), total, page: safePage, pageSize, totalPages };
  }
}

/**
 * CASE-U02 / J05: Multi-account browser isolation store with clean sign-out wipe.
 */
export class AccountSessionIsolationStore {
  constructor() {
    this._byUser = new Map();
    this._activeUserId = null;
  }

  signIn(userId, { displayName, role = "member", preferences = {} } = {}) {
    this._activeUserId = userId;
    if (!this._byUser.has(userId)) {
      this._byUser.set(userId, {
        userId,
        displayName: displayName || userId,
        role,
        preferences: { ...preferences },
        projects: [],
        sessions: [],
        pendingOps: [],
      });
    }
    return this.getActiveState();
  }

  getActiveState() {
    if (!this._activeUserId) return null;
    const s = this._byUser.get(this._activeUserId);
    if (!s) return null;
    return {
      userId: s.userId,
      displayName: s.displayName,
      role: s.role,
      preferences: { ...s.preferences },
      projects: [...s.projects],
      sessions: [...s.sessions],
      pendingOps: [...s.pendingOps],
    };
  }

  addProject(name) {
    const s = this._byUser.get(this._activeUserId);
    if (!s) throw new Error("Not signed in");
    s.projects.push(name);
  }

  queuePendingOp(op) {
    const s = this._byUser.get(this._activeUserId);
    if (!s) throw new Error("Not signed in");
    s.pendingOps.push({ ...op });
  }

  signOut({ wipeLocalState = true } = {}) {
    const prev = this._activeUserId;
    if (prev && wipeLocalState) {
      this._byUser.delete(prev);
    }
    this._activeUserId = null;
    return { signedOutUserId: prev, wiped: wipeLocalState };
  }
}
