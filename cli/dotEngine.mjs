// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Dots ("Always-On Proactive Agents") — Phase 1 Engine
// Mirrors & surpasses ChatGPT Dots on SSANJ's 5-Plane Zero-Trust Architecture:
//   1. Persistent background schedules + memory notes (~/.ssanj/dots.json)
//   2. Built-in presets: ci-watchdog, security-patrol, repo-indexer, eval-monitor, custom
//   3. Strict Boundaries & Controls: read-only monitoring runs automatically; edits stage inside
//      isolated Shadow Git Worktrees and enter AWAITING_APPROVAL in the Proactive Inbox
//   4. Cross-OS Buddy Telemetry (~/.ssanj/buddy-status.json + Windows user mirror if in WSL)

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { profileRepo } from "./repoProfiler.mjs";
import { SemanticIndex } from "./semanticIndex.mjs";
import { TransactionalEngine, readAndVerifyAuditLog } from "./txRuntime.mjs";
import { fetchFailingCiRun } from "./prCiEngine.mjs";
import { runEvalSuite } from "./evalHarness.mjs";
import { HooksEngine } from "./hooksEngine.mjs";

export const DOT_PRESETS = {
  "ci-watchdog": {
    preset: "ci-watchdog",
    description: "Monitors failing GitHub Actions CI runs, extracts error files/traces, and queues approval for shadow-worktree repair",
    defaultIntervalMs: 10 * 60 * 1000,
    boundaries: { autoReadOnly: true, requireApprovalForEdits: true, maxCostPerRunUsd: 0.1 },
  },
  "security-patrol": {
    preset: "security-patrol",
    description: "Periodically verifies the SHA-256 audit chain integrity, repo profile, and .ssanj/hooks.json security posture",
    defaultIntervalMs: 15 * 60 * 1000,
    boundaries: { autoReadOnly: true, requireApprovalForEdits: true, maxCostPerRunUsd: 0.05 },
  },
  "repo-indexer": {
    preset: "repo-indexer",
    description: "Keeps the semantic symbol & AST call-graph index (.ssanj/index.json) warm and reports workspace drift",
    defaultIntervalMs: 5 * 60 * 1000,
    boundaries: { autoReadOnly: true, requireApprovalForEdits: true, maxCostPerRunUsd: 0 },
  },
  "eval-monitor": {
    preset: "eval-monitor",
    description: "Runs isolated shadow-worktree pass@1 regression evals and alerts if score drops below 100%",
    defaultIntervalMs: 30 * 60 * 1000,
    boundaries: { autoReadOnly: true, requireApprovalForEdits: true, maxCostPerRunUsd: 0.05 },
  },
  custom: {
    preset: "custom",
    description: "Custom proactive agent running user goal asynchronously with persistent memory and approval boundaries",
    defaultIntervalMs: 15 * 60 * 1000,
    boundaries: { autoReadOnly: true, requireApprovalForEdits: true, maxCostPerRunUsd: 0.15 },
  },
};

/**
 * Parses human interval strings like "30s", "5m", "1h", "1d" or millisecond numbers.
 */
export function parseIntervalMs(raw, fallbackMs = 15 * 60 * 1000) {
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 5000) {
    return Math.round(raw);
  }
  const s = String(raw || "").trim().toLowerCase();
  const m = s.match(/^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?$/);
  if (!m) return fallbackMs;
  const val = Number(m[1]);
  const unit = m[2] || "m";
  const mult = unit === "ms" ? 1 : unit === "s" ? 1000 : unit === "h" ? 3600_000 : unit === "d" ? 86400_000 : 60_000;
  return Math.max(5000, Math.round(val * mult));
}

function sanitizeId(raw) {
  return String(raw || "").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48);
}

/**
 * Mirrors buddy-status.json to Windows %USERPROFILE%\.ssanj\buddy-status.json when running under WSL
 * so the native Windows Desktop Croc Buddy sees pending approvals instantly with zero network sockets.
 */
export function mirrorBuddyStatusToWindows(payload) {
  if (process.platform !== "linux") return;
  try {
    const usersDir = "/mnt/c/Users";
    if (!fs.existsSync(usersDir)) return;
    for (const entry of fs.readdirSync(usersDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      if (["Public", "Default", "Default User", "All Users"].includes(entry.name)) continue;
      const winSsanj = path.join(usersDir, entry.name, ".ssanj");
      if (fs.existsSync(winSsanj)) {
        fs.writeFileSync(path.join(winSsanj, "buddy-status.json"), JSON.stringify(payload, null, 2), "utf8");
      }
    }
  } catch {}
}

export class DotEngine {
  constructor(workspaceRoot = process.cwd(), opts = {}) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.ssanjHome = opts.ssanjHome || path.join(os.homedir(), ".ssanj");
    this.storePath = opts.storePath || path.join(this.ssanjHome, "dots.json");
    this.buddyStatusPath = opts.buddyStatusPath || path.join(this.ssanjHome, "buddy-status.json");
    this.headlessModelFn = typeof opts.headlessModelFn === "function" ? opts.headlessModelFn : null;
    this.txEngine = opts.txEngine || null;
  }

  _getTxEngine() {
    if (!this.txEngine) {
      this.txEngine = new TransactionalEngine(this.workspaceRoot, null);
    }
    return this.txEngine;
  }

  _loadState() {
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    if (fs.existsSync(this.storePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.storePath, "utf8"));
        if (parsed && typeof parsed === "object") {
          return {
            version: 1,
            dots: Array.isArray(parsed.dots) ? parsed.dots : [],
            inbox: Array.isArray(parsed.inbox) ? parsed.inbox : [],
          };
        }
      } catch {}
    }
    return { version: 1, dots: [], inbox: [] };
  }

  _saveState(state) {
    fs.mkdirSync(path.dirname(this.storePath), { recursive: true });
    const tmp = `${this.storePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this.storePath);
    this._syncBuddyStatus(state);
  }

  _syncBuddyStatus(state) {
    const pending = (state.inbox || []).filter((i) => i.status === "AWAITING_APPROVAL");
    const alerts = (state.inbox || []).filter((i) => i.status === "UNREAD" || i.status === "AWAITING_APPROVAL");
    const latest = alerts[alerts.length - 1] || null;
    const payload = {
      updatedAt: new Date().toISOString(),
      activeDots: (state.dots || []).filter((d) => d.status === "ACTIVE").length,
      pendingApprovals: pending.length,
      unreadAlerts: alerts.length,
      latestAlert: latest
        ? {
            inboxId: latest.inboxId,
            dotId: latest.dotId,
            dotName: latest.dotName,
            severity: latest.severity,
            status: latest.status,
            title: latest.title,
            summary: String(latest.summary || "").slice(0, 180),
            createdAt: latest.createdAt,
          }
        : null,
    };
    try {
      fs.mkdirSync(path.dirname(this.buddyStatusPath), { recursive: true });
      fs.writeFileSync(this.buddyStatusPath, JSON.stringify(payload, null, 2), "utf8");
      mirrorBuddyStatusToWindows(payload);
    } catch {}
    return payload;
  }

  listPresets() {
    return Object.values(DOT_PRESETS);
  }

  createDot({ name, preset = "custom", goal = "", interval = "15m", workspaceRoot = null, boundaries = null }) {
    const state = this._loadState();
    const presetCfg = DOT_PRESETS[preset] || DOT_PRESETS.custom;
    const cleanName = sanitizeId(name || presetCfg.preset) || `dot-${crypto.randomBytes(2).toString("hex")}`;
    const dotId = `dot_${cleanName}_${crypto.randomBytes(2).toString("hex")}`;
    const intervalMs = parseIntervalMs(interval, presetCfg.defaultIntervalMs);
    const now = Date.now();

    const dot = {
      dotId,
      name: String(name || cleanName).trim(),
      preset: presetCfg.preset,
      goal: String(goal || presetCfg.description).trim(),
      workspaceRoot: workspaceRoot ? path.resolve(workspaceRoot) : this.workspaceRoot,
      intervalMs,
      status: "ACTIVE",
      boundaries: {
        ...presetCfg.boundaries,
        ...(boundaries && typeof boundaries === "object" ? boundaries : {}),
      },
      memoryNotes: [],
      runCount: 0,
      lastRunAt: null,
      nextRunAt: new Date(now + intervalMs).toISOString(),
      lastStatus: "IDLE",
      createdAt: new Date(now).toISOString(),
    };

    state.dots.push(dot);
    this._saveState(state);
    return dot;
  }

  listDots() {
    const state = this._loadState();
    return {
      dots: state.dots,
      inboxSummary: {
        total: state.inbox.length,
        unread: state.inbox.filter((x) => x.status === "UNREAD").length,
        awaitingApproval: state.inbox.filter((x) => x.status === "AWAITING_APPROVAL").length,
      },
    };
  }

  setDotStatus(dotId, nextStatus) {
    const state = this._loadState();
    const dot = state.dots.find((d) => d.dotId === dotId || d.name === dotId);
    if (!dot) throw new Error(`SSANJ Dot '${dotId}' not found.`);
    dot.status = nextStatus;
    if (nextStatus === "ACTIVE") {
      dot.nextRunAt = new Date(Date.now() + dot.intervalMs).toISOString();
    }
    this._saveState(state);
    return dot;
  }

  removeDot(dotId) {
    const state = this._loadState();
    const before = state.dots.length;
    state.dots = state.dots.filter((d) => d.dotId !== dotId && d.name !== dotId);
    this._saveState(state);
    return { removed: before - state.dots.length > 0, dotId };
  }

  listInbox({ limit = 25, includeResolved = false } = {}) {
    const state = this._loadState();
    const items = includeResolved
      ? state.inbox
      : state.inbox.filter((i) => ["UNREAD", "AWAITING_APPROVAL"].includes(i.status));
    return items.slice(-limit).reverse();
  }

  _pushInbox(state, dot, entry) {
    const item = {
      inboxId: `inb_${Date.now().toString(36)}_${crypto.randomBytes(2).toString("hex")}`,
      dotId: dot.dotId,
      dotName: dot.name,
      preset: dot.preset,
      severity: entry.severity || "info",
      status: entry.requiresApproval ? "AWAITING_APPROVAL" : "UNREAD",
      title: String(entry.title || `${dot.name} check-in`),
      summary: String(entry.summary || ""),
      txId: entry.txId || null,
      suggestedAction: entry.suggestedAction || null,
      createdAt: new Date().toISOString(),
      decidedAt: null,
    };
    state.inbox.push(item);
    if (state.inbox.length > 200) {
      state.inbox = state.inbox.slice(-200);
    }
    return item;
  }

  /**
   * Executes one proactive cycle for a single Dot and records persistent memory + Inbox updates.
   */
  async runDotOnce(dotId) {
    const state = this._loadState();
    const dot = state.dots.find((d) => d.dotId === dotId || d.name === dotId);
    if (!dot) throw new Error(`SSANJ Dot '${dotId}' not found.`);

    const targetRoot = dot.workspaceRoot && fs.existsSync(dot.workspaceRoot) ? dot.workspaceRoot : this.workspaceRoot;
    const startedAt = new Date().toISOString();
    let inboxEntry = null;
    let outcome = "OK";

    try {
      if (dot.preset === "security-patrol") {
        const prof = profileRepo(targetRoot);
        const audit = readAndVerifyAuditLog(targetRoot, 200);
        const hooks = new HooksEngine(targetRoot).listSummary();
        if (!audit.valid) {
          outcome = "ALERT";
          inboxEntry = this._pushInbox(state, dot, {
            severity: "critical",
            requiresApproval: true,
            title: `Audit Chain Tamper Alert on ${prof.repoName}`,
            summary: `Audit integrity check flagged seq #${audit.tamperedAtSeq}. Inspect .ssanj/audit.jsonl immediately.`,
            suggestedAction: "inspect_audit",
          });
        } else {
          inboxEntry = this._pushInbox(state, dot, {
            severity: "info",
            requiresApproval: false,
            title: `Security Patrol Green · ${prof.repoName}`,
            summary: `SHA-256 audit intact (${audit.totalEntries} entries), ${prof.egressAllowlist?.length || 0} egress hosts allowlisted, ${hooks.ruleCount} PreToolUse/PostToolUse hook(s).`,
          });
        }
      } else if (dot.preset === "repo-indexer") {
        const idx = new SemanticIndex(targetRoot);
        const built = idx.buildIndex({ force: false, persist: true });
        inboxEntry = this._pushInbox(state, dot, {
          severity: "info",
          requiresApproval: false,
          title: `Semantic Index Synced (${built.durationMs}ms)`,
          summary: `${built.fileCount} files, ${built.symbolCount} symbols, ${built.callEdgeCount} AST edges (${built.indexedCount} updated, ${built.prunedCount} pruned).`,
        });
      } else if (dot.preset === "eval-monitor") {
        const sc = await runEvalSuite({ workspaceRoot: targetRoot, modelId: "ssanj/dot-eval", persistReport: false });
        const passAll = sc.passedTasks === sc.totalTasks;
        outcome = passAll ? "OK" : "ALERT";
        inboxEntry = this._pushInbox(state, dot, {
          severity: passAll ? "info" : "warning",
          requiresApproval: !passAll,
          title: `Eval Monitor: pass@1 ${sc.passAt1Pct}% (${sc.passedTasks}/${sc.totalTasks})`,
          summary: `Completed ${sc.totalTasks} isolated shadow evals in ${sc.totalDurationMs}ms (avg ${sc.avgLatencyMs}ms).`,
        });
      } else if (dot.preset === "ci-watchdog") {
        const ci = fetchFailingCiRun({ workspaceRoot: targetRoot });
        if (!ci.ok) {
          outcome = "SKIPPED";
          inboxEntry = this._pushInbox(state, dot, {
            severity: "info",
            requiresApproval: false,
            title: `CI Watchdog Status`,
            summary: ci.error || "GitHub CLI check skipped.",
          });
        } else if (ci.hasFailures) {
          outcome = "ACTION_NEEDED";
          inboxEntry = this._pushInbox(state, dot, {
            severity: "warning",
            requiresApproval: true,
            title: `CI Failure Detected (Run #${ci.runId})`,
            summary: `${ci.errorCount} error line(s). Suspected: ${ci.suspectedFiles.join(", ") || "check logs"}. Approve to launch isolated shadow repair.`,
            suggestedAction: `/fix-ci ${ci.runId}`,
          });
        } else {
          inboxEntry = this._pushInbox(state, dot, {
            severity: "info",
            requiresApproval: false,
            title: `CI Watchdog All Green`,
            summary: ci.message || "Zero failing GitHub Actions runs.",
          });
        }
      } else {
        // Custom proactive goal — uses headless LLM if available, respecting boundaries & persistent memory
        let replyText = `Proactive check complete for goal: ${dot.goal}`;
        if (this.headlessModelFn) {
          const memCtx = dot.memoryNotes.slice(-5).map((m) => `- [${m.at.slice(0, 16)}] ${m.note}`).join("\n");
          replyText = await this.headlessModelFn(
            `You are an Always-On SSANJ Dot ('${dot.name}'). Boundaries: autoReadOnly=${dot.boundaries.autoReadOnly}, requireApprovalForEdits=${dot.boundaries.requireApprovalForEdits}. Persistent Memory:\n${memCtx || "(none yet)"}`,
            [{ role: "user", content: `Proactive Goal: ${dot.goal}` }],
          );
        }
        inboxEntry = this._pushInbox(state, dot, {
          severity: "info",
          requiresApproval: Boolean(dot.boundaries.requireApprovalForEdits && /\b(fix|patch|edit|refactor|update)\b/i.test(dot.goal)),
          title: `${dot.name} Proactive Update`,
          summary: String(replyText || "").slice(0, 400),
          suggestedAction: dot.boundaries.requireApprovalForEdits ? `/agent ${dot.goal}` : null,
        });
      }

      dot.runCount = (dot.runCount || 0) + 1;
      dot.lastRunAt = startedAt;
      dot.nextRunAt = new Date(Date.now() + dot.intervalMs).toISOString();
      dot.lastStatus = outcome;
      if (inboxEntry) {
        dot.memoryNotes.push({ at: startedAt, note: `${inboxEntry.title}: ${inboxEntry.summary.slice(0, 120)}` });
        if (dot.memoryNotes.length > 20) dot.memoryNotes = dot.memoryNotes.slice(-20);
      }
    } catch (err) {
      dot.lastRunAt = startedAt;
      dot.nextRunAt = new Date(Date.now() + dot.intervalMs).toISOString();
      dot.lastStatus = "ERROR";
      inboxEntry = this._pushInbox(state, dot, {
        severity: "warning",
        requiresApproval: false,
        title: `${dot.name} Run Error`,
        summary: err instanceof Error ? err.message : String(err),
      });
    }

    this._saveState(state);
    return { dot, inboxItem: inboxEntry };
  }

  /**
   * Evaluates all ACTIVE Dots whose nextRunAt has elapsed.
   */
  async tickDueDots() {
    const state = this._loadState();
    const nowMs = Date.now();
    const dueIds = state.dots
      .filter((d) => d.status === "ACTIVE" && (!d.nextRunAt || Date.parse(d.nextRunAt) <= nowMs))
      .map((d) => d.dotId);

    const ran = [];
    for (const id of dueIds) {
      ran.push(await this.runDotOnce(id));
    }
    return { checkedAt: new Date().toISOString(), dueCount: dueIds.length, ran };
  }

  /**
   * Marks a proactive Inbox item as APPROVED or REJECTED (committing or rolling back any staged shadow tx).
   */
  decideInboxItem(inboxId, decision = "APPROVED") {
    const state = this._loadState();
    const item = state.inbox.find((i) => i.inboxId === inboxId);
    if (!item) throw new Error(`Inbox item '${inboxId}' not found.`);

    const upper = String(decision || "APPROVED").toUpperCase();
    item.status = upper === "REJECTED" ? "REJECTED" : upper === "READ" ? "READ" : "APPROVED";
    item.decidedAt = new Date().toISOString();

    let txResult = null;
    if (item.txId) {
      try {
        const eng = this._getTxEngine();
        if (item.status === "APPROVED") {
          txResult = eng.txCommit({ txId: item.txId, mode: "apply_to_working_tree", approvedBy: "dot-inbox-user" });
        } else if (item.status === "REJECTED") {
          txResult = eng.txRollback({ txId: item.txId, reason: "dot_inbox_rejected" });
        }
      } catch {}
    }

    this._saveState(state);
    return { item, txResult };
  }
}
