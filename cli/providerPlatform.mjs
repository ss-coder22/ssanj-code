// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Phase 6 (P06): Predictable Inference, Cancellation, Streaming & Cost Platform.
// Zero external dependencies (pure Node.js ESM).
//
// Implements:
// - P06-01: ProviderCapabilityRegistry & immutable MessageProvenanceStore
// - P06-02: ExplicitProviderRouter (primary-only, pre-token fallback, post-token replacement, late-event suppression)
// - P06-03: Live streaming responsiveness (zero full-response buffering, monotonic firstProviderChunkMs vs firstVisibleMeaningfulTokenMs)
// - P06-04: SseStreamDecoder (S01-S10, split UTF-8, split CRLF, structured parts, refusal, mid-buffer abort, single terminal callback)
// - P06-05: Hard-zero policy across ALL operation types (primary, fallback, retry, embedding, warmup, search, media, agent)
// - P06-06: DurableCostLedger (atomic cross-process lockfile, tmp+rename, idempotent settlement, restart reconciliation)
// - P06-07: Actionable quota/error classification (401/403/429/503/timeout/context_overflow/unavailable_model/exhausted_fallbacks)
// - P06-08: LocalAndManagedRouteAdapter (Ollama NDJSON + OpenAI-compatible SSE + tested coverage matrix)
// - P06-09: TaskFamilyModelEvaluator (planning, repair, long_context, structured_editing, tool_calling)
// - OC-11, OC-12, OC-13: Compatibility matrix, model limits/tiering, CacheWarmingController

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { performance } from "node:perf_hooks";

export const ALL_OPERATION_TYPES = Object.freeze([
  "primary",
  "fallback",
  "retry",
  "embedding",
  "warmup",
  "search",
  "media",
  "agent",
]);

const RETRYABLE_STATUS_CODES = new Set([408, 425, 429, 500, 502, 503, 504]);
const SECRET_PATTERN =
  /(?:sk-[a-zA-Z0-9_-]{8,}|gsk_[a-zA-Z0-9_-]{8,}|Bearer\s+[a-zA-Z0-9._-]{8,}|api[-_]?key=\S+)/gi;

export function sanitizeSecretText(message) {
  return String(message ?? "").replace(SECRET_PATTERN, "[REDACTED]");
}

function sleepMs(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(Object.assign(new Error("Retry cancelled"), { name: "AbortError" }));
      return;
    }
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(Object.assign(new Error("Retry cancelled"), { name: "AbortError" }));
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });
  });
}

export function extractStructuredText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    let out = "";
    for (const part of content) {
      if (typeof part === "string") out += part;
      else if (part && typeof part === "object" && typeof part.text === "string") {
        out += part.text;
      }
    }
    return out;
  }
  if (content && typeof content === "object" && typeof content.text === "string") {
    return content.text;
  }
  return "";
}

// =============================================================================
// P06-01: Provider Capability Registry & Immutable Message Provenance
// =============================================================================

export class ProviderCapabilityRegistry {
  constructor(initialRoutes = []) {
    this._routes = new Map();
    for (const r of initialRoutes) this.register(r);
  }

  register(route) {
    if (!route || !route.id) {
      throw new Error("Route must include a non-empty id.");
    }
    const normalized = Object.freeze({
      id: String(route.id),
      alias: String(route.alias || route.id),
      provider: String(route.provider || "unknown"),
      disclosedModel: route.hiddenUpstream
        ? "unknown"
        : String(route.disclosedModel ?? route.upstreamModel ?? "unknown"),
      upstreamModel: String(route.upstreamModel ?? route.disclosedModel ?? "unknown"),
      revision: String(route.revision || "unspecified"),
      endpointClass: String(route.endpointClass || "managed"),
      contextWindow: typeof route.contextWindow === "number" ? route.contextWindow : 32768,
      maxOutputTokens: typeof route.maxOutputTokens === "number" ? route.maxOutputTokens : 4096,
      supportsTools: Boolean(route.supportsTools),
      supportsVision: Boolean(route.supportsVision),
      region: String(route.region || "unspecified"),
      priceSource: String(route.priceSource || "unknown"),
      priceExpiresAt: route.priceExpiresAt ? String(route.priceExpiresAt) : null,
      retentionPolicy: String(route.retentionPolicy || "unspecified"),
      hiddenUpstream: Boolean(route.hiddenUpstream),
      equivalentGroup: route.equivalentGroup ? String(route.equivalentGroup) : null,
      tierClass: String(route.tierClass || "fast"),
      pricingKnown: Boolean(route.pricingKnown),
      inputPer1MTokensUsd:
        typeof route.inputPer1MTokensUsd === "number" ? route.inputPer1MTokensUsd : null,
      outputPer1MTokensUsd:
        typeof route.outputPer1MTokensUsd === "number" ? route.outputPer1MTokensUsd : null,
    });
    this._routes.set(normalized.id, normalized);
    return normalized;
  }

  get(routeId) {
    return this._routes.get(routeId) || null;
  }

  list() {
    return Array.from(this._routes.values());
  }

  estimateCostUsd(routeId, inputTokens = 0, outputTokens = 0) {
    const route = this._routes.get(routeId);
    if (
      !route ||
      !route.pricingKnown ||
      route.inputPer1MTokensUsd === null ||
      route.outputPer1MTokensUsd === null
    ) {
      return { costKnown: false, estimatedUsd: null };
    }
    const cost =
      (Math.max(0, inputTokens) / 1_000_000) * route.inputPer1MTokensUsd +
      (Math.max(0, outputTokens) / 1_000_000) * route.outputPer1MTokensUsd;
    return { costKnown: true, estimatedUsd: Number(cost.toFixed(8)) };
  }

  validateBeforeDispatch(routeId, req = {}) {
    const route = this._routes.get(routeId);
    if (!route) {
      return {
        ok: false,
        mismatches: [`Route '${routeId}' is not registered.`],
        effectiveContextBudget: 0,
      };
    }

    const mismatches = [];
    if (req.needsTools && !route.supportsTools) {
      mismatches.push(`Route '${routeId}' does not support tool calling.`);
    }
    if (req.needsVision && !route.supportsVision) {
      mismatches.push(`Route '${routeId}' does not support vision/image inputs.`);
    }
    if (req.requireNoRetention && /train|retain/i.test(route.retentionPolicy)) {
      mismatches.push(
        `Route '${routeId}' retention policy '${route.retentionPolicy}' violates no-retention requirement.`,
      );
    }
    if (route.priceExpiresAt) {
      const expiresMs = Date.parse(route.priceExpiresAt);
      if (Number.isFinite(expiresMs) && expiresMs < (req.nowMs ?? Date.now())) {
        mismatches.push(
          `Pricing source for route '${routeId}' expired at ${route.priceExpiresAt}.`,
        );
      }
    }

    const inputTokens = Math.max(0, req.estimatedInputTokens ?? 0);
    const toolSchemaTokens = Math.max(0, req.toolSchemaTokens ?? 0);
    const outputReserveTokens = Math.max(0, req.outputReserveTokens ?? 0);
    const totalTokens = inputTokens + toolSchemaTokens + outputReserveTokens;
    const effectiveContextBudget = Math.max(
      0,
      route.contextWindow - toolSchemaTokens - outputReserveTokens,
    );

    if (totalTokens > route.contextWindow) {
      mismatches.push(
        `Context overflow on '${routeId}': ${totalTokens} tokens (input=${inputTokens}, toolSchema=${toolSchemaTokens}, outputReserve=${outputReserveTokens}) exceeds window ${route.contextWindow}.`,
      );
    }
    if (outputReserveTokens > route.maxOutputTokens) {
      mismatches.push(
        `Requested outputReserveTokens ${outputReserveTokens} exceeds maxOutputTokens ${route.maxOutputTokens} on '${routeId}'.`,
      );
    }

    return {
      ok: mismatches.length === 0,
      mismatches,
      effectiveContextBudget,
      route,
    };
  }

  isMatchedTrialEligible(routeId) {
    const route = this._routes.get(routeId);
    if (!route) return false;
    if (route.hiddenUpstream) return false;
    const m = route.disclosedModel.trim().toLowerCase();
    return m.length > 0 && m !== "unknown";
  }

  isEquivalentFallback(primaryRouteId, candidateRouteId) {
    const a = this._routes.get(primaryRouteId);
    const b = this._routes.get(candidateRouteId);
    if (!a || !b) return false;
    if (a.id === b.id) return false;
    if (a.equivalentGroup && b.equivalentGroup && a.equivalentGroup === b.equivalentGroup) {
      return true;
    }
    return false;
  }
}

export class MessageProvenanceStore {
  constructor() {
    this._activeRouteId = null;
    this._messages = new Map();
  }

  setActivePickerRoute(routeId) {
    this._activeRouteId = String(routeId);
  }

  getActivePickerRoute() {
    return this._activeRouteId;
  }

  recordMessage(messageId, route, resolvedModel) {
    const record = Object.freeze({
      messageId: String(messageId),
      routeId: String(route.id),
      alias: String(route.alias || route.id),
      provider: String(route.provider || "unknown"),
      resolvedModel: route.hiddenUpstream ? "unknown" : String(resolvedModel || route.disclosedModel || "unknown"),
      revision: String(route.revision || "unspecified"),
      endpointClass: String(route.endpointClass || "managed"),
      hiddenUpstream: Boolean(route.hiddenUpstream),
      recordedAt: new Date().toISOString(),
    });
    this._messages.set(record.messageId, record);
    return record;
  }

  getMessageProvenance(messageId) {
    return this._messages.get(String(messageId)) || null;
  }
}

// =============================================================================
// P06-05 & P06-06: Durable Atomic Cost Ledger (Cross-Process Lockfile + Restart Reconcile)
// =============================================================================

function roundUsd(val) {
  return Number(Math.max(0, Number(val || 0)).toFixed(8));
}

export class DurableCostLedger {
  constructor({
    filePath,
    policyMode = "hard_zero",
    maxBudgetUsd = 0,
    teamCapUsd = null,
    userCapUsd = null,
    jobCapUsd = null,
    lockTimeoutMs = 5000,
    staleLockMs = 15000,
  } = {}) {
    if (!filePath) throw new Error("DurableCostLedger requires filePath.");
    this.filePath = path.resolve(filePath);
    this.lockPath = `${this.filePath}.lock`;
    this.policyMode = policyMode === "capped" && maxBudgetUsd > 0 ? "capped" : "hard_zero";
    this.maxBudgetUsd = this.policyMode === "hard_zero" ? 0 : roundUsd(maxBudgetUsd);
    this.teamCapUsd = typeof teamCapUsd === "number" ? roundUsd(teamCapUsd) : null;
    this.userCapUsd = typeof userCapUsd === "number" ? roundUsd(userCapUsd) : null;
    this.jobCapUsd = typeof jobCapUsd === "number" ? roundUsd(jobCapUsd) : null;
    this.lockTimeoutMs = lockTimeoutMs;
    this.staleLockMs = staleLockMs;

    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    this._withLock((state) => state);
  }

  _emptyState() {
    return {
      schemaVersion: 1,
      policyMode: this.policyMode,
      maxBudgetUsd: this.maxBudgetUsd,
      spentUsd: 0,
      unknownCostRequests: 0,
      activeReservations: {},
      unresolvedReservations: {},
      settledIds: {},
      receipts: [],
      scopeSpent: { users: {}, teams: {}, jobs: {} },
      blockedEvents: [],
      updatedAt: new Date().toISOString(),
    };
  }

  _acquireLockSync() {
    const start = Date.now();
    while (true) {
      try {
        const fd = fs.openSync(this.lockPath, "wx");
        fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, at: Date.now() }));
        return fd;
      } catch (err) {
        if (err && err.code === "EEXIST") {
          try {
            const st = fs.statSync(this.lockPath);
            if (Date.now() - st.mtimeMs > this.staleLockMs) {
              fs.unlinkSync(this.lockPath);
              continue;
            }
          } catch {}
          if (Date.now() - start > this.lockTimeoutMs) {
            throw new Error(`Timed out waiting for DurableCostLedger lock: ${this.lockPath}`);
          }
          // Short busy-wait slice (sync-safe without external addons)
          const waitUntil = Date.now() + 5 + Math.floor(Math.random() * 10);
          while (Date.now() < waitUntil) {
            // intentional short spin for cross-process advisory lock
          }
          continue;
        }
        throw err;
      }
    }
  }

  _releaseLockSync(fd) {
    try {
      fs.closeSync(fd);
    } catch {}
    try {
      fs.unlinkSync(this.lockPath);
    } catch {}
  }

  _readStateSync() {
    if (!fs.existsSync(this.filePath)) return this._emptyState();
    const raw = fs.readFileSync(this.filePath, "utf8").trim();
    if (!raw) return this._emptyState();
    const parsed = JSON.parse(raw);
    return {
      ...this._emptyState(),
      ...parsed,
      scopeSpent: {
        users: { ...(parsed.scopeSpent?.users || {}) },
        teams: { ...(parsed.scopeSpent?.teams || {}) },
        jobs: { ...(parsed.scopeSpent?.jobs || {}) },
      },
    };
  }

  _writeStateAtomicSync(state) {
    state.updatedAt = new Date().toISOString();
    const tmp = `${this.filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    const fd = fs.openSync(tmp, "w");
    try {
      fs.writeFileSync(fd, JSON.stringify(state, null, 2), "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.filePath);
  }

  _withLock(mutator) {
    const fd = this._acquireLockSync();
    try {
      const state = this._readStateSync();
      const result = mutator(state);
      this._writeStateAtomicSync(state);
      return result;
    } finally {
      this._releaseLockSync(fd);
    }
  }

  _totalReserved(state, filterFn = null) {
    let sum = 0;
    for (const rec of Object.values(state.activeReservations)) {
      if (!rec.costKnown) continue;
      if (filterFn && !filterFn(rec)) continue;
      sum += rec.estimatedUsd;
    }
    return roundUsd(sum);
  }

  reserve({
    reservationId,
    estimatedUsd = null,
    costKnown = false,
    operationType = "primary",
    userId = "default-user",
    teamId = "default-team",
    jobId = "default-job",
    clientAllowPaid = false, // Strictly ignored under server-authoritative hard_zero policy
    billableApprovalId = null,
  } = {}) {
    if (!reservationId) throw new Error("reservationId is required.");
    const op = ALL_OPERATION_TYPES.includes(operationType) ? operationType : "primary";

    return this._withLock((state) => {
      if (state.activeReservations[reservationId] || state.settledIds[reservationId]) {
        const msg = `Duplicate reservationId '${reservationId}' rejected.`;
        state.blockedEvents.push({ reservationId, op, reason: msg, at: new Date().toISOString() });
        return { allowed: false, reason: msg, reservedUsd: 0, costKnown };
      }

      // Server-authoritative hard-zero policy: clientAllowPaid cannot override policy.
      if (this.policyMode === "hard_zero") {
        void clientAllowPaid;
        if (op === "warmup") {
          const msg = "Hard zero policy blocks background cache warmup calls.";
          state.blockedEvents.push({ reservationId, op, reason: msg, at: new Date().toISOString() });
          return { allowed: false, reason: msg, reservedUsd: 0, costKnown };
        }
        if (!costKnown || estimatedUsd === null) {
          const msg = "Hard zero policy requires confirmed $0.00 pricing before dispatch.";
          state.blockedEvents.push({ reservationId, op, reason: msg, at: new Date().toISOString() });
          return { allowed: false, reason: msg, reservedUsd: 0, costKnown: false };
        }
        if (Number(estimatedUsd) > 0) {
          const msg = "Hard zero policy blocks positive-price dispatch.";
          state.blockedEvents.push({ reservationId, op, reason: msg, at: new Date().toISOString() });
          return { allowed: false, reason: msg, reservedUsd: 0, costKnown: true };
        }
      }

      if (!costKnown || estimatedUsd === null) {
        if (!billableApprovalId && this.maxBudgetUsd === 0) {
          return { allowed: false, reason: "Unknown cost blocked at $0 cap.", reservedUsd: 0, costKnown: false };
        }
        state.unknownCostRequests += 1;
        state.activeReservations[reservationId] = {
          reservationId,
          estimatedUsd: 0,
          costKnown: false,
          operationType: op,
          userId,
          teamId,
          jobId,
          billableApprovalId,
          createdAt: new Date().toISOString(),
        };
        return { allowed: true, reservedUsd: 0, costKnown: false };
      }

      const safeEst = roundUsd(estimatedUsd);
      const totalReserved = this._totalReserved(state);
      if (roundUsd(state.spentUsd + totalReserved + safeEst) > this.maxBudgetUsd) {
        const msg = `Global cap $${this.maxBudgetUsd.toFixed(4)} exceeded (spent=$${state.spentUsd.toFixed(4)}, reserved=$${totalReserved.toFixed(4)}, requested=$${safeEst.toFixed(4)}).`;
        state.blockedEvents.push({ reservationId, op, reason: msg, at: new Date().toISOString() });
        return { allowed: false, reason: msg, reservedUsd: 0, costKnown: true };
      }

      if (this.userCapUsd !== null) {
        const userUsed = roundUsd(
          (state.scopeSpent.users[userId] || 0) +
            this._totalReserved(state, (r) => r.userId === userId),
        );
        if (roundUsd(userUsed + safeEst) > this.userCapUsd) {
          return {
            allowed: false,
            reason: `User cap $${this.userCapUsd.toFixed(4)} exceeded for '${userId}'.`,
            reservedUsd: 0,
            costKnown: true,
          };
        }
      }
      if (this.teamCapUsd !== null) {
        const teamUsed = roundUsd(
          (state.scopeSpent.teams[teamId] || 0) +
            this._totalReserved(state, (r) => r.teamId === teamId),
        );
        if (roundUsd(teamUsed + safeEst) > this.teamCapUsd) {
          return {
            allowed: false,
            reason: `Team cap $${this.teamCapUsd.toFixed(4)} exceeded for '${teamId}'.`,
            reservedUsd: 0,
            costKnown: true,
          };
        }
      }
      if (this.jobCapUsd !== null) {
        const jobUsed = roundUsd(
          (state.scopeSpent.jobs[jobId] || 0) +
            this._totalReserved(state, (r) => r.jobId === jobId),
        );
        if (roundUsd(jobUsed + safeEst) > this.jobCapUsd) {
          return {
            allowed: false,
            reason: `Job cap $${this.jobCapUsd.toFixed(4)} exceeded for '${jobId}'.`,
            reservedUsd: 0,
            costKnown: true,
          };
        }
      }

      state.activeReservations[reservationId] = {
        reservationId,
        estimatedUsd: safeEst,
        costKnown: true,
        operationType: op,
        userId,
        teamId,
        jobId,
        billableApprovalId,
        createdAt: new Date().toISOString(),
      };
      return { allowed: true, reservedUsd: safeEst, costKnown: true };
    });
  }

  settle(
    reservationId,
    { actualUsd = null, costKnown = false, settlementId = null, status = "ok" } = {},
  ) {
    const key = settlementId || reservationId;
    return this._withLock((state) => {
      if (state.settledIds[key]) {
        return { settled: false, reason: "duplicate_settlement", spentUsd: state.spentUsd };
      }

      const rec =
        state.activeReservations[reservationId] || state.unresolvedReservations[reservationId];
      if (!rec) {
        return { settled: false, reason: "reservation_not_found", spentUsd: state.spentUsd };
      }

      delete state.activeReservations[reservationId];
      delete state.unresolvedReservations[reservationId];
      state.settledIds[key] = new Date().toISOString();

      let charged = 0;
      if (costKnown && actualUsd !== null) {
        charged = roundUsd(actualUsd);
        state.spentUsd = roundUsd(state.spentUsd + charged);
        state.scopeSpent.users[rec.userId] = roundUsd(
          (state.scopeSpent.users[rec.userId] || 0) + charged,
        );
        state.scopeSpent.teams[rec.teamId] = roundUsd(
          (state.scopeSpent.teams[rec.teamId] || 0) + charged,
        );
        state.scopeSpent.jobs[rec.jobId] = roundUsd(
          (state.scopeSpent.jobs[rec.jobId] || 0) + charged,
        );
      } else if (rec.costKnown) {
        state.unknownCostRequests += 1;
      }

      state.receipts.push({
        reservationId,
        settlementId: key,
        operationType: rec.operationType,
        userId: rec.userId,
        teamId: rec.teamId,
        jobId: rec.jobId,
        status,
        costKnown: Boolean(costKnown && actualUsd !== null),
        chargedUsd: costKnown && actualUsd !== null ? charged : null,
        settledAt: new Date().toISOString(),
      });

      return { settled: true, chargedUsd: charged, spentUsd: state.spentUsd };
    });
  }

  release(reservationId) {
    return this._withLock((state) => {
      if (!state.activeReservations[reservationId]) return false;
      delete state.activeReservations[reservationId];
      return true;
    });
  }

  reconcileAfterRestart() {
    return this._withLock((state) => {
      const moved = [];
      for (const [id, rec] of Object.entries(state.activeReservations)) {
        state.unresolvedReservations[id] = {
          ...rec,
          markedUnresolvedAt: new Date().toISOString(),
          reason: "orphaned_after_restart_cost_not_guessed",
        };
        delete state.activeReservations[id];
        state.unknownCostRequests += 1;
        moved.push(id);
      }
      return {
        movedToUnresolved: moved,
        unresolvedCount: Object.keys(state.unresolvedReservations).length,
        spentUsd: state.spentUsd,
        unknownCostRequests: state.unknownCostRequests,
      };
    });
  }

  getSnapshot() {
    const state = this._readStateSync();
    const reservedUsd = this._totalReserved(state);
    return {
      policyMode: state.policyMode,
      maxBudgetUsd: state.maxBudgetUsd,
      spentUsd: state.spentUsd,
      reservedUsd,
      remainingUsd: roundUsd(state.maxBudgetUsd - state.spentUsd - reservedUsd),
      unknownCostRequests: state.unknownCostRequests,
      activeReservations: Object.keys(state.activeReservations).length,
      unresolvedReservations: Object.keys(state.unresolvedReservations),
      receiptCount: state.receipts.length,
      blockedCount: state.blockedEvents.length,
      scopeSpent: state.scopeSpent,
      receipts: state.receipts,
    };
  }
}

// =============================================================================
// P06-04: SSE Stream Decoder (S01-S10, Split UTF-8, CRLF, Object Parts, Refusal)
// =============================================================================

export class SseStreamDecoder {
  async decode(responseOrChunks, onEvent, { signal = null } = {}) {
    const decoder = new TextDecoder("utf-8");
    const seenEventIds = new Set();
    let buffer = "";
    let text = "";
    let reasoning = "";
    let toolCalls = [];
    let sawVisible = false;
    let sawReasoning = false;
    let sawToolCalls = false;
    let sawRefusal = false;
    let sawParseError = false;
    let sawLength = false;
    let sawError = false;
    let errorMessage = null;
    let terminalEmitted = false;
    let terminalReason = "ok";

    const emitTerminal = (reason, extra = {}) => {
      if (terminalEmitted) return;
      terminalEmitted = true;
      terminalReason = reason;
      const incomplete =
        reason === "aborted" ||
        reason === "missing_final_event" ||
        reason === "length_limit" ||
        reason === "parse_error";
      onEvent?.({
        type: "done",
        isDone: true,
        terminalReason: reason,
        incomplete: incomplete && text.length > 0,
        ...(extra.errorMessage ? { errorMessage: extra.errorMessage } : {}),
      });
    };

    const computeReason = (cleanDone) => {
      if (sawError) return "provider_error";
      if (sawParseError) return "parse_error";
      if (sawRefusal && !sawVisible) return "refusal";
      if (!sawVisible && sawToolCalls) return "tool_only_stream";
      if (!sawVisible && sawReasoning) return "reason_only_stream";
      if (!sawVisible) return "empty_stream";
      if (sawLength) return "length_limit";
      if (!cleanDone) return "missing_final_event";
      return "ok";
    };

    const processLine = (rawLine) => {
      const line = rawLine.replace(/\r$/, "").trim();
      if (!line || !line.startsWith("data:")) return "continue";
      const payload = line.replace(/^data:\s*/, "");
      if (payload === "[DONE]") {
        emitTerminal(computeReason(true));
        return "done";
      }
      let parsed;
      try {
        parsed = JSON.parse(payload);
      } catch {
        if (payload.length > 0) sawParseError = true;
        return "continue";
      }

      if (parsed.eventId !== undefined && parsed.eventId !== null && String(parsed.eventId) !== "") {
        const eid = String(parsed.eventId);
        if (seenEventIds.has(eid)) return "continue";
        seenEventIds.add(eid);
      }

      if (parsed.type === "error" || parsed.error) {
        sawError = true;
        const msg =
          typeof parsed.error === "string"
            ? parsed.error
            : parsed.error?.message || parsed.message || "Provider error";
        errorMessage = sanitizeSecretText(msg);
        emitTerminal("provider_error", { errorMessage });
        return "done";
      }

      if (parsed.type === "progress" || parsed.type === "status") {
        onEvent?.({ type: "progress", step: parsed.step || parsed.status || "working" });
        return "continue";
      }

      if (parsed.usage) {
        onEvent?.({ type: "usage", usage: parsed.usage });
      }

      const choice = parsed.choices?.[0];
      const delta = choice?.delta;
      const finishReason = choice?.finish_reason ?? parsed.finish_reason;
      if (finishReason === "length") sawLength = true;
      if (
        finishReason === "content_filter" ||
        finishReason === "refusal" ||
        (typeof delta?.refusal === "string" && delta.refusal.trim().length > 0) ||
        (typeof parsed.refusal === "string" && parsed.refusal.trim().length > 0)
      ) {
        sawRefusal = true;
      }

      const reasoningDelta =
        typeof delta?.reasoning_content === "string"
          ? delta.reasoning_content
          : typeof parsed.reasoning === "string"
            ? parsed.reasoning
            : "";
      if (reasoningDelta) {
        sawReasoning = true;
        reasoning += reasoningDelta;
        onEvent?.({ type: "reasoning", reasoning: reasoningDelta });
      }

      const toolDelta = Array.isArray(delta?.tool_calls)
        ? delta.tool_calls
        : Array.isArray(parsed.tool_calls)
          ? parsed.tool_calls
          : null;
      if (toolDelta && toolDelta.length > 0) {
        sawToolCalls = true;
        toolCalls.push(...toolDelta);
        onEvent?.({ type: "tool_call", toolCalls: toolDelta });
      }

      const extracted = extractStructuredText(delta?.content);
      const token =
        extracted.length > 0
          ? extracted
          : typeof parsed.token === "string"
            ? parsed.token
            : extractStructuredText(parsed.content);
      if (token.length > 0) {
        sawVisible = true;
        text += token;
        onEvent?.({ type: "token", token });
      }

      if (parsed.isDone === true) {
        emitTerminal(computeReason(true));
        return "done";
      }
      return "continue";
    };

    const chunks =
      responseOrChunks && responseOrChunks.body && typeof responseOrChunks.body.getReader === "function"
        ? responseOrChunks.body
        : responseOrChunks;

    if (signal?.aborted) {
      emitTerminal("aborted");
      return {
        reason: terminalReason,
        text,
        reasoning,
        toolCalls,
        incomplete: false,
        errorMessage,
      };
    }

    if (chunks && typeof chunks.getReader === "function") {
      const reader = chunks.getReader();
      try {
        while (true) {
          if (signal?.aborted) {
            try {
              await reader.cancel();
            } catch {}
            emitTerminal("aborted");
            return { reason: terminalReason, text, reasoning, toolCalls, incomplete: text.length > 0, errorMessage };
          }
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";
          for (const line of lines) {
            if (signal?.aborted) {
              try {
                await reader.cancel();
              } catch {}
              emitTerminal("aborted");
              return { reason: terminalReason, text, reasoning, toolCalls, incomplete: text.length > 0, errorMessage };
            }
            if (processLine(line) === "done") {
              return {
                reason: terminalReason,
                text,
                reasoning,
                toolCalls,
                incomplete:
                  (terminalReason === "length_limit" ||
                    terminalReason === "parse_error" ||
                    terminalReason === "missing_final_event") &&
                  text.length > 0,
                errorMessage,
              };
            }
          }
        }
      } finally {
        reader.releaseLock();
      }
    } else if (Array.isArray(chunks)) {
      for (const value of chunks) {
        if (signal?.aborted) {
          emitTerminal("aborted");
          return { reason: terminalReason, text, reasoning, toolCalls, incomplete: text.length > 0, errorMessage };
        }
        buffer += typeof value === "string" ? value : decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() ?? "";
        for (const line of lines) {
          if (signal?.aborted) {
            emitTerminal("aborted");
            return { reason: terminalReason, text, reasoning, toolCalls, incomplete: text.length > 0, errorMessage };
          }
          if (processLine(line) === "done") {
            return {
              reason: terminalReason,
              text,
              reasoning,
              toolCalls,
              incomplete:
                (terminalReason === "length_limit" ||
                  terminalReason === "parse_error" ||
                  terminalReason === "missing_final_event") &&
                text.length > 0,
              errorMessage,
            };
          }
        }
      }
    }

    buffer += decoder.decode();
    if (buffer.trim()) {
      for (const line of buffer.split("\n")) {
        if (signal?.aborted) {
          emitTerminal("aborted");
          return { reason: terminalReason, text, reasoning, toolCalls, incomplete: text.length > 0, errorMessage };
        }
        if (processLine(line) === "done") {
          return {
            reason: terminalReason,
            text,
            reasoning,
            toolCalls,
            incomplete:
              (terminalReason === "length_limit" ||
                terminalReason === "parse_error" ||
                terminalReason === "missing_final_event") &&
              text.length > 0,
            errorMessage,
          };
        }
      }
    }

    emitTerminal(computeReason(false));
    return {
      reason: terminalReason,
      text,
      reasoning,
      toolCalls,
      incomplete: terminalReason !== "ok" && text.length > 0,
      errorMessage,
    };
  }
}

// =============================================================================
// P06-07: Actionable Quota & Error Classifier
// =============================================================================

export function parseRetryAfterMs(headerValue) {
  if (!headerValue) return null;
  const trimmed = String(headerValue).trim();
  const sec = Number(trimmed);
  if (Number.isFinite(sec) && sec >= 0) return Math.min(60_000, Math.round(sec * 1000));
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) return Math.max(0, Math.min(60_000, dateMs - Date.now()));
  return null;
}

export function classifyProviderError({ statusCode = null, error = "", retryAfterHeader = null } = {}) {
  const safeMsg = sanitizeSecretText(error);
  const retryAfterMs = parseRetryAfterMs(retryAfterHeader);
  if (statusCode === 401 || /401|unauthorized|invalid.*key/i.test(safeMsg)) {
    return {
      code: "auth_invalid",
      retryable: false,
      preserveDraft: true,
      autoUpgradeAllowed: false,
      resetEstimateMs: null,
      action: "Re-authenticate or update the API key in Providers.",
      message: safeMsg || "Authentication failed (401).",
    };
  }
  if (statusCode === 403 || /403|forbidden/i.test(safeMsg)) {
    return {
      code: "auth_forbidden",
      retryable: false,
      preserveDraft: true,
      autoUpgradeAllowed: false,
      resetEstimateMs: null,
      action: "Check route permissions or select an authorized route.",
      message: safeMsg || "Access forbidden (403).",
    };
  }
  if (statusCode === 429 || /429|rate.?limit|quota/i.test(safeMsg)) {
    return {
      code: "rate_limited",
      retryable: true,
      preserveDraft: true,
      autoUpgradeAllowed: false,
      resetEstimateMs: retryAfterMs ?? 60_000,
      action: "Wait for quota reset or manually switch to an approved $0 fallback route.",
      message: safeMsg || "Rate limit / quota exhausted (429).",
    };
  }
  if (statusCode === 503 || statusCode === 502 || statusCode === 504 || /503|unavailable/i.test(safeMsg)) {
    return {
      code: "service_unavailable",
      retryable: true,
      preserveDraft: true,
      autoUpgradeAllowed: false,
      resetEstimateMs: retryAfterMs ?? 5_000,
      action: "Retry with bounded backoff or switch to an equivalent route.",
      message: safeMsg || `Service unavailable (${statusCode || 503}).`,
    };
  }
  if (/timeout|timed out|ETIMEDOUT/i.test(safeMsg)) {
    return {
      code: "timeout",
      retryable: true,
      preserveDraft: true,
      autoUpgradeAllowed: false,
      resetEstimateMs: 2_000,
      action: "Retry once or choose a faster local/equivalent route.",
      message: safeMsg || "Provider request timed out.",
    };
  }
  if (/context|overflow|too many tokens/i.test(safeMsg)) {
    return {
      code: "context_overflow",
      retryable: false,
      preserveDraft: true,
      autoUpgradeAllowed: false,
      resetEstimateMs: null,
      action: "Compact context or reduce tool schemas before retrying.",
      message: safeMsg || "Context window exceeded.",
    };
  }
  if (/model.*not found|unavailable_model/i.test(safeMsg) || statusCode === 404) {
    return {
      code: "unavailable_model",
      retryable: false,
      preserveDraft: true,
      autoUpgradeAllowed: false,
      resetEstimateMs: null,
      action: "Refresh the model catalog and pick an available model.",
      message: safeMsg || "Selected model is unavailable.",
    };
  }
  return {
    code: "provider_error",
    retryable: statusCode !== null && RETRYABLE_STATUS_CODES.has(statusCode),
    preserveDraft: true,
    autoUpgradeAllowed: false,
    resetEstimateMs: null,
    action: "Inspect error details and retry explicitly.",
    message: safeMsg || "Provider error.",
  };
}

// =============================================================================
// P06-02 & P06-03: Explicit Provider Router (Live Streaming + Late-Event Isolation)
// =============================================================================

export class ExplicitProviderRouter {
  constructor({ registry, ledger, adapters = {}, backoffBaseMs = 20, maxRetriesPerRoute = 0 } = {}) {
    this.registry = registry;
    this.ledger = ledger;
    this.adapters = adapters;
    this.backoffBaseMs = backoffBaseMs;
    this.maxRetriesPerRoute = maxRetriesPerRoute;
  }

  async dispatch(request, routeIds, onEvent = null) {
    const submittedAt = performance.now();
    const userPrompt = String(request.prompt || request.messages?.at(-1)?.content || "");
    const primaryOnly = request.primaryOnly === true;
    const allowPostTokenReplace = request.allowPostTokenReplace === true;
    const candidates = primaryOnly ? routeIds.slice(0, 1) : [...routeIds];
    const attempts = [];
    const executedToolIds = new Set();
    let winnerText = "";
    let winnerReasoning = "";
    let winnerRouteId = null;
    let firstProviderChunkMs = null;
    let firstVisibleMeaningfulTokenMs = null;
    let attemptResetCount = 0;

    for (let idx = 0; idx < candidates.length; idx++) {
      const routeId = candidates[idx];
      const route = this.registry.get(routeId);
      if (!route) {
        attempts.push({ routeId, ok: false, error: `Unknown route '${routeId}'` });
        continue;
      }

      if (idx > 0 && !this.registry.isEquivalentFallback(candidates[0], routeId)) {
        attempts.push({
          routeId,
          ok: false,
          error: `Fallback route '${routeId}' is not in the approved equivalent group of '${candidates[0]}'.`,
        });
        continue;
      }

      const validation = this.registry.validateBeforeDispatch(routeId, {
        needsTools: request.needsTools,
        needsVision: request.needsVision,
        requireNoRetention: request.requireNoRetention,
        estimatedInputTokens: request.estimatedInputTokens ?? 200,
        toolSchemaTokens: request.toolSchemaTokens ?? 0,
        outputReserveTokens: request.outputReserveTokens ?? 256,
      });
      if (!validation.ok) {
        attempts.push({
          routeId,
          ok: false,
          errorCode: "capability_mismatch",
          error: validation.mismatches.join(" | "),
        });
        continue;
      }

      const adapter = this.adapters[route.provider];
      if (!adapter) {
        attempts.push({ routeId, ok: false, error: `No adapter for provider '${route.provider}'` });
        continue;
      }

      for (let retry = 0; retry <= this.maxRetriesPerRoute; retry++) {
        if (request.signal?.aborted) {
          return {
            ok: false,
            terminalReason: "aborted",
            routeId: winnerRouteId || routeId,
            text: winnerText,
            reasoning: winnerReasoning,
            preservedDraft: userPrompt,
            firstProviderChunkMs,
            firstVisibleMeaningfulTokenMs,
            attemptResetCount,
            attempts,
          };
        }

        const est = this.registry.estimateCostUsd(
          routeId,
          (request.estimatedInputTokens ?? 200) + (request.toolSchemaTokens ?? 0),
          request.outputReserveTokens ?? 256,
        );
        const reservationId = `${request.requestId}:r${idx}:try${retry}`;
        const opType =
          request.operationType || (idx > 0 ? "fallback" : retry > 0 ? "retry" : "primary");
        const resv = this.ledger.reserve({
          reservationId,
          estimatedUsd: est.estimatedUsd,
          costKnown: est.costKnown,
          operationType: opType,
          userId: request.userId || "default-user",
          teamId: request.teamId || "default-team",
          jobId: request.jobId || request.requestId,
          clientAllowPaid: request.clientAllowPaid,
        });
        if (!resv.allowed) {
          attempts.push({
            routeId,
            retry,
            ok: false,
            errorCode: "budget_blocked",
            statusCode: 402,
            error: resv.reason,
          });
          break;
        }

        let attemptActive = true;
        let attemptText = "";
        let attemptReasoning = "";
        let usageCostUsd = null;
        let usageCostKnown = false;
        let attemptTools = [];

        const emit = (ev) => {
          if (!attemptActive) return; // Strictly block late events from superseded attempts
          if (request.signal?.aborted && ev.type !== "usage") return;

          if (ev.type === "progress") {
            // Spinner/progress is NEVER counted as first visible meaningful token
            onEvent?.({ ...ev, routeId, attemptIndex: idx });
            return;
          }
          if (ev.type === "usage") {
            if (ev.usage?.totalCostUsd !== undefined && ev.usage?.totalCostUsd !== null) {
              usageCostUsd = Number(ev.usage.totalCostUsd);
              usageCostKnown = true;
            }
            onEvent?.({ ...ev, routeId, attemptIndex: idx });
            return;
          }
          if (firstProviderChunkMs === null) {
            firstProviderChunkMs = Math.max(0, Math.round(performance.now() - submittedAt));
          }
          if (ev.type === "reasoning" && ev.reasoning) {
            attemptReasoning += ev.reasoning;
            onEvent?.({ ...ev, routeId, attemptIndex: idx });
            return;
          }
          if (ev.type === "tool_call" && ev.toolCall) {
            if (executedToolIds.has(ev.toolCall.id)) return; // Prevent duplicate tool action across attempts
            executedToolIds.add(ev.toolCall.id);
            attemptTools.push(ev.toolCall);
            onEvent?.({ ...ev, routeId, attemptIndex: idx });
            return;
          }
          if (ev.type === "token" && ev.token) {
            attemptText += ev.token;
            if (firstVisibleMeaningfulTokenMs === null && ev.token.trim().length > 0) {
              firstVisibleMeaningfulTokenMs = Math.max(
                0,
                Math.round(performance.now() - submittedAt),
              );
            }
            onEvent?.({ ...ev, routeId, attemptIndex: idx });
          }
        };

        let outcome;
        try {
          outcome = await adapter.stream({ ...request, route, emit });
        } catch (err) {
          outcome = {
            terminalReason: request.signal?.aborted ? "aborted" : "provider_error",
            error: err instanceof Error ? err.message : String(err),
          };
        }
        attemptActive = false;

        const isAborted = outcome?.terminalReason === "aborted" || Boolean(request.signal?.aborted);
        if (isAborted) {
          if (usageCostKnown) {
            this.ledger.settle(reservationId, {
              actualUsd: usageCostUsd,
              costKnown: true,
              status: "aborted",
            });
          } else {
            this.ledger.release(reservationId);
          }
          winnerText = attemptText;
          winnerReasoning = attemptReasoning;
          winnerRouteId = routeId;
          attempts.push({ routeId, retry, ok: false, terminalReason: "aborted" });
          onEvent?.({
            type: "done",
            terminalReason: "aborted",
            incomplete: attemptText.length > 0,
            routeId,
          });
          return {
            ok: false,
            terminalReason: "aborted",
            routeId,
            text: attemptText,
            reasoning: attemptReasoning,
            incomplete: attemptText.length > 0,
            preservedDraft: userPrompt,
            firstProviderChunkMs,
            firstVisibleMeaningfulTokenMs,
            attemptResetCount,
            attempts,
          };
        }

        if (outcome?.terminalReason === "ok" && attemptText.trim().length > 0) {
          this.ledger.settle(reservationId, {
            actualUsd: usageCostKnown ? usageCostUsd : est.estimatedUsd,
            costKnown: usageCostKnown ? true : est.costKnown,
            status: "ok",
          });
          winnerText = attemptText;
          winnerReasoning = attemptReasoning;
          winnerRouteId = routeId;
          attempts.push({
            routeId,
            retry,
            ok: true,
            statusCode: outcome.statusCode ?? 200,
            toolCalls: attemptTools.length,
          });
          onEvent?.({ type: "done", terminalReason: "ok", routeId, incomplete: false });
          return {
            ok: true,
            terminalReason: "ok",
            routeId,
            resolvedModel: route.hiddenUpstream ? "unknown" : route.disclosedModel,
            text: attemptText,
            reasoning: attemptReasoning,
            toolCalls: attemptTools,
            incomplete: false,
            firstProviderChunkMs,
            firstVisibleMeaningfulTokenMs,
            attemptResetCount,
            attempts,
          };
        }

        // Failure path: always persist known billable usage event!
        if (usageCostKnown) {
          this.ledger.settle(reservationId, {
            actualUsd: usageCostUsd,
            costKnown: true,
            status: "error",
          });
        } else {
          this.ledger.release(reservationId);
        }

        const classified = classifyProviderError({
          statusCode: outcome?.statusCode ?? null,
          error: outcome?.error || outcome?.terminalReason || "provider_error",
          retryAfterHeader: outcome?.retryAfterHeader ?? null,
        });
        attempts.push({
          routeId,
          retry,
          ok: false,
          statusCode: outcome?.statusCode ?? null,
          errorCode: classified.code,
          error: classified.message,
          action: classified.action,
          resetEstimateMs: classified.resetEstimateMs,
        });

        const emittedVisible = attemptText.trim().length > 0;
        const canRetrySame =
          classified.retryable &&
          retry < this.maxRetriesPerRoute &&
          (!emittedVisible || allowPostTokenReplace);
        if (canRetrySame) {
          const delay = Math.min(200, this.backoffBaseMs * 2 ** retry);
          try {
            await sleepMs(delay, request.signal);
          } catch {
            return {
              ok: false,
              terminalReason: "aborted",
              routeId,
              text: attemptText,
              reasoning: attemptReasoning,
              preservedDraft: userPrompt,
              firstProviderChunkMs,
              firstVisibleMeaningfulTokenMs,
              attemptResetCount,
              attempts,
            };
          }
          if (emittedVisible) {
            attemptResetCount += 1;
            onEvent?.({ type: "attempt_reset", fromRouteId: routeId, toRouteId: routeId, reason: classified.code });
          }
          continue;
        }

        // Before moving to fallback route: block silent post-token mixing.
        if (emittedVisible && !allowPostTokenReplace) {
          onEvent?.({
            type: "done",
            terminalReason: outcome?.terminalReason || "provider_error",
            incomplete: true,
            routeId,
            errorCode: classified.code,
            action: classified.action,
          });
          return {
            ok: false,
            terminalReason: outcome?.terminalReason || "provider_error",
            routeId,
            text: attemptText,
            reasoning: attemptReasoning,
            incomplete: true,
            preservedDraft: userPrompt,
            errorInfo: classified,
            firstProviderChunkMs,
            firstVisibleMeaningfulTokenMs,
            attemptResetCount,
            attempts,
          };
        }

        if (idx < candidates.length - 1 && emittedVisible && allowPostTokenReplace) {
          attemptResetCount += 1;
          onEvent?.({
            type: "attempt_reset",
            fromRouteId: routeId,
            toRouteId: candidates[idx + 1],
            reason: classified.code,
          });
        }
        break;
      }
    }

    onEvent?.({
      type: "done",
      terminalReason: "exhausted_fallbacks",
      incomplete: false,
    });
    return {
      ok: false,
      terminalReason: "exhausted_fallbacks",
      routeId: null,
      text: "",
      reasoning: "",
      preservedDraft: userPrompt,
      errorInfo: classifyProviderError({ error: "All fallback routes exhausted" }),
      firstProviderChunkMs,
      firstVisibleMeaningfulTokenMs,
      attemptResetCount,
      attempts,
    };
  }
}

// =============================================================================
// OC-13: Cache Warming Controller (0 idle traffic in hard-zero mode)
// =============================================================================

export class CacheWarmingController {
  constructor({ ledger, enabled = false, ttlMs = 60_000 } = {}) {
    this.ledger = ledger;
    this.enabled = Boolean(enabled);
    this.ttlMs = ttlMs;
    this.idleRequestsSent = 0;
    this.rejectedCalls = 0;
    this._cache = new Map();
  }

  async warm(routeId, promptKey, warmFn, { nowMs = Date.now(), costKnown = true, estimatedUsd = 0 } = {}) {
    if (!this.enabled) {
      this.rejectedCalls += 1;
      return { warmed: false, reason: "warming_disabled" };
    }
    const resv = this.ledger.reserve({
      reservationId: `warm:${routeId}:${promptKey}:${nowMs}`,
      estimatedUsd,
      costKnown,
      operationType: "warmup",
    });
    if (!resv.allowed) {
      this.rejectedCalls += 1;
      return { warmed: false, reason: resv.reason };
    }
    const t0 = performance.now();
    await warmFn();
    const latencyMs = Math.max(0, Math.round(performance.now() - t0));
    this.idleRequestsSent += 1;
    this.ledger.settle(`warm:${routeId}:${promptKey}:${nowMs}`, {
      actualUsd: estimatedUsd,
      costKnown,
      status: "ok",
    });
    this._cache.set(`${routeId}:${promptKey}`, { warmedAt: nowMs, expiresAt: nowMs + this.ttlMs, warmLatencyMs: latencyMs });
    return { warmed: true, warmLatencyMs: latencyMs };
  }

  isWarm(routeId, promptKey, nowMs = Date.now()) {
    const entry = this._cache.get(`${routeId}:${promptKey}`);
    if (!entry) return false;
    if (nowMs >= entry.expiresAt) {
      this._cache.delete(`${routeId}:${promptKey}`);
      return false;
    }
    return true;
  }

  getStats() {
    return {
      enabled: this.enabled,
      idleRequestsSent: this.idleRequestsSent,
      rejectedCalls: this.rejectedCalls,
      activeEntries: this._cache.size,
    };
  }
}

// =============================================================================
// P06-08 & OC-11: Local Ollama & OpenAI-Compatible Route Adapter
// =============================================================================

export class LocalAndManagedRouteAdapter {
  constructor({ timeoutMs = 15_000 } = {}) {
    this.timeoutMs = timeoutMs;
    this.decoder = new SseStreamDecoder();
    this._coverage = new Map([
      ["ollama", { routeClass: "local", status: "untested", testedOps: [], catalogSize: 0 }],
      ["openai-compatible", { routeClass: "self-hosted", status: "untested", testedOps: [], catalogSize: 0 }],
      ["openrouter", { routeClass: "managed_paid", status: "untested_external", testedOps: [], catalogSize: 0 }],
      ["groq", { routeClass: "managed_external", status: "untested_external", testedOps: [], catalogSize: 0 }],
      ["cloudflare-ai-gateway", { routeClass: "managed_external", status: "untested_external", testedOps: [], catalogSize: 0 }],
    ]);
  }

  _recordOp(key, op, patch = {}) {
    const prev = this._coverage.get(key) || { routeClass: "custom", status: "tested", testedOps: [], catalogSize: 0 };
    const ops = Array.from(new Set([...prev.testedOps, op]));
    this._coverage.set(key, { ...prev, ...patch, status: "tested", testedOps: ops });
  }

  async listModelsOpenAiCompatible({ baseUrl, apiKey = null, customHeaders = {} } = {}) {
    const headers = { Accept: "application/json", ...customHeaders };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/models`, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      throw Object.assign(new Error(`HTTP ${res.status}`), {
        statusCode: res.status,
        retryAfterHeader: res.headers.get("Retry-After"),
      });
    }
    const json = await res.json();
    const models = Array.isArray(json.data) ? json.data.map((m) => m.id) : [];
    this._recordOp("openai-compatible", "list", { catalogSize: models.length });
    return models;
  }

  async streamOpenAiCompatible({
    baseUrl,
    model,
    messages,
    tools = null,
    apiKey = null,
    customHeaders = {},
    signal = null,
    onEvent = null,
  } = {}) {
    const headers = { "Content-Type": "application/json", ...customHeaders };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/chat/completions`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        model,
        messages,
        stream: true,
        ...(tools ? { tools } : {}),
      }),
      signal: signal || AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      const bodyText = sanitizeSecretText(await res.text().catch(() => ""));
      return {
        ok: false,
        statusCode: res.status,
        retryAfterHeader: res.headers.get("Retry-After"),
        errorInfo: classifyProviderError({
          statusCode: res.status,
          error: bodyText || `HTTP ${res.status}`,
          retryAfterHeader: res.headers.get("Retry-After"),
        }),
      };
    }
    const decoded = await this.decoder.decode(res, onEvent, { signal });
    this._recordOp("openai-compatible", decoded.toolCalls.length > 0 ? "tool_call" : "stream");
    if (signal?.aborted || decoded.reason === "aborted") {
      this._recordOp("openai-compatible", "cancel");
    }
    return { ok: decoded.reason === "ok", statusCode: res.status, ...decoded };
  }

  async listOllamaModels(baseUrl = "http://127.0.0.1:11434") {
    const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/api/tags`, {
      method: "GET",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw Object.assign(new Error(`Ollama HTTP ${res.status}`), { statusCode: res.status });
    const json = await res.json();
    const models = Array.isArray(json.models)
      ? json.models.map((m) => ({ name: m.name, digest: m.digest, size: m.size, capabilities: m.capabilities || [] }))
      : [];
    this._recordOp("ollama", "list", { catalogSize: models.length });
    return models;
  }

  async streamOllamaChat({
    baseUrl = "http://127.0.0.1:11434",
    model,
    messages,
    maxTokens = 64,
    signal = null,
    onToken = null,
  } = {}) {
    const t0 = performance.now();
    const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        messages,
        stream: true,
        options: { num_predict: maxTokens },
      }),
      signal: signal || AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      return { ok: false, statusCode: res.status, error: `Ollama HTTP ${res.status}` };
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buf = "";
    let text = "";
    let ttftMs = null;
    let tokens = 0;
    try {
      while (true) {
        if (signal?.aborted) {
          try {
            await reader.cancel();
          } catch {}
          this._recordOp("ollama", "cancel");
          return { ok: false, reason: "aborted", text, ttftMs, tokens, elapsedMs: Math.round(performance.now() - t0) };
        }
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        for (const l of lines) {
          if (!l.trim()) continue;
          const obj = JSON.parse(l);
          const chunk = obj.message?.content || "";
          if (chunk) {
            if (ttftMs === null) ttftMs = Math.round(performance.now() - t0);
            text += chunk;
            tokens += 1;
            onToken?.(chunk);
          }
          if (obj.done) {
            this._recordOp("ollama", "stream");
            return {
              ok: true,
              reason: "ok",
              text,
              ttftMs,
              tokens,
              evalCount: obj.eval_count ?? tokens,
              elapsedMs: Math.round(performance.now() - t0),
            };
          }
        }
      }
    } catch (err) {
      if (signal?.aborted || err?.name === "AbortError") {
        this._recordOp("ollama", "cancel");
        return { ok: false, reason: "aborted", text, ttftMs, tokens, elapsedMs: Math.round(performance.now() - t0) };
      }
      throw err;
    } finally {
      reader.releaseLock();
    }
    return { ok: text.length > 0, reason: text.length > 0 ? "missing_final_event" : "empty_stream", text, ttftMs, tokens, elapsedMs: Math.round(performance.now() - t0) };
  }

  getTestedCoverageMatrix() {
    return Array.from(this._coverage.entries()).map(([adapter, info]) => ({
      adapter,
      ...info,
    }));
  }
}

// =============================================================================
// P06-09 & OC-12: Task-Family Model Evaluator
// =============================================================================

export const TASK_FAMILIES = Object.freeze([
  "planning",
  "repair",
  "long_context",
  "structured_editing",
  "tool_calling",
]);

export function evaluateTaskFamilyRouting({
  cases,
  fixedBaselineRouteId,
  policySelector,
  registry,
  budgetCapUsd = 0,
  requireNoRetention = false,
} = {}) {
  const summarize = (mode, selector) => {
    let qualitySum = 0;
    let latencySum = 0;
    let costSum = 0;
    let retrySum = 0;
    let violations = 0;
    const byFamily = {};

    for (const c of cases) {
      const routeId = selector(c);
      const route = registry.get(routeId);
      const stats = c.routeMetrics[routeId];
      if (!route || !stats) {
        violations += 1;
        continue;
      }
      if (requireNoRetention && /train|retain/i.test(route.retentionPolicy)) {
        violations += 1;
      }
      if (stats.costUsd > budgetCapUsd) {
        violations += 1;
      }
      qualitySum += stats.quality;
      latencySum += stats.latencyMs;
      costSum += stats.costUsd;
      retrySum += stats.retries;
      byFamily[c.family] = byFamily[c.family] || { routeId, quality: 0, latencyMs: 0, count: 0 };
      byFamily[c.family].quality += stats.quality;
      byFamily[c.family].latencyMs += stats.latencyMs;
      byFamily[c.family].count += 1;
    }

    const n = Math.max(1, cases.length);
    return {
      mode,
      caseCount: cases.length,
      avgQuality: Number((qualitySum / n).toFixed(4)),
      avgLatencyMs: Number((latencySum / n).toFixed(2)),
      totalCostUsd: roundUsd(costSum),
      totalRetries: retrySum,
      violations,
      byFamily,
    };
  };

  const baseline = summarize("fixed_baseline", () => fixedBaselineRouteId);
  const policy = summarize("task_aware_policy", policySelector);
  const matchedFrozenModel = summarize("matched_frozen_single_model", () => fixedBaselineRouteId);

  return {
    baseline,
    policy,
    matchedFrozenModel,
    policyBeatsBaseline:
      policy.violations === 0 &&
      policy.avgQuality >= baseline.avgQuality &&
      policy.avgLatencyMs < baseline.avgLatencyMs,
  };
}
