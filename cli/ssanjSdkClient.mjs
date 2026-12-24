#!/usr/bin/env node
/**
 * SSANJ Code — Zero-Dependency Typed SDK Client (P12-01 / P12-06 / OC-24 / J09)
 *
 * Public contract client with protocol version negotiation, request IDs,
 * Bearer auth refresh, pagination, real SSE streaming with cursor resume,
 * permission responses, cancellation, and structured error handling.
 */
import crypto from "node:crypto";

/**
 * Structured API error returned by the SSANJ integration protocol.
 */
export class SsanjApiError extends Error {
  /**
   * @param {string} message
   * @param {{ status: number, code: string, requestId?: string | null, details?: Record<string, unknown> | null }} meta
   */
  constructor(message, { status, code, requestId = null, details = null }) {
    super(message);
    this.name = "SsanjApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
  }
}

/**
 * @typedef {Object} SsanjClientOptions
 * @property {string} baseUrl
 * @property {string} [token]
 * @property {string} [protocolVersion]
 * @property {string} [clientId]
 * @property {number} [timeoutMs]
 */

/**
 * @typedef {Object} RunEvent
 * @property {number} cursor
 * @property {string} type
 * @property {string} runId
 * @property {string} at
 * @property {Record<string, unknown>} data
 */

export class SsanjSdkClient {
  /**
   * @param {SsanjClientOptions} opts
   */
  constructor({ baseUrl, token = "", protocolVersion = "1.0", clientId = "sdk-client", timeoutMs = 10000 }) {
    if (!baseUrl) throw new Error("SSANJ SDK baseUrl is required");
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token;
    this.protocolVersion = protocolVersion;
    this.clientId = clientId;
    this.timeoutMs = timeoutMs;
  }

  /** @param {string} token */
  setToken(token) {
    this.token = token;
  }

  /** @param {string} version */
  setProtocolVersion(version) {
    this.protocolVersion = version;
  }

  /**
   * @param {string} method
   * @param {string} pathname
   * @param {{ body?: unknown, signal?: AbortSignal, headers?: Record<string, string> }} [opts]
   */
  async _request(method, pathname, { body = undefined, signal = undefined, headers = {} } = {}) {
    const requestId = `req-${crypto.randomUUID().slice(0, 12)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error("REQUEST_TIMEOUT")), this.timeoutMs);
    if (signal) {
      if (signal.aborted) controller.abort(signal.reason);
      else signal.addEventListener("abort", () => controller.abort(signal.reason), { once: true });
    }
    try {
      const res = await fetch(`${this.baseUrl}${pathname}`, {
        method,
        signal: controller.signal,
        headers: {
          "Accept": "application/json",
          "X-SSANJ-Protocol-Version": this.protocolVersion,
          "X-Request-Id": requestId,
          "X-Client-Id": this.clientId,
          ...(this.token ? { "Authorization": `Bearer ${this.token}` } : {}),
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const contentType = res.headers.get("content-type") || "";
      const payload = contentType.includes("application/json") ? await res.json() : await res.text();
      if (!res.ok) {
        const errObj = payload && typeof payload === "object" ? payload : {};
        throw new SsanjApiError(String(errObj.message || `HTTP ${res.status}`), {
          status: res.status,
          code: String(errObj.code || "HTTP_ERROR"),
          requestId: errObj.requestId || res.headers.get("x-request-id") || requestId,
          details: errObj.details || null,
        });
      }
      return payload;
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Lists projects with cursor pagination.
   * @param {{ limit?: number, cursor?: string | null }} [params]
   */
  async listProjects({ limit = 2, cursor = null } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (cursor) q.set("cursor", cursor);
    return this._request("GET", `/v1/projects?${q.toString()}`);
  }

  /**
   * Starts a scoped run.
   * @param {{ projectId: string, task: string, permissionScope?: string[] }} params
   */
  async startRun({ projectId, task, permissionScope = ["read"] }) {
    return this._request("POST", "/v1/runs", {
      body: { projectId, task, permissionScope },
    });
  }

  /**
   * Streams SSE events with cursor resume and abort support.
   * @param {string} runId
   * @param {{ cursor?: number, signal?: AbortSignal, maxEvents?: number, onEvent?: (evt: RunEvent) => void }} [opts]
   * @returns {Promise<RunEvent[]>}
   */
  async streamRunEvents(runId, { cursor = 0, signal = undefined, maxEvents = Infinity, onEvent = undefined } = {}) {
    const requestId = `req-${crypto.randomUUID().slice(0, 12)}`;
    const q = new URLSearchParams({ cursor: String(cursor) });
    const res = await fetch(`${this.baseUrl}/v1/runs/${encodeURIComponent(runId)}/events?${q.toString()}`, {
      method: "GET",
      signal,
      headers: {
        "Accept": "text/event-stream",
        "X-SSANJ-Protocol-Version": this.protocolVersion,
        "X-Request-Id": requestId,
        "X-Client-Id": this.clientId,
        ...(cursor > 0 ? { "Last-Event-ID": String(cursor) } : {}),
        ...(this.token ? { "Authorization": `Bearer ${this.token}` } : {}),
      },
    });
    if (!res.ok) {
      const payload = await res.json().catch(() => ({}));
      throw new SsanjApiError(String(payload.message || `HTTP ${res.status}`), {
        status: res.status,
        code: String(payload.code || "STREAM_ERROR"),
        requestId: payload.requestId || requestId,
        details: payload.details || null,
      });
    }

    /** @type {RunEvent[]} */
    const collected = [];
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buffer.indexOf("\n\n")) !== -1) {
          const frame = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          let evtId = null;
          let dataLine = "";
          for (const line of frame.split("\n")) {
            if (line.startsWith("id:")) evtId = Number(line.slice(3).trim());
            else if (line.startsWith("data:")) dataLine += line.slice(5).trim();
          }
          if (!dataLine) continue;
          const evt = JSON.parse(dataLine);
          if (evtId !== null && evt.cursor === undefined) evt.cursor = evtId;
          collected.push(evt);
          if (onEvent) onEvent(evt);
          if (collected.length >= maxEvents) {
            await reader.cancel().catch(() => {});
            return collected;
          }
        }
      }
    } catch (err) {
      if (signal?.aborted) return collected;
      throw err;
    } finally {
      reader.releaseLock();
    }
    return collected;
  }

  /**
   * Cancels an active run.
   * @param {string} runId
   */
  async cancelRun(runId) {
    return this._request("POST", `/v1/runs/${encodeURIComponent(runId)}/cancel`);
  }

  /**
   * Responds to a pending permission prompt.
   * @param {string} runId
   * @param {{ decision: "allow" | "deny", permissionId?: string }} params
   */
  async respondPermission(runId, { decision, permissionId = undefined }) {
    return this._request("POST", `/v1/runs/${encodeURIComponent(runId)}/permission`, {
      body: { decision, permissionId },
    });
  }

  /**
   * Revokes active client access to the server/run scope.
   * @param {string} runId
   */
  async revokeAccess(runId) {
    return this._request("POST", `/v1/runs/${encodeURIComponent(runId)}/revoke`);
  }

  /**
   * Fetches structured audit records for a run.
   * @param {string} runId
   */
  async getAuditLog(runId) {
    return this._request("GET", `/v1/runs/${encodeURIComponent(runId)}/audit`);
  }

  /**
   * Submits a structured edit/tool action for policy validation.
   * @param {string} runId
   * @param {{ action: string, targetPath: string }} params
   */
  async submitAction(runId, { action, targetPath }) {
    return this._request("POST", `/v1/runs/${encodeURIComponent(runId)}/action`, {
      body: { action, targetPath },
    });
  }
}
