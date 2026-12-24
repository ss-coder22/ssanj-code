#!/usr/bin/env node
// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Companion Local Host (Phase 4 — Windows ARM64 first, ordinary user privileges).
// Narrowly scoped HTTP bridge with explicit local pairing, short session TTL,
// origin validation, separate session-only grants, epoch steering, and Windows UIA observation.
// NEVER exposes a general-purpose shell or command executor.

import http from "node:http";
import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WIN_BRIDGE_PS1 = path.join(__dirname, "win-companion-bridge.ps1");

const HOST_VERSION = "0.4.0-arm64";
const DEFAULT_PORT = 4210;
const SESSION_TTL_MS = 15 * 60 * 1000;
const ALLOWED_ORIGINS = [
  /^https?:\/\/127\.0\.0\.1(?::\d+)?$/i,
  /^https?:\/\/localhost(?::\d+)?$/i,
  /^https:\/\/orbzz\.tech$/i,
  /^https:\/\/orbzz-app\.pages\.dev$/i,
];

const ALLOWED_OPERATIONS = new Set([
  "observe",
  "locate",
  "highlight",
  "focusWindow",
  "scroll",
  "invokeControl",
  "setDraftText",
  "verifyValue",
  "pause",
  "cancel",
  "undoStep",
]);

const FORBIDDEN_PATTERNS = /\b(publish|send message|purchase|checkout|install|password|credential|sudo|elevate|delete\s+account|security\s+settings)\b/i;

function isOriginAllowed(origin) {
  if (!origin) return true; // Same-machine CLI/self-test without browser Origin header
  return ALLOWED_ORIGINS.some((re) => re.test(String(origin)));
}

function safeTokenEqual(presented, expected) {
  if (typeof presented !== "string" || typeof expected !== "string" || !presented || !expected) return false;
  const a = crypto.createHash("sha256").update(presented, "utf8").digest();
  const b = crypto.createHash("sha256").update(expected, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

function invokeWinBridge(action, extraArgs = [], timeoutMs = 12000) {
  if (process.platform !== "win32") {
    return {
      ok: false,
      supported: false,
      platform: process.platform,
      arch: process.arch,
      note: "Native Windows UI Automation requires running this host directly on Windows ARM64/x64.",
    };
  }
  try {
    const out = execFileSync(
      "powershell.exe",
      ["-STA", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", WIN_BRIDGE_PS1, "-Action", action, ...extraArgs],
      { encoding: "utf8", timeout: timeoutMs, windowsHide: true },
    ).trim();
    const jsonLine = out.split(/\r?\n/).reverse().find((l) => l.trim().startsWith("{")) || out;
    return JSON.parse(jsonLine);
  } catch (err) {
    return {
      ok: false,
      supported: false,
      platform: process.platform,
      arch: process.arch,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function queryWindowsUiaSnapshot() {
  return invokeWinBridge("list-windows", [], 8000);
}

export function createCompanionHostState() {
  return {
    epoch: 1,
    paused: false,
    pendingPairing: null, // { code, appName, userName, origin, expiresAtMs }
    session: null, // { token, appName, userName, origin, expiresAtMs }
    revokedTokens: new Set(),
    grants: {
      sourceVisibility: { granted: false, sourceId: null },
      highlighting: { granted: false, sourceId: null },
      microphone: { granted: false },
      destinationEdits: { granted: false, destinationId: null, documentId: null, scopeSummary: null },
    },
    lastConfirmedResult: null,
    dispatchedAfterStop: 0,
    adapterDispatches: 0,
  };
}

function resetGrants(st) {
  st.grants = {
    sourceVisibility: { granted: false, sourceId: null },
    highlighting: { granted: false, sourceId: null },
    microphone: { granted: false },
    destinationEdits: { granted: false, destinationId: null, documentId: null, scopeSummary: null },
  };
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 64 * 1024) {
        reject(new Error("Payload too large"));
      }
    });
    req.on("end", () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

export function startCompanionHostServer(port = DEFAULT_PORT) {
  const st = createCompanionHostState();

  const server = http.createServer(async (req, res) => {
    const origin = req.headers.origin || "";
    if (!isOriginAllowed(origin)) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "Origin not allowed" }));
      return;
    }

    const corsHeaders = {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": origin || "http://127.0.0.1",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    };

    if (req.method === "OPTIONS") {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    const url = new URL(req.url || "/", `http://127.0.0.1:${port}`);

    if (req.method === "GET" && url.pathname === "/health") {
      const mem = process.memoryUsage();
      res.writeHead(200, corsHeaders);
      res.end(
        JSON.stringify({
          ok: true,
          hostVersion: HOST_VERSION,
          platform: process.platform,
          arch: process.arch,
          osBuild: os.release(),
          totalRamGb: Math.round((os.totalmem() / 1024 / 1024 / 1024) * 10) / 10,
          rssMb: Math.round((mem.rss / 1024 / 1024) * 10) / 10,
          paired: Boolean(st.session && Date.now() < st.session.expiresAtMs),
          sessionExpiresAtMs: st.session?.expiresAtMs || null,
          epoch: st.epoch,
          lastConfirmedResult: st.lastConfirmedResult,
        }),
      );
      return;
    }

    if (req.method === "POST" && url.pathname === "/pair/request") {
      const body = await readJsonBody(req).catch(() => null);
      if (!body) {
        res.writeHead(400, corsHeaders);
        res.end(JSON.stringify({ ok: false, error: "Invalid JSON" }));
        return;
      }
      const code = String(crypto.randomInt(100000, 999999));
      st.pendingPairing = {
        code,
        appName: String(body.appName || "SSANJ Web"),
        userName: os.userInfo().username,
        origin,
        expiresAtMs: Date.now() + 2 * 60 * 1000,
      };
      console.log(
        `[SSANJ Companion Host] Pairing requested by "${st.pendingPairing.appName}" (user: ${st.pendingPairing.userName}). Approval code: ${code}`,
      );
      res.writeHead(200, corsHeaders);
      res.end(
        JSON.stringify({
          ok: true,
          userName: st.pendingPairing.userName,
          expiresInSec: 120,
          notice: "Approve using the 6-digit code shown in the local SSANJ Companion Host window.",
        }),
      );
      return;
    }

    if (req.method === "POST" && url.pathname === "/pair/approve") {
      const body = await readJsonBody(req).catch(() => null);
      if (
        !body ||
        !st.pendingPairing ||
        Date.now() > st.pendingPairing.expiresAtMs ||
        String(body.code || "") !== st.pendingPairing.code
      ) {
        res.writeHead(403, corsHeaders);
        res.end(JSON.stringify({ ok: false, error: "Invalid or expired pairing code" }));
        return;
      }
      const token = crypto.randomBytes(24).toString("hex");
      st.session = {
        token,
        appName: st.pendingPairing.appName,
        userName: st.pendingPairing.userName,
        origin: st.pendingPairing.origin,
        expiresAtMs: Date.now() + SESSION_TTL_MS,
      };
      st.pendingPairing = null;
      resetGrants(st);
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ok: true, token, expiresAtMs: st.session.expiresAtMs, epoch: st.epoch }));
      return;
    }

    // All remaining routes require an active paired session bearer token
    const auth = String(req.headers.authorization || "");
    const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (bearer && st.revokedTokens.has(bearer)) {
      res.writeHead(401, corsHeaders);
      res.end(JSON.stringify({ ok: false, status: "revoked_session", error: "Session was revoked" }));
      return;
    }
    if (!st.session || !safeTokenEqual(bearer, st.session.token) || Date.now() > st.session.expiresAtMs) {
      res.writeHead(401, corsHeaders);
      res.end(JSON.stringify({ ok: false, status: "unpaired_or_expired", error: "Session not paired or expired" }));
      return;
    }
    if (st.session.origin && origin && origin !== st.session.origin) {
      res.writeHead(403, corsHeaders);
      res.end(JSON.stringify({ ok: false, status: "origin_mismatch", error: "Session origin mismatch" }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/session/revoke") {
      if (st.session?.token) st.revokedTokens.add(st.session.token);
      st.session = null;
      st.epoch += 1;
      resetGrants(st);
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ok: true, revoked: true, epoch: st.epoch }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/grants/revoke") {
      const body = await readJsonBody(req).catch(() => ({}));
      const kind = String(body?.kind || "all");
      if (kind === "source" || kind === "all") st.grants.sourceVisibility = { granted: false, sourceId: null };
      if (kind === "highlighting" || kind === "all") st.grants.highlighting = { granted: false, sourceId: null };
      if (kind === "microphone" || kind === "all") st.grants.microphone = { granted: false };
      if (kind === "destination" || kind === "all") {
        st.grants.destinationEdits = { granted: false, destinationId: null, documentId: null, scopeSummary: null };
      }
      st.epoch += 1;
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ok: true, revokedKind: kind, epoch: st.epoch, grants: st.grants }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/stop") {
      const t0 = performance.now();
      st.epoch += 1;
      st.paused = false;
      resetGrants(st);
      const ackMs = Math.round((performance.now() - t0) * 100) / 100;
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ok: true, epoch: st.epoch, grantsExpired: true, stopAckMs: ackMs }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/windows") {
      const snap = queryWindowsUiaSnapshot();
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ok: true, epoch: st.epoch, ...snap }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/overlay/show") {
      const body = await readJsonBody(req).catch(() => null);
      if (!body || !st.grants.highlighting.granted) {
        res.writeHead(403, corsHeaders);
        res.end(JSON.stringify({ ok: false, error: "Highlighting grant required" }));
        return;
      }
      const ov = invokeWinBridge("overlay-show", [
        "-X", String(Math.round(Number(body.x || 100))),
        "-Y", String(Math.round(Number(body.y || 100))),
        "-Width", String(Math.round(Number(body.width || 240))),
        "-Height", String(Math.round(Number(body.height || 80))),
        "-Label", String(body.label || "#1 Target").slice(0, 40),
        "-DurationMs", String(Math.min(5000, Math.max(150, Number(body.durationMs || 800)))),
      ]);
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ...ov, epoch: st.epoch }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/hotkey/check") {
      const hk = invokeWinBridge("hotkey-check", [], 6000);
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ...hk, epoch: st.epoch }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/grants") {
      const body = await readJsonBody(req).catch(() => null);
      if (!body) {
        res.writeHead(400, corsHeaders);
        res.end(JSON.stringify({ ok: false, error: "Invalid JSON" }));
        return;
      }
      if (body.sourceId) {
        st.grants.sourceVisibility = { granted: true, sourceId: String(body.sourceId) };
      }
      if (body.highlightSourceId) {
        st.grants.highlighting = { granted: true, sourceId: String(body.highlightSourceId) };
      }
      if (body.microphone === true) {
        st.grants.microphone = { granted: true };
      }
      if (body.destinationId && body.documentId) {
        st.grants.destinationEdits = {
          granted: true,
          destinationId: String(body.destinationId),
          documentId: String(body.documentId),
          scopeSummary: String(body.scopeSummary || "Approved single-document draft"),
        };
      }
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ok: true, epoch: st.epoch, grants: st.grants }));
      return;
    }

    if (req.method === "POST" && url.pathname === "/action") {
      const action = await readJsonBody(req).catch(() => null);
      if (!action || !ALLOWED_OPERATIONS.has(action.operation)) {
        res.writeHead(400, corsHeaders);
        res.end(JSON.stringify({ ok: false, error: "Unsupported or non-typed operation" }));
        return;
      }
      if (Number(action.epoch) !== st.epoch) {
        res.writeHead(409, corsHeaders);
        res.end(JSON.stringify({ ok: false, status: "blocked_epoch", error: "Action epoch is stale" }));
        return;
      }
      if (
        action.control?.role === "password" ||
        action.control?.type === "password" ||
        action.control?.protected === true ||
        FORBIDDEN_PATTERNS.test(String(action.step || "")) ||
        FORBIDDEN_PATTERNS.test(String(action.control?.name || ""))
      ) {
        res.writeHead(403, corsHeaders);
        res.end(JSON.stringify({ ok: false, status: "blocked_forbidden_action", error: "Forbidden side effect or protected field" }));
        return;
      }
      if (action.operation === "observe" && !st.grants.sourceVisibility.granted) {
        res.writeHead(403, corsHeaders);
        res.end(JSON.stringify({ ok: false, status: "blocked_source_permission", error: "Source visibility grant required" }));
        return;
      }
      if (action.operation === "highlight" && !st.grants.highlighting.granted) {
        res.writeHead(403, corsHeaders);
        res.end(JSON.stringify({ ok: false, status: "blocked_highlight_permission", error: "Highlighting grant required" }));
        return;
      }
      if (action.operation === "setDraftText" || action.operation === "invokeControl") {
        if (
          !st.grants.destinationEdits.granted ||
          st.grants.destinationEdits.destinationId !== action.destination ||
          st.grants.destinationEdits.documentId !== action.document
        ) {
          res.writeHead(403, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "blocked_permission", error: "Destination edit grant required" }));
          return;
        }
      }
      st.adapterDispatches += 1;
      st.lastConfirmedResult = `${action.operation}:${action.step}@E${st.epoch}`;
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ok: true, status: "accepted", epoch: st.epoch, lastConfirmedResult: st.lastConfirmedResult }));
      return;
    }

    res.writeHead(404, corsHeaders);
    res.end(JSON.stringify({ ok: false, error: "Not found" }));
  });

  server.listen(port, "127.0.0.1", () => {
    console.log(`[SSANJ Companion Host v${HOST_VERSION}] Listening on http://127.0.0.1:${port} (${process.platform}/${process.arch})`);
  });
  return { server, state: st };
}

async function runSelfTest() {
  const tStart = performance.now();
  const port = 4219;
  const { server, state } = startCompanionHostServer(port);
  try {
    const base = `http://127.0.0.1:${port}`;
    const health = await fetch(`${base}/health`).then((r) => r.json());
    const badOrigin = await fetch(`${base}/health`, { headers: { Origin: "https://evil.example" } });
    const unauthAction = await fetch(`${base}/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ operation: "observe", epoch: 1 }),
    });

    await fetch(`${base}/pair/request`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ appName: "SSANJ ARM64 Self-Test" }),
    });
    const pairCode = state.pendingPairing.code;
    const approved = await fetch(`${base}/pair/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: pairCode }),
    }).then((r) => r.json());

    const uiaT0 = performance.now();
    const winRes = await fetch(`${base}/windows`, {
      headers: { Authorization: `Bearer ${approved.token}` },
    }).then((r) => r.json());
    const uiaMs = Math.round(performance.now() - uiaT0);
    const nativeCrossProc = process.platform === "win32" ? invokeWinBridge("self-test-uia", [], 18000) : { ok: false, skipped: true };

    const noGrantWrite = await fetch(`${base}/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${approved.token}` },
      body: JSON.stringify({
        epoch: approved.epoch,
        step: "draft-title",
        destination: "notes-1",
        document: "doc-1",
        control: { role: "edit", name: "Title" },
        operation: "setDraftText",
        value: "Should be blocked",
      }),
    });

    const stopRes = await fetch(`${base}/stop`, {
      method: "POST",
      headers: { Authorization: `Bearer ${approved.token}` },
    }).then((r) => r.json());

    const staleAfterStop = await fetch(`${base}/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${approved.token}` },
      body: JSON.stringify({ epoch: approved.epoch, operation: "observe", step: "late" }),
    });

    const report = {
      ok:
        health.ok &&
        badOrigin.status === 403 &&
        unauthAction.status === 401 &&
        approved.ok &&
        noGrantWrite.status === 403 &&
        stopRes.ok &&
        staleAfterStop.status === 409,
      hardware: {
        platform: process.platform,
        arch: process.arch,
        osBuild: health.osBuild,
        totalRamGb: health.totalRamGb,
        idleRssMb: health.rssMb,
        hostVersion: health.hostVersion,
      },
      checks: {
        badOriginRejected403: badOrigin.status === 403,
        unauthRejected401: unauthAction.status === 401,
        explicitPairingSucceeded: Boolean(approved.ok),
        noGrantWriteRejected403: noGrantWrite.status === 403,
        stopAckMs: stopRes.stopAckMs,
        staleEpochRejected409: staleAfterStop.status === 409,
        uiaSupported: Boolean(winRes.supported),
        uiaWindowCount: Array.isArray(winRes.windows) ? winRes.windows.length : 0,
        uiaDisplayCount: Array.isArray(winRes.displays) ? winRes.displays.length : 0,
        uiaQueryMs: uiaMs,
        nativeCrossProc,
        totalSelfTestMs: Math.round(performance.now() - tStart),
      },
    };
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = report.ok ? 0 : 1;
  } finally {
    server.close();
  }
}

const args = process.argv.slice(2);
if (args.includes("--self-test")) {
  void runSelfTest();
} else if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("ssanj-companion-host.mjs")) {
  const portArg = args.find((a) => a.startsWith("--port="));
  const port = portArg ? parseInt(portArg.slice(7), 10) || DEFAULT_PORT : DEFAULT_PORT;
  startCompanionHostServer(port);
}
