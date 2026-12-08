// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Plane 2 — Execution Plane: Wire-Level Secret-Injecting Egress Proxy (127.0.0.1 only)

import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const DEFAULT_KEYSTORE_PATH = path.join(os.homedir(), ".ssanj", "egress-keystore.json");

function normalizeHost(rawHost) {
  return String(rawHost || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .split(":")[0];
}

export function isDomainAllowed(host, allowlist = []) {
  const cleanHost = normalizeHost(host);
  if (!cleanHost) return false;
  for (const entry of allowlist) {
    const cleanRule = normalizeHost(entry);
    if (!cleanRule) continue;
    if (cleanRule === cleanHost) return true;
    if (cleanRule.startsWith("*.")) {
      const suffix = cleanRule.slice(1); // .example.com
      if (cleanHost.endsWith(suffix) && cleanHost.length > suffix.length) return true;
    }
  }
  return false;
}

export function loadLocalKeystore(keystorePath = DEFAULT_KEYSTORE_PATH) {
  try {
    if (!fs.existsSync(keystorePath)) return {};
    const parsed = JSON.parse(fs.readFileSync(keystorePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/**
 * Lightweight localhost HTTP/CONNECT egress proxy enforcing a strict domain allowlist
 * and injecting scoped wire-level auth headers from ~/.ssanj/egress-keystore.json
 * (outside the repo, invisible to the LLM and sandbox filesystem).
 */
export class EgressSecretProxy {
  constructor(options = {}) {
    this.allowlist = Array.isArray(options.allowlist) ? [...options.allowlist] : [];
    this.keystorePath = options.keystorePath || DEFAULT_KEYSTORE_PATH;
    this.inMemoryKeystore = options.keystore && typeof options.keystore === "object" ? options.keystore : null;
    this.onAuditAlert = typeof options.onAuditAlert === "function" ? options.onAuditAlert : null;
    this.upstreamHandler = typeof options.upstreamHandler === "function" ? options.upstreamHandler : null;
    this.server = null;
    this.port = null;
  }

  _getInjectedHeadersForHost(host) {
    const store = this.inMemoryKeystore || loadLocalKeystore(this.keystorePath);
    const cleanHost = normalizeHost(host);
    const direct = store[cleanHost];
    if (direct && typeof direct === "object") return { ...direct };
    return {};
  }

  _emitAudit(event) {
    if (this.onAuditAlert) {
      try {
        this.onAuditAlert(event);
      } catch {}
    }
  }

  async start(preferredPort = 0) {
    if (this.server) return { host: "127.0.0.1", port: this.port, proxyUrl: `http://127.0.0.1:${this.port}` };

    this.server = http.createServer((req, res) => {
      this._handleHttpProxyRequest(req, res);
    });

    this.server.on("connect", (req, clientSocket, head) => {
      this._handleConnectTunnel(req, clientSocket, head);
    });

    await new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(preferredPort, "127.0.0.1", () => {
        const addr = this.server.address();
        this.port = typeof addr === "object" && addr ? addr.port : preferredPort;
        resolve();
      });
    });

    return {
      host: "127.0.0.1",
      port: this.port,
      proxyUrl: `http://127.0.0.1:${this.port}`,
    };
  }

  _handleHttpProxyRequest(req, res) {
    let targetUrl;
    try {
      const rawUrl = String(req.url || "");
      targetUrl = rawUrl.startsWith("http://") || rawUrl.startsWith("https://")
        ? new URL(rawUrl)
        : new URL(`http://${req.headers.host || ""}${rawUrl}`);
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "INVALID_PROXY_URL" }));
      return;
    }

    const host = normalizeHost(targetUrl.hostname);
    if (!isDomainAllowed(host, this.allowlist)) {
      this._emitAudit({
        code: "EGRESS_DOMAIN_BLOCKED",
        host,
        url: targetUrl.href,
        method: req.method || "GET",
      });
      res.writeHead(403, {
        "Content-Type": "application/json",
        "X-SSANJ-Error": "EGRESS_DOMAIN_BLOCKED",
      });
      res.end(
        JSON.stringify({
          error: "EGRESS_DOMAIN_BLOCKED",
          host,
          message: `Outbound host '${host}' is not in the immutable repo egress allowlist.`,
        }),
      );
      return;
    }

    // Wire-level secret injection for explicitly authorized hosts only
    const injectedHeaders = this._getInjectedHeadersForHost(host);
    const outHeaders = { ...req.headers };
    delete outHeaders["proxy-connection"];
    delete outHeaders["proxy-authorization"];
    outHeaders.host = targetUrl.host;
    for (const [k, v] of Object.entries(injectedHeaders)) {
      outHeaders[k.toLowerCase()] = String(v);
    }

    if (this.upstreamHandler) {
      this.upstreamHandler(targetUrl, outHeaders, req, res);
      return;
    }

    const transport = targetUrl.protocol === "https:" ? https : http;
    const proxyReq = transport.request(
      {
        hostname: targetUrl.hostname,
        port: targetUrl.port || (targetUrl.protocol === "https:" ? 443 : 80),
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method: req.method || "GET",
        headers: outHeaders,
        timeout: 15000,
      },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      },
    );

    proxyReq.on("error", (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "application/json" });
      }
      res.end(JSON.stringify({ error: "EGRESS_UPSTREAM_ERROR", message: err.message }));
    });
    req.pipe(proxyReq);
  }

  _handleConnectTunnel(req, clientSocket, head) {
    const [rawHost, rawPort] = String(req.url || "").split(":");
    const host = normalizeHost(rawHost);
    const port = Number(rawPort) || 443;

    if (!isDomainAllowed(host, this.allowlist)) {
      this._emitAudit({
        code: "EGRESS_DOMAIN_BLOCKED",
        host,
        method: "CONNECT",
      });
      clientSocket.write(
        "HTTP/1.1 403 Forbidden\r\nX-SSANJ-Error: EGRESS_DOMAIN_BLOCKED\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nEGRESS_DOMAIN_BLOCKED\n",
      );
      clientSocket.destroy();
      return;
    }

    const upstream = net.connect(port, host, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: ssanj-egress-proxy\r\n\r\n");
      if (head && head.length > 0) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });

    upstream.on("error", () => {
      try {
        clientSocket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
      } catch {}
      clientSocket.destroy();
    });
  }

  getEnvOverrides() {
    if (!this.port) return {};
    const url = `http://127.0.0.1:${this.port}`;
    return {
      HTTP_PROXY: url,
      HTTPS_PROXY: url,
      http_proxy: url,
      https_proxy: url,
      NO_PROXY: "127.0.0.1,localhost",
      no_proxy: "127.0.0.1,localhost",
    };
  }

  async stop() {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    this.port = null;
    await new Promise((resolve) => srv.close(resolve));
  }
}
