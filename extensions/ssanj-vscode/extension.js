// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Code VS Code Extension v3.0.0 (ACP JSON-RPC 2.0 + Inline Hunk Diffs + Studio Sidebar + Swarm + MCP)
// Zero external npm dependencies — works across every VS Code / Cursor / Antigravity Electron build.

"use strict";

const crypto = require("node:crypto");
const http = require("node:http");
const path = require("node:path");
const { InlineHunkDiffManager, parseUnifiedDiff, applySingleHunk, rejectSingleHunk } = require("./diffManager");
const { SsanjSidebarProvider } = require("./sidebarProvider");

const WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/**
 * Pure-Node RFC 6455 localhost WebSocket client speaking HMAC-SHA256 + ACP JSON-RPC 2.0.
 */
class LocalAcpClient {
  constructor(port, token, logger) {
    this.port = Number(port) || 4199;
    this.token = String(token || "").trim();
    this.logger = logger;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.authenticated = false;
    this.nextRpcId = 1;
    this.pending = new Map();
    this.onAuthReady = null;
    this.onAuthReject = null;
  }

  connect() {
    return new Promise((resolve, reject) => {
      const wsKey = crypto.randomBytes(16).toString("base64");
      const expectedAccept = crypto.createHash("sha1").update(wsKey + WS_MAGIC).digest("base64");

      const req = http.request({
        host: "127.0.0.1",
        port: this.port,
        path: "/",
        method: "GET",
        headers: {
          Host: `127.0.0.1:${this.port}`,
          Origin: `http://127.0.0.1:${this.port}`,
          Upgrade: "websocket",
          Connection: "Upgrade",
          "Sec-WebSocket-Key": wsKey,
          "Sec-WebSocket-Version": "13",
        },
      });

      const timeout = setTimeout(() => {
        try { req.destroy(); } catch {}
        reject(new Error(`Timed out connecting to SSANJ daemon on 127.0.0.1:${this.port}`));
      }, 6000);

      this.onAuthReady = (payload) => { clearTimeout(timeout); resolve(payload); };
      this.onAuthReject = (err) => { clearTimeout(timeout); reject(err); };

      req.on("upgrade", (res, socket, head) => {
        if (String(res.headers["sec-websocket-accept"] || "") !== expectedAccept) {
          socket.destroy();
          this.onAuthReject(new Error("Invalid WebSocket handshake from SSANJ daemon."));
          return;
        }
        this.socket = socket;
        if (head && head.length) this.buffer = Buffer.concat([this.buffer, head]);
        socket.on("data", (chunk) => this._onData(chunk));
        socket.on("close", () => this._onClose());
        socket.on("error", (err) => {
          this.logger?.appendLine(`[SSANJ ACP] Socket error: ${err.message}`);
          if (!this.authenticated && this.onAuthReject) this.onAuthReject(err);
        });
        this._drainFrames();
      });

      req.on("response", (res) => {
        clearTimeout(timeout);
        reject(new Error(`SSANJ daemon rejected upgrade with HTTP ${res.statusCode}`));
      });
      req.on("error", (err) => { clearTimeout(timeout); reject(err); });
      req.end();
    });
  }

  _sendFrame(payloadStr, opcode = 0x1) {
    if (!this.socket || this.socket.destroyed) throw new Error("SSANJ ACP socket is not connected.");
    const payload = Buffer.from(payloadStr, "utf8");
    const mask = crypto.randomBytes(4);
    let header;
    if (payload.length < 126) {
      header = Buffer.alloc(6);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | payload.length;
      mask.copy(header, 2);
    } else if (payload.length < 65536) {
      header = Buffer.alloc(8);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(payload.length, 2);
      mask.copy(header, 4);
    } else {
      header = Buffer.alloc(14);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(payload.length), 2);
      mask.copy(header, 10);
    }
    const masked = Buffer.alloc(payload.length);
    for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i % 4];
    this.socket.write(Buffer.concat([header, masked]));
  }

  _sendJson(obj) { this._sendFrame(JSON.stringify(obj), 0x1); }
  _onData(chunk) { this.buffer = Buffer.concat([this.buffer, chunk]); this._drainFrames(); }

  _drainFrames() {
    while (this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const opcode = b0 & 0x0f;
      const isMasked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (this.buffer.length < offset + 2) return;
        len = this.buffer.readUInt16BE(offset);
        offset += 2;
      } else if (len === 127) {
        if (this.buffer.length < offset + 8) return;
        len = Number(this.buffer.readBigUInt64BE(offset));
        offset += 8;
      }
      if (isMasked) offset += 4;
      if (this.buffer.length < offset + len) return;

      let payload = this.buffer.subarray(offset, offset + len);
      if (isMasked) {
        const mask = this.buffer.subarray(offset - 4, offset);
        const unmasked = Buffer.alloc(len);
        for (let i = 0; i < len; i++) unmasked[i] = payload[i] ^ mask[i % 4];
        payload = unmasked;
      }
      this.buffer = this.buffer.subarray(offset + len);
      if (opcode === 0x8) { this.dispose(); return; }
      if (opcode === 0x9) { this._sendFrame(payload.toString("utf8"), 0xA); continue; }
      if (opcode === 0x1) this._handleMessage(payload.toString("utf8"));
    }
  }

  _handleMessage(raw) {
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }
    if (msg.type === "auth_challenge" && typeof msg.nonce === "string") {
      const hmac = crypto.createHmac("sha256", this.token).update(msg.nonce).digest("hex");
      this._sendJson({ type: "auth", nonce: msg.nonce, hmac });
      return;
    }
    if (msg.type === "auth_ok") {
      this.authenticated = true;
      if (this.onAuthReady) { const cb = this.onAuthReady; this.onAuthReady = null; this.onAuthReject = null; cb(msg); }
      return;
    }
    if (msg.type === "auth_error") {
      const err = new Error(msg.error || msg.code || "HMAC authentication failed.");
      if (this.onAuthReject) { const cb = this.onAuthReject; this.onAuthReady = null; this.onAuthReject = null; cb(err); }
      return;
    }
    if (msg.jsonrpc === "2.0" && msg.id != null && this.pending.has(msg.id)) {
      const entry = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) entry.reject(new Error(msg.error.message || `ACP error ${msg.error.code}`));
      else entry.resolve(msg.result);
    }
  }

  callAcp(method, params = {}, timeoutMs = 25000) {
    if (!this.authenticated) return Promise.reject(new Error("SSANJ ACP daemon is not connected."));
    const id = this.nextRpcId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`ACP call '${method}' timed out after ${Math.round(timeoutMs / 1000)}s.`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (val) => { clearTimeout(timer); resolve(val); },
        reject: (err) => { clearTimeout(timer); reject(err); },
      });
      this._sendJson({ jsonrpc: "2.0", id, method, params });
    });
  }

  _onClose() {
    this.authenticated = false;
    for (const [, entry] of this.pending.entries()) entry.reject(new Error("SSANJ ACP connection closed."));
    this.pending.clear();
  }

  dispose() {
    try { if (this.socket && !this.socket.destroyed) { this.socket.end(); this.socket.destroy(); } } catch {}
    this._onClose();
  }
}

/**
 * VS Code extension entrypoint.
 * @param {import('vscode').ExtensionContext} context
 */

function requireTrustedWorkspace(vscodeApi, actionName) {
  if (vscodeApi && vscodeApi.workspace && vscodeApi.workspace.isTrusted === false) {
    const msg = `SSANJ Code blocked "${actionName}" in Restricted Mode. Trust this workspace to enable daemon, terminal, or write operations.`;
    if (vscodeApi.window && typeof vscodeApi.window.showWarningMessage === "function") {
      vscodeApi.window.showWarningMessage(msg);
    }
    throw new Error(msg);
  }
}

async function resolveDaemonToken(vscodeApi, context, silent) {
  let token = "";
  let secretStoreAvailable = false;
  if (context && context.secrets && typeof context.secrets.get === "function") {
    try {
      token = String((await context.secrets.get("ssanj.daemonToken")) || "").trim();
      secretStoreAvailable = true;
    } catch {
      secretStoreAvailable = false;
    }
  }
  if (!token) {
    token = String(process.env.SSANJ_DAEMON_TOKEN || "").trim();
  }
  if (!token) {
    if (silent) return "";
    const entered = await vscodeApi.window.showInputBox({
      prompt: secretStoreAvailable
        ? "Enter SSANJ Code Daemon Token (stored in VS Code SecretStorage, never in workspace settings)"
        : "Enter SSANJ Code Daemon Token (session-only; OS SecretStorage unavailable — will not be persisted)",
      password: true,
      ignoreFocusOut: true,
    });
    if (!entered) throw new Error("Daemon token is required to establish HMAC-SHA256 ACP session.");
    token = entered.trim();
    if (secretStoreAvailable && typeof context.secrets.store === "function") {
      try {
        await context.secrets.store("ssanj.daemonToken", token);
      } catch {
        // Keep session-only in memory if secret store write fails; never write plaintext settings.
      }
    }
  }
  return token;
}

function activate(context) {
  const vscode = require("vscode");
  const output = vscode.window.createOutputChannel("SSANJ Code Studio");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 95);
  statusBar.text = "$(shield) SSANJ Code v3";
  statusBar.tooltip = "SSANJ Code 5-Plane Studio — Click to connect ACP daemon";
  statusBar.command = "ssanj.connectDaemon";
  statusBar.show();

  let client = null;
  let lastTxId = "";
  let sidebarProvider = null;

  async function ensureConnected(silent = false) {
    requireTrustedWorkspace(vscode, "connect to local ACP daemon");
    if (client && client.authenticated) return client;
    const cfg = vscode.workspace.getConfiguration("ssanj");
    const port = Number(cfg.get("daemonPort") || 4199);
    const token = await resolveDaemonToken(vscode, context, silent);
    if (!token) return null;
    if (client) client.dispose();
    client = new LocalAcpClient(port, token, output);
    await client.connect();
    const init = await client.callAcp("acp/initialize", {});
    statusBar.text = `$(shield) SSANJ v3 :${port}`;
    statusBar.tooltip = `Connected to ${init.server} v${init.protocolVersion} (${init.workspaceRoot})`;
    output.appendLine(`[SSANJ ACP] Connected to ${init.server} v${init.protocolVersion} (${init.workspaceRoot})`);
    return client;
  }

  const diffManager = new InlineHunkDiffManager(vscode, ensureConnected, () => {
    void sidebarProvider?.refreshState();
  });

  sidebarProvider = new SsanjSidebarProvider(vscode, {
    ensureConnected,
    diffManager,
    output,
  });

  context.subscriptions.push(
    output,
    statusBar,
    diffManager,
    vscode.workspace.registerTextDocumentContentProvider("ssanj-base", diffManager),
    vscode.workspace.registerTextDocumentContentProvider("ssanj-shadow", diffManager),
    vscode.languages.registerCodeLensProvider({ scheme: "ssanj-shadow" }, diffManager),
    vscode.window.registerWebviewViewProvider("ssanj.studioView", sidebarProvider),
    vscode.window.onDidChangeActiveTextEditor((ed) => diffManager.applyDecorationsToEditor(ed)),

    vscode.commands.registerCommand("ssanj.openTui", () => {
      try {
        requireTrustedWorkspace(vscode, "launch terminal studio");
      } catch {
        return;
      }
      const term = vscode.window.createTerminal({ name: "SSANJ Code v3.0 Studio" });
      term.show(true);
      term.sendText("ssanj");
    }),

    vscode.commands.registerCommand("ssanj.connectDaemon", async () => {
      try {
        const c = await ensureConnected(false);
        const prof = await c.callAcp("acp/repo.profile", { force: false });
        const stackSummary = [...(prof.languages || []), ...(prof.frameworks || [])].slice(0, 4).join(", ") || "repo";
        await sidebarProvider.refreshState();
        vscode.window.showInformationMessage(
          `SSANJ Code v3.0 connected: ${stackSummary} (${prof.egressAllowlist?.length || 0} egress hosts)`
        );
      } catch (err) {
        statusBar.text = "$(warning) SSANJ Offline";
        vscode.window.showErrorMessage(`SSANJ ACP Connect failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.reviewInlineDiff", async (txIdArg, relPathArg) => {
      try {
        const c = await ensureConnected(false);
        let txId = txIdArg || lastTxId;
        if (!txId) {
          const list = await c.callAcp("acp/tx.list", {});
          const active = (list.transactions || []).filter((t) => t.status === "ACTIVE");
          if (active.length === 0) {
            vscode.window.showInformationMessage("No active SSANJ shadow transactions to review.");
            return;
          }
          txId = active[0].txId;
        }
        lastTxId = txId;
        let relPath = relPathArg;
        if (!relPath) {
          const d = await c.callAcp("acp/tx.diff", { txId });
          const files = (d.changedFiles || []).map((f) => f.path);
          if (files.length === 0) {
            vscode.window.showInformationMessage(`Shadow transaction ${txId} has no staged file edits yet.`);
            return;
          }
          relPath = files.length === 1 ? files[0] : await vscode.window.showQuickPick(files, { placeHolder: "Select file to review inline hunks" });
          if (!relPath) return;
        }
        await diffManager.openInlineDiff(txId, relPath);
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ Inline Diff failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.acceptHunk", (txId, relPath, idx) => { requireTrustedWorkspace(vscode, "accept hunk"); return diffManager.acceptHunk(txId, relPath, idx); }),
    vscode.commands.registerCommand("ssanj.rejectHunk", (txId, relPath, idx) => diffManager.rejectHunk(txId, relPath, idx)),
    vscode.commands.registerCommand("ssanj.acceptAllHunks", (txId, relPath) => { requireTrustedWorkspace(vscode, "accept all hunks"); return diffManager.acceptAllHunks(txId, relPath); }),
    vscode.commands.registerCommand("ssanj.rejectAllHunks", (txId, relPath) => diffManager.rejectAllHunks(txId, relPath)),

    vscode.commands.registerCommand("ssanj.runSwarm", async () => {
      try {
        const goal = await vscode.window.showInputBox({
          prompt: "SSANJ Parallel Swarm Goal (use '|' to split custom parallel lanes)",
          placeHolder: "Audit auth | Add unit tests | Update API types",
        });
        if (!goal) return;
        const c = await ensureConnected(false);
        const run = await c.callAcp("acp/swarm.run", { goal, maxConcurrency: 3 }, 60000);
        await sidebarProvider.refreshState();
        vscode.window.showInformationMessage(
          `SSANJ Swarm ${run.swarmId} ${run.status}: ${run.lanes.length} lanes, ${run.conflicts.length} conflict(s)`
        );
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ Swarm failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.manageMcp", async () => {
      try {
        const c = await ensureConnected(false);
        const presetsRes = await c.callAcp("acp/mcp.presets", {});
        const items = (presetsRes.presets || []).map((p) => ({
          label: `${p.installed ? "$(check) " : "$(plug) "}${p.name}`,
          description: `[${p.transport}] ${p.description}`,
          preset: p.name,
        }));
        const picked = await vscode.window.showQuickPick(items, { placeHolder: "Install or configure an MCP Server preset" });
        if (!picked) return;
        const res = await c.callAcp("acp/mcp.install", { preset: picked.preset });
        await sidebarProvider.refreshState();
        vscode.window.showInformationMessage(`SSANJ MCP installed '${res.name}' → ${res.configPath}`);
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ MCP failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.semanticSearch", async () => {
      try {
        const q = await vscode.window.showInputBox({
          prompt: "SSANJ Semantic Symbol & Call-Graph Search (sub-50ms)",
          placeHolder: "e.g. verifyQuota, formatBytes, txBegin...",
        });
        if (!q) return;
        const c = await ensureConnected(false);
        const res = await c.callAcp("acp/index.search", { query: q, limit: 15 });
        const items = (res.results || []).map((r) => ({
          label: `$(symbol-method) ${r.name}`,
          description: `${r.file}:${r.line} [${r.kind}] · ${r.callersCount} callers`,
          detail: r.signature,
          file: r.file,
          line: r.line,
        }));
        if (items.length === 0) {
          vscode.window.showInformationMessage(`SSANJ Index: No symbols matched '${q}' (${res.durationMs}ms).`);
          return;
        }
        const picked = await vscode.window.showQuickPick(items, { placeHolder: `${items.length} matches in ${res.durationMs}ms` });
        if (!picked) return;
        const wsFolder = vscode.workspace.workspaceFolders?.[0];
        if (wsFolder) {
          const doc = await vscode.workspace.openTextDocument(vscode.Uri.joinPath(wsFolder.uri, picked.file));
          const ed = await vscode.window.showTextDocument(doc);
          const pos = new vscode.Position(Math.max(0, picked.line - 1), 0);
          ed.selection = new vscode.Selection(pos, pos);
          ed.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
        }
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ Semantic Search failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.initHooks", async () => {
      try {
        const c = await ensureConnected(false);
        const res = await c.callAcp("acp/hooks.init", { scope: "project" });
        vscode.window.showInformationMessage(`SSANJ Hooks initialized (${res.summary?.ruleCount || 0} rules): ${res.path}`);
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ Hooks init failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.profileRepo", async () => {
      try {
        const c = await ensureConnected(false);
        const profile = await c.callAcp("acp/repo.profile", { force: true });
        output.clear();
        output.appendLine(JSON.stringify(profile, null, 2));
        output.show(true);
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ Profile failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.lspDiagnostics", async () => {
      try {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
          vscode.window.showWarningMessage("Open a file in the editor to run SSANJ Embedded LSP diagnostics.");
          return;
        }
        const c = await ensureConnected(false);
        const workspaceFolder = vscode.workspace.getWorkspaceFolder(editor.document.uri);
        const relPath = workspaceFolder
          ? path.relative(workspaceFolder.uri.fsPath, editor.document.uri.fsPath).replace(/\\/g, "/")
          : editor.document.uri.fsPath;
        const result = await c.callAcp("acp/lsp.diagnostics", {
          path: relPath,
          ...(lastTxId ? { txId: lastTxId } : {}),
        });
        output.clear();
        output.appendLine(`[SSANJ LSP] Diagnostics for ${relPath}`);
        output.appendLine(JSON.stringify(result, null, 2));
        output.show(true);
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ LSP Diagnostics failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.txDiff", async () => {
      await vscode.commands.executeCommand("ssanj.reviewInlineDiff");
    }),

    vscode.commands.registerCommand("ssanj.txRollback", async () => {
      try {
        const c = await ensureConnected(false);
        const txId = await vscode.window.showInputBox({
          prompt: "Shadow Transaction ID to roll back",
          value: lastTxId,
        });
        if (!txId) return;
        const res = await c.callAcp("acp/tx.rollback", { txId: txId.trim() });
        await sidebarProvider.refreshState();
        vscode.window.showInformationMessage(`SSANJ shadow tx rolled back: ${res.txId || txId}`);
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ tx.rollback failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("ssanj.verifyAudit", async () => {
      try {
        const c = await ensureConnected(false);
        const audit = await c.callAcp("acp/audit.verify", { limit: 200 });
        output.clear();
        output.appendLine(JSON.stringify(audit, null, 2));
        output.show(true);
        vscode.window.showInformationMessage(
          audit.valid
            ? `SSANJ Audit Chain Verified (${audit.entries?.length || 0} hash-chained records intact)`
            : `SSANJ Audit Chain WARNING: ${audit.error || "integrity mismatch"}`
        );
      } catch (err) {
        vscode.window.showErrorMessage(`SSANJ audit.verify failed: ${err.message}`);
      }
    }),

    { dispose: () => { if (client) client.dispose(); } }
  );
}

function deactivate() {}

module.exports = {
  LocalAcpClient,
  InlineHunkDiffManager,
  parseUnifiedDiff,
  applySingleHunk,
  rejectSingleHunk,
  requireTrustedWorkspace,
  resolveDaemonToken,
  activate,
  deactivate,
};
