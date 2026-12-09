// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Interactive Activity Bar Studio Sidebar Webview for SSANJ Code v3.0
// Provides Swarm launcher, Inline Hunk Diff review, Checkpoint Rewind UI, and 1-Click MCP Marketplace.

"use strict";

const crypto = require("node:crypto");

class SsanjSidebarProvider {
  constructor(vscode, deps) {
    this.vscode = vscode;
    this.ensureConnected = deps.ensureConnected;
    this.diffManager = deps.diffManager;
    this.output = deps.output;
    this._view = null;
  }

  resolveWebviewView(webviewView) {
    this._view = webviewView;
    webviewView.webview.options = { enableScripts: true };
    webviewView.webview.html = this._getHtml(webviewView.webview);

    webviewView.webview.onDidReceiveMessage(async (msg) => {
      try {
        switch (msg.type) {
          case "refresh":
            await this.refreshState();
            break;
          case "openTui":
            await this.vscode.commands.executeCommand("ssanj.openTui");
            break;
          case "runSwarm": {
            const c = await this.ensureConnected();
            this._post({ type: "status", text: "Running parallel subagent swarm..." });
            const run = await c.callAcp("acp/swarm.run", { goal: String(msg.goal || ""), maxConcurrency: 3 });
            this._post({ type: "swarmResult", run });
            await this.refreshState();
            break;
          }
          case "openDiff":
            await this.diffManager.openInlineDiff(String(msg.txId), String(msg.path));
            break;
          case "txCommit": {
            const c = await this.ensureConnected();
            await c.callAcp("acp/tx.commit", { txId: String(msg.txId), mode: "apply_to_working_tree", approvedBy: "vscode-user" });
            this.vscode.window.showInformationMessage(`SSANJ: Committed ${msg.txId}`);
            await this.refreshState();
            break;
          }
          case "txRollback": {
            const c = await this.ensureConnected();
            await c.callAcp("acp/tx.rollback", { txId: String(msg.txId), reason: "vscode_sidebar_rollback" });
            this.vscode.window.showInformationMessage(`SSANJ: Rolled back ${msg.txId}`);
            await this.refreshState();
            break;
          }
          case "txRewind": {
            const c = await this.ensureConnected();
            await c.callAcp("acp/tx.rewind", { txId: String(msg.txId), toStep: Number(msg.step) || 0 });
            this.vscode.window.showInformationMessage(`SSANJ: Rewound ${msg.txId} to step ${msg.step}`);
            await this.refreshState();
            break;
          }
          case "mcpInstall": {
            const c = await this.ensureConnected();
            const res = await c.callAcp("acp/mcp.install", { preset: String(msg.preset || "") });
            this.vscode.window.showInformationMessage(`SSANJ MCP installed: ${res.name}`);
            await this.refreshState();
            break;
          }
          case "mcpToggle": {
            const c = await this.ensureConnected();
            await c.callAcp("acp/mcp.toggle", { name: String(msg.name), disabled: Boolean(msg.disabled) });
            await this.refreshState();
            break;
          }
          case "mcpConnect": {
            const c = await this.ensureConnected();
            const res = await c.callAcp("acp/mcp.connect", { name: String(msg.name) });
            this.vscode.window.showInformationMessage(`SSANJ MCP '${res.name}' connected (${res.tools?.length || 0} tools)`);
            await this.refreshState();
            break;
          }
          case "verifyAudit":
            await this.vscode.commands.executeCommand("ssanj.verifyAudit");
            break;
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        this._post({ type: "error", message });
      }
    });

    void this.refreshState();
  }

  _post(payload) {
    if (this._view) {
      this._view.webview.postMessage(payload);
    }
  }

  async refreshState() {
    if (!this._view) return;
    try {
      const c = await this.ensureConnected(true);
      if (!c) {
        this._post({ type: "state", connected: false });
        return;
      }
      const [txList, mcpList, presetsRes, auditRes, swarmRes] = await Promise.all([
        c.callAcp("acp/tx.list", {}),
        c.callAcp("acp/mcp.list", {}),
        c.callAcp("acp/mcp.presets", {}),
        c.callAcp("acp/audit.verify", { limit: 50 }),
        c.callAcp("acp/swarm.list", {}),
      ]);

      // Fetch changed files for active shadow transactions so the sidebar can open Inline Hunk Diffs in 1 click
      const txs = [];
      for (const tx of txList.transactions || []) {
        let changedFiles = [];
        if (tx.status === "ACTIVE") {
          try {
            const d = await c.callAcp("acp/tx.diff", { txId: tx.txId });
            changedFiles = d.changedFiles || [];
          } catch {}
        }
        txs.push({ ...tx, changedFiles });
      }

      this._post({
        type: "state",
        connected: true,
        transactions: txs,
        mcpServers: mcpList.servers || [],
        mcpPresets: presetsRes.presets || [],
        auditValid: Boolean(auditRes.valid),
        auditCount: auditRes.entries?.length || 0,
        swarmRuns: swarmRes.runs || [],
      });
    } catch (err) {
      this._post({ type: "state", connected: false, error: err instanceof Error ? err.message : String(err) });
    }
  }

  _getHtml(webview) {
    const nonce = crypto.randomBytes(16).toString("hex");
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource} 'unsafe-inline'; script-src 'nonce-${nonce}';" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<style>
  :root { --bg:#0D0F0E; --card:#141816; --border:#252E28; --olive:#A3C952; --crimson:#F43F5E; --fg:#F4F4F5; --muted:#94A39B; }
  * { box-sizing:border-box; font-family: var(--vscode-font-family, system-ui, sans-serif); }
  body { margin:0; padding:10px; background:var(--bg); color:var(--fg); font-size:12px; }
  .hdr { display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:8px; margin-bottom:10px; }
  .brand { font-weight:700; color:var(--olive); letter-spacing:0.4px; }
  .pill { font-size:10px; padding:2px 6px; border-radius:999px; background:#1B2418; color:var(--olive); border:1px solid #35472A; }
  .pill.off { background:#2A141A; color:var(--crimson); border-color:#5A1F2B; }
  .tabs { display:flex; gap:4px; margin-bottom:10px; }
  .tab { flex:1; padding:6px 4px; background:var(--card); border:1px solid var(--border); color:var(--muted); border-radius:6px; cursor:pointer; font-weight:600; font-size:11px; }
  .tab.active { background:#1C2618; color:var(--olive); border-color:var(--olive); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:9px; margin-bottom:8px; }
  .title { font-weight:600; margin-bottom:6px; color:var(--fg); display:flex; justify-content:space-between; align-items:center; }
  .muted { color:var(--muted); font-size:11px; }
  textarea, input { width:100%; background:#0A0C0B; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:7px; font-size:12px; resize:vertical; }
  .row { display:flex; gap:6px; margin-top:6px; flex-wrap:wrap; }
  button.btn { background:var(--olive); color:#0D0F0E; border:none; border-radius:6px; padding:5px 9px; font-weight:700; cursor:pointer; font-size:11px; }
  button.btn.sec { background:#1D2320; color:var(--fg); border:1px solid var(--border); font-weight:600; }
  button.btn.danger { background:#35151D; color:#FDA4AF; border:1px solid #6B2132; }
  .file-row { display:flex; justify-content:space-between; align-items:center; padding:4px 6px; background:#0F1311; border-radius:5px; margin-top:4px; }
  .file-path { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:160px; font-family:monospace; font-size:11px; }
  .section { display:none; }
  .section.active { display:block; }
  .err { color:#FDA4AF; background:#2A1218; border:1px solid #6B2132; padding:6px; border-radius:6px; margin-bottom:8px; display:none; }
</style>
</head>
<body>
  <div class="hdr">
    <span class="brand">SSANJ CODE v3.0</span>
    <span id="connPill" class="pill off">OFFLINE</span>
  </div>
  <div id="errBox" class="err"></div>
  <div class="tabs">
    <button class="tab active" data-tab="swarm">Swarm &amp; Diffs</button>
    <button class="tab" data-tab="checkpoints">Checkpoints</button>
    <button class="tab" data-tab="mcp">MCP Tools</button>
  </div>

  <div id="tab-swarm" class="section active">
    <div class="card">
      <div class="title"><span>Parallel Subagent Swarm</span><button class="btn sec" id="btnTui">Open TUI</button></div>
      <textarea id="swarmGoal" rows="3" placeholder="Refactor auth | Add unit tests | Audit security..."></textarea>
      <div class="row">
        <button class="btn" id="btnRunSwarm">Launch Parallel Swarm</button>
        <button class="btn sec" id="btnRefresh">Refresh</button>
      </div>
      <div id="swarmStatus" class="muted" style="margin-top:6px;"></div>
    </div>
    <div id="activeDiffs"></div>
  </div>

  <div id="tab-checkpoints" class="section">
    <div class="card">
      <div class="title"><span>5-Plane Audit Chain</span><span id="auditBadge" class="pill">CHECKING</span></div>
      <div class="row"><button class="btn sec" id="btnAudit">Verify Hash Chain</button></div>
    </div>
    <div id="txCards"></div>
  </div>

  <div id="tab-mcp" class="section">
    <div class="card">
      <div class="title"><span>Configured MCP Servers</span></div>
      <div id="mcpInstalled" class="muted">Loading...</div>
    </div>
    <div class="card">
      <div class="title"><span>1-Click MCP Marketplace</span></div>
      <div id="mcpPresets"></div>
    </div>
  </div>

  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    const $ = (id) => document.getElementById(id);
    const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.section').forEach((s) => s.classList.remove('active'));
        btn.classList.add('active');
        $('tab-' + btn.dataset.tab).classList.add('active');
      });
    });

    $('btnTui').addEventListener('click', () => vscode.postMessage({ type: 'openTui' }));
    $('btnRefresh').addEventListener('click', () => vscode.postMessage({ type: 'refresh' }));
    $('btnAudit').addEventListener('click', () => vscode.postMessage({ type: 'verifyAudit' }));
    $('btnRunSwarm').addEventListener('click', () => {
      const goal = $('swarmGoal').value.trim();
      if (!goal) return;
      $('errBox').style.display = 'none';
      vscode.postMessage({ type: 'runSwarm', goal });
    });

    window.addEventListener('message', (event) => {
      const msg = event.data;
      if (msg.type === 'error') {
        $('errBox').textContent = msg.message;
        $('errBox').style.display = 'block';
        return;
      }
      if (msg.type === 'status') {
        $('swarmStatus').textContent = msg.text;
        return;
      }
      if (msg.type === 'swarmResult') {
        const r = msg.run;
        $('swarmStatus').textContent = 'Swarm ' + r.swarmId + ' ' + r.status + ' (' + r.lanes.length + ' lanes, ' + r.conflicts.length + ' conflicts)';
        return;
      }
      if (msg.type === 'state') {
        const pill = $('connPill');
        pill.textContent = msg.connected ? 'ACP LIVE' : 'OFFLINE';
        pill.className = 'pill' + (msg.connected ? '' : ' off');
        if (!msg.connected) return;

        $('auditBadge').textContent = msg.auditValid ? ('VALID · ' + msg.auditCount) : 'WARN';
        $('auditBadge').className = 'pill' + (msg.auditValid ? '' : ' off');

        const activeTxs = (msg.transactions || []).filter((t) => t.status === 'ACTIVE');
        $('activeDiffs').innerHTML = activeTxs.length === 0
          ? '<div class="card muted">No active shadow transactions. Run a Swarm or /agent to review inline hunks here.</div>'
          : activeTxs.map((tx) => '<div class="card"><div class="title"><span>' + esc(tx.txId) + '</span><span class="muted">' + tx.changedFiles.length + ' file(s)</span></div>' +
              tx.changedFiles.map((f) => '<div class="file-row"><span class="file-path">' + esc(f.path) + '</span><button class="btn sec" data-diff-tx="' + esc(tx.txId) + '" data-diff-path="' + esc(f.path) + '">Inline Diff</button></div>').join('') +
            '</div>').join('');

        $('txCards').innerHTML = (msg.transactions || []).length === 0
          ? '<div class="card muted">No shadow checkpoints yet.</div>'
          : (msg.transactions || []).map((tx) => '<div class="card"><div class="title"><span>' + esc(tx.taskSlug) + '</span><span class="pill">' + esc(tx.status) + '</span></div><div class="muted">' + esc(tx.txId) + ' · ' + (tx.checkpoints?.length || 0) + ' checkpoint(s)</div>' +
              (tx.status === 'ACTIVE'
                ? '<div class="row"><button class="btn" data-commit="' + esc(tx.txId) + '">Commit</button><button class="btn sec" data-rewind="' + esc(tx.txId) + '">Rewind Step 0</button><button class="btn danger" data-rollback="' + esc(tx.txId) + '">Rollback</button></div>'
                : '') +
            '</div>').join('');

        const srvs = msg.mcpServers || [];
        $('mcpInstalled').innerHTML = srvs.length === 0
          ? '<span class="muted">No MCP servers configured. Install a preset below.</span>'
          : srvs.map((s) => '<div class="file-row"><span><b>' + esc(s.name) + '</b> [' + esc(s.transport) + '] · ' + Number(s.toolCount || 0) + ' tools</span><div class="row" style="margin:0"><button class="btn sec" data-mcp-connect="' + esc(s.name) + '">Connect</button><button class="btn sec" data-mcp-toggle="' + esc(s.name) + '" data-disabled="' + (!s.disabled) + '">' + (s.disabled ? 'Enable' : 'Disable') + '</button></div></div>').join('');

        $('mcpPresets').innerHTML = (msg.mcpPresets || []).map((p) =>
          '<div class="file-row"><div><b>' + esc(p.name) + '</b> <span class="muted">[' + esc(p.transport) + ']</span><div class="muted">' + esc((p.description || '').slice(0, 46)) + '</div></div><button class="btn' + (p.installed ? ' sec' : '') + '" data-mcp-install="' + esc(p.name) + '">' + (p.installed ? 'Installed' : 'Install') + '</button></div>'
        ).join('');

        document.querySelectorAll('[data-diff-tx]').forEach((el) => el.addEventListener('click', () => vscode.postMessage({ type: 'openDiff', txId: el.dataset.diffTx, path: el.dataset.diffPath })));
        document.querySelectorAll('[data-commit]').forEach((el) => el.addEventListener('click', () => vscode.postMessage({ type: 'txCommit', txId: el.dataset.commit })));
        document.querySelectorAll('[data-rewind]').forEach((el) => el.addEventListener('click', () => vscode.postMessage({ type: 'txRewind', txId: el.dataset.rewind, step: 0 })));
        document.querySelectorAll('[data-rollback]').forEach((el) => el.addEventListener('click', () => vscode.postMessage({ type: 'txRollback', txId: el.dataset.rollback })));
        document.querySelectorAll('[data-mcp-install]').forEach((el) => el.addEventListener('click', () => vscode.postMessage({ type: 'mcpInstall', preset: el.dataset.mcpInstall })));
        document.querySelectorAll('[data-mcp-connect]').forEach((el) => el.addEventListener('click', () => vscode.postMessage({ type: 'mcpConnect', name: el.dataset.mcpConnect })));
        document.querySelectorAll('[data-mcp-toggle]').forEach((el) => el.addEventListener('click', () => vscode.postMessage({ type: 'mcpToggle', name: el.dataset.mcpToggle, disabled: el.dataset.disabled === 'true' })));
      }
    });
    vscode.postMessage({ type: 'refresh' });
  </script>
</body>
</html>`;
  }
}

module.exports = { SsanjSidebarProvider };
