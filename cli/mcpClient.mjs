// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Universal Zero-Dependency Model Context Protocol (MCP) Client for SSANJ Code v3.0
// Supports BOTH stdio (local MCP servers) and Streamable HTTP / SSE (remote MCP servers),
// drop-in compatibility with .ssanj/mcp.json, ~/.ssanj/mcp.json, .mcp.json (Claude Code),
// and .cursor/mcp.json, plus curated 1-command presets (GitHub, Postgres, Linear, Figma, etc.).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

export const MCP_PROTOCOL_VERSION = "2024-11-05";

/**
 * Curated MCP server presets matching Claude Code / Cline / OpenCode ecosystems.
 * Users can install any preset with `/mcp install <name>` or via the VS Code sidebar.
 */
export const MCP_PRESETS = {
  github: {
    name: "github",
    description: "GitHub PRs, issues, repo search, code reviews & actions",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-github"],
    env: { GITHUB_PERSONAL_ACCESS_TOKEN: "${GITHUB_PERSONAL_ACCESS_TOKEN}" },
    requiredEnv: ["GITHUB_PERSONAL_ACCESS_TOKEN"],
  },
  postgres: {
    name: "postgres",
    description: "Read-only PostgreSQL schema inspection & SQL queries",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-postgres", "${POSTGRES_URL}"],
    env: {},
    requiredEnv: ["POSTGRES_URL"],
  },
  filesystem: {
    name: "filesystem",
    description: "Sandboxed MCP filesystem server scoped to workspace",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-filesystem", "."],
    env: {},
    requiredEnv: [],
  },
  playwright: {
    name: "playwright",
    description: "Playwright browser automation & visual testing MCP",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@playwright/mcp@latest"],
    env: {},
    requiredEnv: [],
  },
  linear: {
    name: "linear",
    description: "Linear issues, cycles, projects & roadmaps (Streamable HTTP)",
    transport: "http",
    url: "https://mcp.linear.app/mcp",
    headers: { Authorization: "Bearer ${LINEAR_API_KEY}" },
    requiredEnv: ["LINEAR_API_KEY"],
  },
  figma: {
    name: "figma",
    description: "Figma design tokens, frames & Code Connect (Streamable HTTP)",
    transport: "http",
    url: "https://mcp.figma.com/mcp",
    headers: { Authorization: "Bearer ${FIGMA_ACCESS_TOKEN}" },
    requiredEnv: ["FIGMA_ACCESS_TOKEN"],
  },
  context7: {
    name: "context7",
    description: "Up-to-date library docs & API references (Context7 MCP)",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@upstash/context7-mcp@latest"],
    env: {},
    requiredEnv: [],
  },
  fetch: {
    name: "fetch",
    description: "Web page & API documentation fetcher MCP",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-fetch"],
    env: {},
    requiredEnv: [],
  },
  memory: {
    name: "memory",
    description: "Local knowledge graph persistent memory MCP",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-memory"],
    env: {},
    requiredEnv: [],
  },
  slack: {
    name: "slack",
    description: "Slack channels, threads & workspace messaging MCP",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-slack"],
    env: { SLACK_BOT_TOKEN: "${SLACK_BOT_TOKEN}", SLACK_TEAM_ID: "${SLACK_TEAM_ID}" },
    requiredEnv: ["SLACK_BOT_TOKEN", "SLACK_TEAM_ID"],
  },
};

/**
 * Expand ${VAR_NAME} placeholders against process.env safely.
 */
export function expandEnvPlaceholders(value, envSource = process.env) {
  if (typeof value === "string") {
    return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, key) => {
      return Object.prototype.hasOwnProperty.call(envSource, key) ? String(envSource[key]) : match;
    });
  }
  if (Array.isArray(value)) {
    return value.map((v) => expandEnvPlaceholders(v, envSource));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = expandEnvPlaceholders(v, envSource);
    }
    return out;
  }
  return value;
}

/**
 * Stdio JSON-RPC 2.0 MCP Transport (newline-delimited JSON per MCP spec).
 */
export class StdioMcpConnection {
  constructor(name, config, workspaceRoot) {
    this.name = name;
    this.config = config;
    this.workspaceRoot = workspaceRoot;
    this.proc = null;
    this.nextId = 1;
    this.pending = new Map();
    this.stdoutBuf = "";
    this.stderrTail = [];
    this.serverInfo = null;
    this.capabilities = null;
    this.connected = false;
  }

  async connect(timeoutMs = 15000) {
    if (this.connected && this.proc && !this.proc.killed) {
      return { serverInfo: this.serverInfo, capabilities: this.capabilities };
    }
    const expanded = expandEnvPlaceholders(this.config);
    const command = String(expanded.command || "").trim();
    const args = Array.isArray(expanded.args) ? expanded.args.map(String) : [];
    const env = { ...process.env, ...(expanded.env && typeof expanded.env === "object" ? expanded.env : {}) };
    const cwd = expanded.cwd ? path.resolve(this.workspaceRoot, expanded.cwd) : this.workspaceRoot;

    if (!command) {
      throw new Error(`MCP server '${this.name}' is missing 'command'.`);
    }

    this.proc = spawn(command, args, {
      cwd,
      env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    this.proc.stdout.setEncoding("utf8");
    this.proc.stdout.on("data", (chunk) => this._onStdout(chunk));
    this.proc.stderr.setEncoding("utf8");
    this.proc.stderr.on("data", (chunk) => {
      const lines = String(chunk).split(/\r?\n/).filter(Boolean);
      this.stderrTail.push(...lines);
      if (this.stderrTail.length > 30) this.stderrTail = this.stderrTail.slice(-30);
    });

    const spawnError = new Promise((_, reject) => {
      this.proc.once("error", (err) => reject(err));
      this.proc.once("exit", (code, sig) => {
        this.connected = false;
        const msg = `MCP server '${this.name}' exited (code=${code}, sig=${sig}). ${this.stderrTail.slice(-3).join(" | ")}`.trim();
        for (const [, p] of this.pending.entries()) {
          p.reject(new Error(msg));
        }
        this.pending.clear();
        reject(new Error(msg));
      });
    });

    const initResult = await Promise.race([
      this.request(
        "initialize",
        {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { roots: { listChanged: false }, sampling: {} },
          clientInfo: { name: "ssanj-code", version: "3.0.0" },
        },
        timeoutMs,
      ),
      spawnError,
    ]);

    this.serverInfo = initResult?.serverInfo || { name: this.name, version: "unknown" };
    this.capabilities = initResult?.capabilities || {};
    this.connected = true;
    this.notify("notifications/initialized", {});
    return { serverInfo: this.serverInfo, capabilities: this.capabilities };
  }

  _onStdout(chunk) {
    this.stdoutBuf += chunk;
    let idx;
    while ((idx = this.stdoutBuf.indexOf("\n")) !== -1) {
      const rawLine = this.stdoutBuf.slice(0, idx).trim();
      this.stdoutBuf = this.stdoutBuf.slice(idx + 1);
      if (!rawLine) continue;
      // Support optional Content-Length framed servers gracefully as well as NDJSON
      if (rawLine.toLowerCase().startsWith("content-length:")) continue;
      let msg;
      try {
        msg = JSON.parse(rawLine);
      } catch {
        continue;
      }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) {
          entry.reject(new Error(msg.error.message || `MCP JSON-RPC error ${msg.error.code}`));
        } else {
          entry.resolve(msg.result);
        }
      }
    }
  }

  notify(method, params = {}) {
    if (!this.proc || !this.proc.stdin || this.proc.stdin.destroyed) return;
    const payload = JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n";
    this.proc.stdin.write(payload);
  }

  request(method, params = {}, timeoutMs = 15000) {
    if (!this.proc || !this.proc.stdin || this.proc.stdin.destroyed) {
      return Promise.reject(new Error(`MCP stdio process for '${this.name}' is not running.`));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP '${this.name}' request '${method}' timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n";
      this.proc.stdin.write(payload);
    });
  }

  async close() {
    this.connected = false;
    for (const [, p] of this.pending.entries()) {
      p.reject(new Error(`MCP server '${this.name}' closed.`));
    }
    this.pending.clear();
    if (this.proc && !this.proc.killed) {
      try {
        this.proc.stdin?.end();
        this.proc.kill("SIGTERM");
      } catch {}
    }
    this.proc = null;
  }
}

/**
 * Streamable HTTP / SSE MCP Transport (zero-dependency Node fetch).
 */
export class HttpMcpConnection {
  constructor(name, config) {
    this.name = name;
    this.config = config;
    this.nextId = 1;
    this.sessionId = null;
    this.serverInfo = null;
    this.capabilities = null;
    this.connected = false;
  }

  async _postJsonRpc(body, timeoutMs = 15000) {
    const expanded = expandEnvPlaceholders(this.config);
    const url = String(expanded.url || "").trim();
    if (!url) throw new Error(`HTTP MCP server '${this.name}' is missing 'url'.`);

    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(expanded.headers && typeof expanded.headers === "object" ? expanded.headers : {}),
    };
    if (this.sessionId) {
      headers["Mcp-Session-Id"] = this.sessionId;
    }

    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(new Error(`HTTP MCP '${this.name}' timed out after ${timeoutMs}ms`)), timeoutMs);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: ac.signal,
      });
      const nextSid = res.headers.get("mcp-session-id");
      if (nextSid) this.sessionId = nextSid;

      if (res.status === 202 || res.status === 204) {
        return null;
      }
      const ctype = String(res.headers.get("content-type") || "").toLowerCase();
      const rawText = await res.text();
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${rawText.slice(0, 240)}`);
      }
      if (ctype.includes("text/event-stream")) {
        // Parse SSE data lines for the matching JSON-RPC response
        const lines = rawText.split(/\r?\n/);
        let lastObj = null;
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed.startsWith("data:")) continue;
          const payload = trimmed.slice(5).trim();
          if (!payload || payload === "[DONE]") continue;
          try {
            const parsed = JSON.parse(payload);
            lastObj = parsed;
            if (body.id !== undefined && parsed.id === body.id) {
              return parsed;
            }
          } catch {}
        }
        return lastObj;
      }
      return rawText.trim() ? JSON.parse(rawText) : null;
    } finally {
      clearTimeout(timer);
    }
  }

  async connect(timeoutMs = 15000) {
    if (this.connected) {
      return { serverInfo: this.serverInfo, capabilities: this.capabilities };
    }
    const initResult = await this.request(
      "initialize",
      {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { roots: { listChanged: false }, sampling: {} },
        clientInfo: { name: "ssanj-code", version: "3.0.0" },
      },
      timeoutMs,
    );
    this.serverInfo = initResult?.serverInfo || { name: this.name, version: "unknown" };
    this.capabilities = initResult?.capabilities || {};
    this.connected = true;
    try {
      await this._postJsonRpc({ jsonrpc: "2.0", method: "notifications/initialized", params: {} }, 5000);
    } catch {}
    return { serverInfo: this.serverInfo, capabilities: this.capabilities };
  }

  async request(method, params = {}, timeoutMs = 15000) {
    const id = this.nextId++;
    const msg = await this._postJsonRpc({ jsonrpc: "2.0", id, method, params }, timeoutMs);
    if (!msg) return {};
    if (msg.error) {
      throw new Error(msg.error.message || `MCP HTTP error ${msg.error.code}`);
    }
    return msg.result ?? msg;
  }

  async close() {
    this.connected = false;
    this.sessionId = null;
  }
}

/**
 * Unified MCP Registry & Lifecycle Manager for SSANJ Code (CLI + Daemon + VS Code + Swarm).
 */
export class McpManager {
  constructor(workspaceRoot = process.cwd(), opts = {}) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.homeConfigPath = opts.homeConfigPath || path.join(os.homedir(), ".ssanj", "mcp.json");
    this.projectConfigPath = opts.projectConfigPath || path.join(this.workspaceRoot, ".ssanj", "mcp.json");
    this.connections = new Map();
    this.toolCache = new Map();
    this.servers = {};
    this.reloadConfig();
  }

  /**
   * Loads & merges MCP configs with Claude Code / Cline / Cursor drop-in compatibility:
   *   1. ~/.ssanj/mcp.json (global user servers)
   *   2. <repo>/.mcp.json (Claude Code standard)
   *   3. <repo>/.cursor/mcp.json (Cursor standard)
   *   4. <repo>/.ssanj/mcp.json (SSANJ project override — highest priority)
   */
  reloadConfig() {
    const merged = {};
    const sources = [
      { file: this.homeConfigPath, scope: "global" },
      { file: path.join(this.workspaceRoot, ".mcp.json"), scope: "claude-compat" },
      { file: path.join(this.workspaceRoot, ".cursor", "mcp.json"), scope: "cursor-compat" },
      { file: this.projectConfigPath, scope: "project" },
    ];

    for (const src of sources) {
      if (!fs.existsSync(src.file)) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(src.file, "utf8"));
        const map = parsed?.mcpServers && typeof parsed.mcpServers === "object" ? parsed.mcpServers : parsed;
        if (!map || typeof map !== "object" || Array.isArray(map)) continue;
        for (const [name, cfg] of Object.entries(map)) {
          if (!cfg || typeof cfg !== "object") continue;
          const transport = cfg.transport || (cfg.url ? "http" : "stdio");
          merged[name] = {
            ...cfg,
            name,
            transport,
            disabled: Boolean(cfg.disabled),
            source: src.scope,
            configPath: src.file,
          };
        }
      } catch {}
    }

    this.servers = merged;
    return merged;
  }

  _readWritableConfig(scope = "project") {
    const targetPath = scope === "global" ? this.homeConfigPath : this.projectConfigPath;
    if (fs.existsSync(targetPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(targetPath, "utf8"));
        if (parsed && typeof parsed === "object") {
          if (!parsed.mcpServers || typeof parsed.mcpServers !== "object") {
            parsed.mcpServers = {};
          }
          return { targetPath, data: parsed };
        }
      } catch {}
    }
    return { targetPath, data: { mcpServers: {} } };
  }

  addServer(name, serverConfig, scope = "project") {
    const safeName = String(name || "").trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-");
    if (!safeName) throw new Error("Server name is required.");
    const { targetPath, data } = this._readWritableConfig(scope);
    const clean = { ...serverConfig };
    delete clean.source;
    delete clean.configPath;
    delete clean.name;
    data.mcpServers[safeName] = clean;
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, JSON.stringify(data, null, 2) + "\n", "utf8");
    this.reloadConfig();
    return { name: safeName, configPath: targetPath, config: this.servers[safeName] };
  }

  installPreset(presetKey, scope = "project") {
    const key = String(presetKey || "").trim().toLowerCase();
    const preset = MCP_PRESETS[key];
    if (!preset) {
      throw new Error(`Unknown MCP preset '${presetKey}'. Available: ${Object.keys(MCP_PRESETS).join(", ")}`);
    }
    const cfg =
      preset.transport === "http"
        ? { transport: "http", url: preset.url, headers: preset.headers || {}, disabled: false }
        : { transport: "stdio", command: preset.command, args: preset.args || [], env: preset.env || {}, disabled: false };
    const res = this.addServer(preset.name, cfg, scope);
    return { ...res, preset };
  }

  removeServer(name, scope = "project") {
    const { targetPath, data } = this._readWritableConfig(scope);
    const existed = Object.prototype.hasOwnProperty.call(data.mcpServers, name);
    delete data.mcpServers[name];
    if (existed) {
      fs.writeFileSync(targetPath, JSON.stringify(data, null, 2) + "\n", "utf8");
    }
    const conn = this.connections.get(name);
    if (conn) {
      conn.close().catch(() => {});
      this.connections.delete(name);
    }
    this.toolCache.delete(name);
    this.reloadConfig();
    return { name, removed: existed, configPath: targetPath };
  }

  toggleServer(name, disabled, scope = "project") {
    const safeKey = String(name || "").trim();
    if (!/^[a-z0-9_-]{1,64}$/i.test(safeKey) || safeKey === "__proto__" || safeKey === "constructor" || safeKey === "prototype") {
      throw new Error(`Invalid MCP server name: '${name}'`);
    }
    const existing = Object.hasOwn(this.servers, safeKey) ? this.servers[safeKey] : null;
    if (!existing) throw new Error(`MCP server '${safeKey}' not found.`);
    const { targetPath, data } = this._readWritableConfig(scope);
    const prev = Object.hasOwn(data.mcpServers, safeKey)
      ? data.mcpServers[safeKey]
      : {
          transport: existing.transport,
          ...(existing.command ? { command: existing.command, args: existing.args || [], env: existing.env || {} } : {}),
          ...(existing.url ? { url: existing.url, headers: existing.headers || {} } : {}),
        };
    prev.disabled = Boolean(disabled);
    data.mcpServers[safeKey] = prev;
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, JSON.stringify(data, null, 2) + "\n", "utf8");
    if (prev.disabled && this.connections.has(safeKey)) {
      this.connections.get(safeKey).close().catch(() => {});
      this.connections.delete(safeKey);
      this.toolCache.delete(safeKey);
    }
    this.reloadConfig();
    return { name: safeKey, disabled: prev.disabled };
  }

  listConfiguredServers() {
    this.reloadConfig();
    return Object.values(this.servers).map((s) => {
      const conn = this.connections.get(s.name);
      const cachedTools = this.toolCache.get(s.name) || [];
      return {
        name: s.name,
        transport: s.transport,
        disabled: Boolean(s.disabled),
        source: s.source,
        target: s.transport === "http" ? s.url : `${s.command} ${(s.args || []).join(" ")}`.trim(),
        connected: Boolean(conn && conn.connected),
        serverInfo: conn?.serverInfo || null,
        toolCount: cachedTools.length,
        tools: cachedTools.map((t) => t.name),
      };
    });
  }

  listPresets() {
    return Object.values(MCP_PRESETS).map((p) => ({
      name: p.name,
      transport: p.transport,
      description: p.description,
      requiredEnv: p.requiredEnv || [],
      installed: Boolean(this.servers[p.name]),
    }));
  }

  async connectServer(name, timeoutMs = 15000) {
    this.reloadConfig();
    const cfg = this.servers[name];
    if (!cfg) throw new Error(`MCP server '${name}' is not configured.`);
    if (cfg.disabled) throw new Error(`MCP server '${name}' is disabled.`);

    let conn = this.connections.get(name);
    if (!conn) {
      conn =
        cfg.transport === "http" || cfg.transport === "sse"
          ? new HttpMcpConnection(name, cfg)
          : new StdioMcpConnection(name, cfg, this.workspaceRoot);
      this.connections.set(name, conn);
    }
    const info = await conn.connect(timeoutMs);
    const toolsRes = await conn.request("tools/list", {}, timeoutMs).catch(() => ({ tools: [] }));
    const tools = Array.isArray(toolsRes?.tools) ? toolsRes.tools : [];
    this.toolCache.set(name, tools);
    return {
      name,
      transport: cfg.transport,
      serverInfo: info.serverInfo,
      capabilities: info.capabilities,
      tools,
    };
  }

  async listAllTools(connectEnabled = true) {
    this.reloadConfig();
    const allTools = [];
    const errors = [];
    for (const [name, cfg] of Object.entries(this.servers)) {
      if (cfg.disabled) continue;
      if (connectEnabled && !this.connections.get(name)?.connected) {
        try {
          await this.connectServer(name, 10000);
        } catch (err) {
          errors.push({ server: name, error: err instanceof Error ? err.message : String(err) });
          continue;
        }
      }
      const tools = this.toolCache.get(name) || [];
      for (const t of tools) {
        allTools.push({
          server: name,
          toolName: t.name,
          qualifiedName: `mcp__${name}__${t.name}`,
          description: t.description || "",
          inputSchema: t.inputSchema || { type: "object", properties: {} },
        });
      }
    }
    return { tools: allTools, errors };
  }

  async callTool(serverName, toolName, args = {}, timeoutMs = 25000) {
    let srv = serverName;
    let tool = toolName;
    // Allow qualified format "mcp__server__tool" directly in first argument
    if (!tool && typeof srv === "string" && srv.startsWith("mcp__")) {
      const parts = srv.split("__");
      if (parts.length >= 3) {
        srv = parts[1];
        tool = parts.slice(2).join("__");
      }
    }
    if (!srv || !tool) {
      throw new Error("Both server and tool name are required (or mcp__<server>__<tool>).");
    }
    if (!this.connections.get(srv)?.connected) {
      await this.connectServer(srv, Math.min(timeoutMs, 15000));
    }
    const conn = this.connections.get(srv);
    const result = await conn.request("tools/call", { name: tool, arguments: args || {} }, timeoutMs);
    const contentBlocks = Array.isArray(result?.content) ? result.content : [];
    const text = contentBlocks
      .map((b) => (b.type === "text" ? b.text : JSON.stringify(b)))
      .join("\n")
      .trim();
    return {
      ok: !result?.isError,
      server: srv,
      tool,
      isError: Boolean(result?.isError),
      text: text || JSON.stringify(result),
      raw: result,
    };
  }

  async listResources(serverName) {
    if (!this.connections.get(serverName)?.connected) {
      await this.connectServer(serverName);
    }
    const res = await this.connections.get(serverName).request("resources/list", {});
    return Array.isArray(res?.resources) ? res.resources : [];
  }

  async readResource(serverName, uri) {
    if (!this.connections.get(serverName)?.connected) {
      await this.connectServer(serverName);
    }
    return this.connections.get(serverName).request("resources/read", { uri });
  }

  /**
   * Formats currently connected MCP tools into a concise prompt block for the autonomous agent.
   */
  buildAgentToolPromptBlock() {
    const lines = [];
    for (const [server, tools] of this.toolCache.entries()) {
      if (!tools || tools.length === 0) continue;
      for (const t of tools.slice(0, 25)) {
        const desc = String(t.description || "").replace(/\s+/g, " ").slice(0, 100);
        lines.push(`- mcp__${server}__${t.name}: ${desc}`);
      }
    }
    if (lines.length === 0) return "";
    return (
      `\nConnected External MCP Tools (call via <ssanj_tool>{"tool":"mcp_call","args":{"server":"...","tool":"...","arguments":{...}}}</ssanj_tool>):\n` +
      lines.join("\n")
    );
  }

  async closeAll() {
    const closers = [];
    for (const conn of this.connections.values()) {
      closers.push(conn.close().catch(() => {}));
    }
    await Promise.all(closers);
    this.connections.clear();
  }
}
