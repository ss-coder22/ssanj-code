// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Embedded JSON-RPC stdio LSP Client with Graceful Compiler/AST Fallback

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { spawn, spawnSync } from "node:child_process";

const SERVER_SPECS = [
  {
    id: "typescript",
    extensions: [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"],
    languageId: (ext) =>
      ext.includes("tsx")
        ? "typescriptreact"
        : ext.includes("ts")
          ? "typescript"
          : ext.includes("jsx")
            ? "javascriptreact"
            : "javascript",
    bin: "typescript-language-server",
    args: ["--stdio"],
  },
  {
    id: "python",
    extensions: [".py"],
    languageId: () => "python",
    bin: "pyright-langserver",
    args: ["--stdio"],
  },
  {
    id: "go",
    extensions: [".go"],
    languageId: () => "go",
    bin: "gopls",
    args: ["serve"],
  },
  {
    id: "rust",
    extensions: [".rs"],
    languageId: () => "rust",
    bin: "rust-analyzer",
    args: [],
  },
  {
    id: "dart",
    extensions: [".dart"],
    languageId: () => "dart",
    bin: "dart",
    args: ["language-server", "--protocol=lsp"],
  },
];

function commandExists(bin) {
  try {
    const cmd = process.platform === "win32" ? "where" : "which";
    const res = spawnSync(cmd, [bin], {
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 1500,
    });
    return res.status === 0;
  } catch {
    return false;
  }
}

function getSpecForFile(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return SERVER_SPECS.find((s) => s.extensions.includes(ext)) || null;
}

class JsonRpcLspSession {
  constructor(spec, workspaceRoot) {
    this.spec = spec;
    this.workspaceRoot = workspaceRoot;
    this.proc = null;
    this.nextId = 1;
    this.pending = new Map();
    this.diagnosticsByUri = new Map();
    this.openedUris = new Map();
    this.buffer = Buffer.alloc(0);
    this.initialized = false;
    this.readyPromise = null;
  }

  start() {
    if (this.readyPromise) return this.readyPromise;
    this.readyPromise = new Promise((resolve, reject) => {
      try {
        this.proc = spawn(this.spec.bin, this.spec.args, {
          cwd: this.workspaceRoot,
          stdio: ["pipe", "pipe", "ignore"],
        });
      } catch (err) {
        reject(err);
        return;
      }

      this.proc.on("error", (err) => {
        this.cleanup(err);
        reject(err);
      });

      this.proc.on("exit", () => {
        this.cleanup(new Error(`LSP server ${this.spec.bin} exited`));
      });

      this.proc.stdout.on("data", (chunk) => this._onData(chunk));

      this.sendRequest("initialize", {
        processId: process.pid,
        rootUri: pathToFileURL(this.workspaceRoot).href,
        capabilities: {
          textDocument: {
            publishDiagnostics: { relatedInformation: true },
            definition: { linkSupport: false },
            references: {},
          },
        },
      })
        .then(() => {
          this.sendNotification("initialized", {});
          this.initialized = true;
          resolve(true);
        })
        .catch((err) => {
          this.stop();
          reject(err);
        });
    });
    return this.readyPromise;
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (true) {
      const headerEnd = this.buffer.indexOf("\r\n\r\n");
      if (headerEnd === -1) break;
      const headerStr = this.buffer.slice(0, headerEnd).toString("ascii");
      const m = headerStr.match(/Content-Length:\s*(\d+)/i);
      if (!m) {
        this.buffer = this.buffer.slice(headerEnd + 4);
        continue;
      }
      const len = Number(m[1]);
      const bodyStart = headerEnd + 4;
      if (this.buffer.length < bodyStart + len) break;
      const bodyStr = this.buffer.slice(bodyStart, bodyStart + len).toString("utf8");
      this.buffer = this.buffer.slice(bodyStart + len);
      try {
        const msg = JSON.parse(bodyStr);
        this._handleMessage(msg);
      } catch {}
    }
  }

  _handleMessage(msg) {
    if (typeof msg.id !== "undefined" && this.pending.has(msg.id)) {
      const entry = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.error) entry.reject(new Error(msg.error.message || "LSP error"));
      else entry.resolve(msg.result);
      return;
    }
    if (msg.method === "textDocument/publishDiagnostics" && msg.params?.uri) {
      this.diagnosticsByUri.set(msg.params.uri, Array.isArray(msg.params.diagnostics) ? msg.params.diagnostics : []);
    }
  }

  _write(payload) {
    if (!this.proc || !this.proc.stdin || this.proc.stdin.destroyed) return;
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
    this.proc.stdin.write(Buffer.concat([header, body]));
  }

  sendNotification(method, params) {
    this._write({ jsonrpc: "2.0", method, params });
  }

  sendRequest(method, params, timeoutMs = 4500) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`LSP request ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this._write({ jsonrpc: "2.0", id, method, params });
    });
  }

  syncDocument(absPath) {
    const uri = pathToFileURL(absPath).href;
    const text = fs.readFileSync(absPath, "utf8");
    const ext = path.extname(absPath).toLowerCase();
    const version = (this.openedUris.get(uri) || 0) + 1;
    this.openedUris.set(uri, version);
    if (version === 1) {
      this.sendNotification("textDocument/didOpen", {
        textDocument: {
          uri,
          languageId: this.spec.languageId(ext),
          version,
          text,
        },
      });
    } else {
      this.sendNotification("textDocument/didChange", {
        textDocument: { uri, version },
        contentChanges: [{ text }],
      });
    }
    return uri;
  }

  cleanup(err) {
    for (const [, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    this.pending.clear();
    this.initialized = false;
    this.readyPromise = null;
  }

  stop() {
    try {
      if (this.proc && !this.proc.killed) this.proc.kill();
    } catch {}
    this.proc = null;
    this.initialized = false;
    this.readyPromise = null;
  }
}

function findLocalTsc(workspaceRoot) {
  const candidates = [
    path.join(workspaceRoot, "node_modules", ".bin", process.platform === "win32" ? "tsc.cmd" : "tsc"),
    path.join(workspaceRoot, "apps", "web", "node_modules", ".bin", process.platform === "win32" ? "tsc.cmd" : "tsc"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return commandExists("tsc") ? "tsc" : null;
}

function runTscFallbackDiagnostics(absPath, workspaceRoot) {
  const ext = path.extname(absPath).toLowerCase();
  const relPath = path.relative(workspaceRoot, absPath).replace(/\\/g, "/");

  // Fast node --check for JS/MJS/CJS
  if ([".js", ".mjs", ".cjs"].includes(ext)) {
    const res = spawnSync(process.execPath, ["--check", absPath], {
      cwd: workspaceRoot,
      encoding: "utf8",
      timeout: 5000,
    });
    if (res.status === 0) {
      return { engine: "node --check", diagnostics: [] };
    }
    const stderr = String(res.stderr || "");
    const lineMatch = stderr.match(/:(\d+)\b/);
    const msgLines = stderr
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => /SyntaxError|Error:/i.test(l));
    return {
      engine: "node --check",
      diagnostics: [
        {
          path: relPath,
          line: lineMatch ? Number(lineMatch[1]) : 1,
          character: 1,
          severity: "error",
          code: "SYNTAX_ERROR",
          message: msgLines[0] || stderr.trim().slice(0, 300) || "JavaScript syntax error",
        },
      ],
    };
  }

  // TypeScript check via tsc --noEmit on single file (or local compiler API if available)
  const tscBin = findLocalTsc(workspaceRoot);
  if (tscBin) {
    const res = spawnSync(
      tscBin,
      [
        "--noEmit",
        "--pretty",
        "false",
        "--allowJs",
        "--target",
        "ES2022",
        "--module",
        "ESNext",
        "--moduleResolution",
        "bundler",
        "--skipLibCheck",
        absPath,
      ],
      {
        cwd: workspaceRoot,
        encoding: "utf8",
        timeout: 12000,
      },
    );
    const out = `${res.stdout || ""}\n${res.stderr || ""}`;
    const diagnostics = [];
    const baseName = path.basename(absPath);
    for (const rawLine of out.split(/\r?\n/)) {
      const m = rawLine.match(/^(.+?)\((\d+),(\d+)\):\s+(error|warning)\s+(TS\d+):\s+(.+)$/);
      if (!m) continue;
      const diagFile = m[1].replace(/\\/g, "/");
      if (!diagFile.endsWith(relPath) && !diagFile.endsWith(baseName)) continue;
      diagnostics.push({
        path: relPath,
        line: Number(m[2]),
        character: Number(m[3]),
        severity: m[4],
        code: m[5],
        message: m[6].trim(),
      });
    }
    return { engine: "tsc --noEmit (fallback)", diagnostics };
  }

  // Pure-Node structural syntax fallback if tsc is absent
  const src = fs.readFileSync(absPath, "utf8");
  const diagnostics = [];
  const lines = src.split(/\r?\n/);
  let braceDepth = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const ch of line) {
      if (ch === "{") braceDepth++;
      else if (ch === "}") braceDepth--;
    }
    if (braceDepth < 0) {
      diagnostics.push({
        path: relPath,
        line: i + 1,
        character: 1,
        severity: "error",
        code: "SYNTAX_UNBALANCED_BRACE",
        message: "Unmatched closing brace '}'",
      });
      braceDepth = 0;
    }
  }
  if (braceDepth > 0) {
    diagnostics.push({
      path: relPath,
      line: lines.length,
      character: 1,
      severity: "error",
      code: "SYNTAX_UNCLOSED_BRACE",
      message: `Unclosed '{' (${braceDepth} remaining at EOF)`,
    });
  }
  return { engine: "syntax-fallback", diagnostics };
}

function runPythonFallbackDiagnostics(absPath, workspaceRoot) {
  const relPath = path.relative(workspaceRoot, absPath).replace(/\\/g, "/");
  const pyBin = commandExists("python3") ? "python3" : commandExists("python") ? "python" : null;
  if (!pyBin) return { engine: "python-unavailable", diagnostics: [] };
  const res = spawnSync(pyBin, ["-m", "py_compile", absPath], {
    cwd: workspaceRoot,
    encoding: "utf8",
    timeout: 5000,
  });
  if (res.status === 0) return { engine: `${pyBin} -m py_compile`, diagnostics: [] };
  const stderr = String(res.stderr || "");
  const lineMatch = stderr.match(/line\s+(\d+)/i);
  return {
    engine: `${pyBin} -m py_compile`,
    diagnostics: [
      {
        path: relPath,
        line: lineMatch ? Number(lineMatch[1]) : 1,
        character: 1,
        severity: "error",
        code: "PY_SYNTAX_ERROR",
        message: stderr.trim().split(/\r?\n/).slice(-2).join(" | ").slice(0, 300),
      },
    ],
  };
}

function extractSymbolAt(absPath, line, character) {
  const text = fs.readFileSync(absPath, "utf8");
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const lineStr = lines[Math.max(0, Number(line) - 1)] || "";
  const col = Math.max(0, Math.min(lineStr.length, Number(character) || 0));
  let start = col;
  let end = col;
  while (start > 0 && /[A-Za-z0-9_$]/.test(lineStr[start - 1])) start--;
  while (end < lineStr.length && /[A-Za-z0-9_$]/.test(lineStr[end])) end++;
  return lineStr.slice(start, end).trim();
}

function walkSourceFiles(rootDir, maxFiles = 600) {
  const allowedExts = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".dart"]);
  const skipDirs = new Set(["node_modules", ".git", "dist", "build", ".next", "out", ".wrangler", ".ssanj", "deploy-unified"]);
  const out = [];
  const stack = [rootDir];
  while (stack.length > 0 && out.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!skipDirs.has(ent.name)) stack.push(full);
      } else if (ent.isFile() && allowedExts.has(path.extname(ent.name).toLowerCase())) {
        out.push(full);
        if (out.length >= maxFiles) break;
      }
    }
  }
  return out;
}

function fallbackSymbolSearch(workspaceRoot, symbol, mode = "definition") {
  if (!symbol || symbol.length < 2) return [];
  const escaped = symbol.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const defRe = new RegExp(
    `(?:export\\s+)?(?:async\\s+)?(?:function|class|interface|type|const|let|var|enum|def|struct|fn)\\s+${escaped}\\b|\\b${escaped}\\s*[:=]\\s*(?:async\\s*)?(?:\\(|function\\b)`,
  );
  const refRe = new RegExp(`\\b${escaped}\\b`);
  const matcher = mode === "definition" ? defRe : refRe;
  const files = walkSourceFiles(workspaceRoot, 500);
  const locations = [];

  for (const file of files) {
    let txt;
    try {
      txt = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const lines = txt.replace(/\r\n/g, "\n").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(matcher);
      if (m) {
        const col = lines[i].indexOf(symbol);
        locations.push({
          path: path.relative(workspaceRoot, file).replace(/\\/g, "/"),
          line: i + 1,
          character: col >= 0 ? col + 1 : 1,
          preview: lines[i].trim().slice(0, 140),
        });
        if (locations.length >= 60) return locations;
      }
    }
  }
  return locations;
}

export class EmbeddedLspManager {
  constructor(workspaceRoot) {
    this.workspaceRoot = fs.realpathSync(workspaceRoot);
    this.sessions = new Map();
    this.availableServers = SERVER_SPECS.filter((s) => commandExists(s.bin)).map((s) => ({
      id: s.id,
      bin: s.bin,
      extensions: s.extensions,
    }));
  }

  getStatus() {
    return {
      workspaceRoot: this.workspaceRoot,
      availableServers: this.availableServers,
      activeSessions: Array.from(this.sessions.keys()),
      fallbackCompilers: {
        tsc: Boolean(findLocalTsc(this.workspaceRoot)),
        node: true,
        python: commandExists("python3") || commandExists("python"),
      },
    };
  }

  async _getSessionForFile(absPath) {
    const spec = getSpecForFile(absPath);
    if (!spec) return null;
    if (!this.availableServers.some((s) => s.id === spec.id)) return null;
    if (!this.sessions.has(spec.id)) {
      const session = new JsonRpcLspSession(spec, this.workspaceRoot);
      this.sessions.set(spec.id, session);
    }
    const session = this.sessions.get(spec.id);
    try {
      await session.start();
      return session;
    } catch {
      this.sessions.delete(spec.id);
      return null;
    }
  }

  async diagnostics(absPath, rootOverride = null) {
    const root = rootOverride ? fs.realpathSync(rootOverride) : this.workspaceRoot;
    const relPath = path.relative(root, absPath).replace(/\\/g, "/");
    if (!fs.existsSync(absPath)) {
      return {
        path: relPath,
        engine: "missing",
        errorCount: 1,
        warningCount: 0,
        diagnostics: [
          { path: relPath, line: 1, character: 1, severity: "error", code: "ENOENT", message: "File does not exist" },
        ],
      };
    }

    // Try live LSP first if available and targeting primary workspace
    if (!rootOverride) {
      const session = await this._getSessionForFile(absPath);
      if (session) {
        try {
          const uri = session.syncDocument(absPath);
          await new Promise((r) => setTimeout(r, 350));
          const raw = session.diagnosticsByUri.get(uri) || [];
          const mapped = raw.map((d) => ({
            path: relPath,
            line: (d.range?.start?.line ?? 0) + 1,
            character: (d.range?.start?.character ?? 0) + 1,
            severity: d.severity === 1 ? "error" : d.severity === 2 ? "warning" : "info",
            code: d.code ? String(d.code) : "LSP",
            message: String(d.message || ""),
          }));
          return {
            path: relPath,
            engine: `lsp:${session.spec.bin}`,
            errorCount: mapped.filter((x) => x.severity === "error").length,
            warningCount: mapped.filter((x) => x.severity === "warning").length,
            diagnostics: mapped,
          };
        } catch {}
      }
    }

    // Graceful deterministic compiler fallback
    const ext = path.extname(absPath).toLowerCase();
    let fallback;
    if (ext === ".py") {
      fallback = runPythonFallbackDiagnostics(absPath, root);
    } else if ([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"].includes(ext)) {
      fallback = runTscFallbackDiagnostics(absPath, root);
    } else {
      fallback = { engine: "noop", diagnostics: [] };
    }

    return {
      path: relPath,
      engine: fallback.engine,
      errorCount: fallback.diagnostics.filter((x) => x.severity === "error").length,
      warningCount: fallback.diagnostics.filter((x) => x.severity === "warning").length,
      diagnostics: fallback.diagnostics,
    };
  }

  async definition(absPath, line, character, rootOverride = null) {
    const root = rootOverride ? fs.realpathSync(rootOverride) : this.workspaceRoot;
    const relPath = path.relative(root, absPath).replace(/\\/g, "/");
    if (!rootOverride) {
      const session = await this._getSessionForFile(absPath);
      if (session) {
        try {
          const uri = session.syncDocument(absPath);
          const res = await session.sendRequest("textDocument/definition", {
            textDocument: { uri },
            position: { line: Math.max(0, Number(line) - 1), character: Math.max(0, Number(character)) },
          });
          const arr = Array.isArray(res) ? res : res ? [res] : [];
          if (arr.length > 0) {
            return {
              path: relPath,
              engine: `lsp:${session.spec.bin}`,
              locations: arr.map((loc) => ({
                path: path.relative(root, fileURLToPath(loc.uri || loc.targetUri)).replace(/\\/g, "/"),
                line: ((loc.range || loc.targetRange)?.start?.line ?? 0) + 1,
                character: ((loc.range || loc.targetRange)?.start?.character ?? 0) + 1,
              })),
            };
          }
        } catch {}
      }
    }

    const symbol = extractSymbolAt(absPath, line, character);
    return {
      path: relPath,
      symbol,
      engine: "symbol-graph-fallback",
      locations: fallbackSymbolSearch(root, symbol, "definition"),
    };
  }

  async references(absPath, line, character, rootOverride = null) {
    const root = rootOverride ? fs.realpathSync(rootOverride) : this.workspaceRoot;
    const relPath = path.relative(root, absPath).replace(/\\/g, "/");
    if (!rootOverride) {
      const session = await this._getSessionForFile(absPath);
      if (session) {
        try {
          const uri = session.syncDocument(absPath);
          const res = await session.sendRequest("textDocument/references", {
            textDocument: { uri },
            position: { line: Math.max(0, Number(line) - 1), character: Math.max(0, Number(character)) },
            context: { includeDeclaration: true },
          });
          if (Array.isArray(res) && res.length > 0) {
            return {
              path: relPath,
              engine: `lsp:${session.spec.bin}`,
              locations: res.slice(0, 60).map((loc) => ({
                path: path.relative(root, fileURLToPath(loc.uri)).replace(/\\/g, "/"),
                line: (loc.range?.start?.line ?? 0) + 1,
                character: (loc.range?.start?.character ?? 0) + 1,
              })),
            };
          }
        } catch {}
      }
    }

    const symbol = extractSymbolAt(absPath, line, character);
    return {
      path: relPath,
      symbol,
      engine: "symbol-graph-fallback",
      locations: fallbackSymbolSearch(root, symbol, "references"),
    };
  }

  dispose() {
    for (const session of this.sessions.values()) {
      session.stop();
    }
    this.sessions.clear();
  }
}
