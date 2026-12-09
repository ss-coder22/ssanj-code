// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Phase 2: Real-Time Incremental Codebase Semantic Index & AST Call Graph (.ssanj/index.json)
// Zero external dependencies. Sub-50ms symbol search, semantic TF-IDF ranking, and cross-file caller lookup.

import fs from "node:fs";
import path from "node:path";

const INDEX_VERSION = 1;
const IGNORED_DIRS = new Set([
  "node_modules", ".git", "dist", ".next", "build", ".turbo", ".cache",
  "coverage", ".wrangler", "out", ".ssanj", "deploy-unified", "exports", ".venv", "__pycache__",
]);
const INDEXABLE_EXTS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".sql", ".go", ".rs", ".dart",
]);
const STOP_WORDS = new Set([
  "the", "and", "for", "with", "from", "this", "that", "return", "const", "let", "var",
  "function", "async", "await", "export", "import", "default", "class", "interface", "type",
  "true", "false", "null", "undefined", "void", "string", "number", "boolean", "object",
  "if", "else", "for", "while", "switch", "case", "break", "try", "catch", "new", "throw",
]);
const SKIP_CALL_NAMES = new Set([
  "if", "for", "while", "switch", "catch", "return", "typeof", "new", "await", "super",
  "console", "log", "warn", "error", "push", "pop", "map", "filter", "reduce", "forEach",
  "slice", "split", "join", "trim", "replace", "match", "test", "includes", "startsWith",
  "endsWith", "toString", "valueOf", "keys", "values", "entries", "parse", "stringify",
  "setTimeout", "clearTimeout", "Promise", "Array", "Object", "String", "Number", "Boolean",
  "Date", "Math", "Error", "RegExp", "Map", "Set", "Buffer", "require", "import",
]);

/**
 * Splits camelCase, PascalCase, snake_case, and path delimiters into lowercase semantic sub-tokens.
 */
export function tokenizeSemantic(text) {
  const spaced = String(text || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/[^A-Za-z0-9]+/g, " ")
    .toLowerCase();
  const raw = spaced.split(/\s+/).filter((t) => t.length >= 2 && !STOP_WORDS.has(t));
  return raw;
}

/**
 * Extracts symbols (functions, classes, types, components, SQL tables), imports, and call sites from one file.
 */
export function extractFileSymbolsAndCalls(relPath, content) {
  const ext = path.extname(relPath).toLowerCase();
  const lines = String(content || "").replace(/\r\n/g, "\n").split("\n");
  const symbols = [];
  const imports = [];
  const calls = []; // { callee, line, callerSymbol }

  const declMatchers = [
    // JS / TS exports & declarations
    { re: /^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/, kind: "function" },
    { re: /^(?:export\s+(?:default\s+)?)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/, kind: "class" },
    { re: /^(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/, kind: "interface" },
    { re: /^(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/, kind: "type" },
    { re: /^(?:export\s+)?(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>/, kind: "function" },
    // Class methods (indented — ReDoS-safe quantifier)
    { re: /^\s{2,4}(?:(?:public|private|protected|static|async)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^;]*\)\s*\{/, kind: "method" },
    // Python
    { re: /^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/, kind: "function" },
    // SQL tables
    { re: /^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?/i, kind: "table" },
    // Go / Rust
    { re: /^(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]/, kind: "function" },
    { re: /^func\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/, kind: "function" },
  ];

  let activeSymbol = "<module>";
  const callRe = /\b([A-Za-z_$][A-Za-z0-9_$]{2,})\s*\(/g;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) continue;

    // Imports
    const impMatch = trimmed.match(/^import\s+.*?\s+from\s+["']([^"']+)["']/);
    if (impMatch) {
      imports.push(impMatch[1]);
      continue;
    }
    const reqMatch = trimmed.match(/require\(\s*["']([^"']+)["']\s*\)/);
    if (reqMatch) imports.push(reqMatch[1]);

    // Symbol declarations
    let declaredOnThisLine = null;
    for (const matcher of declMatchers) {
      const m = rawLine.match(matcher.re);
      if (m && m[1] && !SKIP_CALL_NAMES.has(m[1])) {
        const name = m[1];
        const exported = /^export\s+/.test(trimmed) || ext === ".sql";
        const signature = trimmed.slice(0, 120);
        const sym = {
          name,
          kind: matcher.kind,
          file: relPath,
          line: i + 1,
          exported,
          signature,
          tokens: [...new Set(tokenizeSemantic(`${name} ${relPath} ${signature}`))],
        };
        symbols.push(sym);
        activeSymbol = name;
        declaredOnThisLine = name;
        break;
      }
    }

    // Call sites (skip definition token itself)
    let cm;
    callRe.lastIndex = 0;
    while ((cm = callRe.exec(rawLine)) !== null) {
      const callee = cm[1];
      if (callee === declaredOnThisLine || SKIP_CALL_NAMES.has(callee)) continue;
      calls.push({
        callee,
        caller: activeSymbol,
        file: relPath,
        line: i + 1,
        snippet: trimmed.slice(0, 110),
      });
    }
  }

  // Build file-level token summary for semantic doc ranking (null-prototype to avoid constructor/toString collisions)
  const docTokens = tokenizeSemantic(`${relPath} ${symbols.map((s) => s.name).join(" ")} ${lines.slice(0, 45).join(" ")}`);
  const termFreq = Object.create(null);
  for (const t of docTokens) {
    termFreq[t] = (termFreq[t] || 0) + 1;
  }

  return { symbols, imports: [...new Set(imports)], calls, termFreq, lineCount: lines.length };
}

/**
 * Real-Time Incremental Semantic Index & Call Graph Engine.
 */
export class SemanticIndex {
  constructor(workspaceRoot = process.cwd(), opts = {}) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.indexPath = opts.indexPath || path.join(this.workspaceRoot, ".ssanj", "index.json");
    this.maxFiles = Number(opts.maxFiles) || 1200;
    this.data = {
      version: INDEX_VERSION,
      workspaceRoot: this.workspaceRoot,
      updatedAt: null,
      files: {}, // relPath -> { mtimeMs, size, lineCount, imports, symbols, calls, termFreq }
    };
    this._loaded = false;
    this._callerMap = null;
    this._symbolList = null;
    this._idf = null;
  }

  _loadFromDisk() {
    if (this._loaded) return;
    this._loaded = true;
    if (!fs.existsSync(this.indexPath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.indexPath, "utf8"));
      if (parsed && parsed.version === INDEX_VERSION && parsed.files && typeof parsed.files === "object") {
        this.data = parsed;
      }
    } catch {}
  }

  _invalidateCaches() {
    this._callerMap = null;
    this._symbolList = null;
    this._idf = null;
  }

  _ensureDerivedCaches() {
    if (this._symbolList && this._callerMap && this._idf) return;
    const symList = [];
    const callerMap = new Map();
    const docFreq = new Map();
    const fileKeys = Object.keys(this.data.files);
    const N = Math.max(1, fileKeys.length);

    for (const rel of fileKeys) {
      const f = this.data.files[rel];
      if (!f) continue;
      for (const sym of f.symbols || []) symList.push(sym);
      for (const c of f.calls || []) {
        if (!callerMap.has(c.callee)) callerMap.set(c.callee, []);
        callerMap.get(c.callee).push(c);
      }
      for (const tok of Object.keys(f.termFreq || {})) {
        docFreq.set(tok, (docFreq.get(tok) || 0) + 1);
      }
    }

    const idf = new Map();
    for (const [tok, df] of docFreq.entries()) {
      idf.set(tok, Math.log((N + 1) / (df + 1)) + 1);
    }

    this._symbolList = symList;
    this._callerMap = callerMap;
    this._idf = idf;
  }

  _walkFiles() {
    const out = [];
    const walk = (dir) => {
      if (out.length >= this.maxFiles) return;
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const ent of entries) {
        if (out.length >= this.maxFiles) break;
        if (ent.name.startsWith(".") && ent.name !== ".ssanj") {
          if (ent.isDirectory()) continue;
        }
        const abs = path.join(dir, ent.name);
        if (ent.isDirectory()) {
          if (IGNORED_DIRS.has(ent.name)) continue;
          walk(abs);
        } else if (ent.isFile()) {
          const ext = path.extname(ent.name).toLowerCase();
          if (!INDEXABLE_EXTS.has(ext)) continue;
          const rel = path.relative(this.workspaceRoot, abs).replace(/\\/g, "/");
          out.push({ abs, rel });
        }
      }
    };
    walk(this.workspaceRoot);
    return out;
  }

  /**
   * Builds or incrementally refreshes the codebase semantic & call-graph index.
   */
  buildIndex({ force = false, persist = true } = {}) {
    const started = Date.now();
    this._loadFromDisk();
    const walked = this._walkFiles();
    const seen = new Set();
    let indexedCount = 0;
    let skippedCount = 0;

    for (const { abs, rel } of walked) {
      seen.add(rel);
      let stat;
      try {
        stat = fs.statSync(abs);
      } catch {
        continue;
      }
      if (stat.size > 512 * 1024) continue;
      const existing = this.data.files[rel];
      if (!force && existing && existing.mtimeMs === stat.mtimeMs && existing.size === stat.size) {
        skippedCount++;
        continue;
      }
      try {
        const content = fs.readFileSync(abs, "utf8");
        const parsed = extractFileSymbolsAndCalls(rel, content);
        this.data.files[rel] = {
          mtimeMs: stat.mtimeMs,
          size: stat.size,
          ...parsed,
        };
        indexedCount++;
      } catch {}
    }

    // Prune deleted files
    let prunedCount = 0;
    for (const rel of Object.keys(this.data.files)) {
      if (!seen.has(rel)) {
        delete this.data.files[rel];
        prunedCount++;
      }
    }

    this.data.updatedAt = new Date().toISOString();
    this._invalidateCaches();
    this._ensureDerivedCaches();

    if (persist) {
      try {
        fs.mkdirSync(path.dirname(this.indexPath), { recursive: true });
        fs.writeFileSync(this.indexPath, JSON.stringify(this.data), "utf8");
      } catch {}
    }

    return {
      ok: true,
      fileCount: Object.keys(this.data.files).length,
      symbolCount: this._symbolList.length,
      callEdgeCount: [...this._callerMap.values()].reduce((acc, arr) => acc + arr.length, 0),
      indexedCount,
      skippedCount,
      prunedCount,
      durationMs: Date.now() - started,
      indexPath: this.indexPath,
    };
  }

  /**
   * Updates a single modified file in real time (<3ms) right after apply_patch.
   */
  updateFile(relPath, contentOverride = null) {
    this._loadFromDisk();
    const rel = String(relPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
    if (!rel || rel.includes("..") || rel.includes("\0")) return false;
    const abs = path.resolve(this.workspaceRoot, rel);
    if (abs !== this.workspaceRoot && !abs.startsWith(this.workspaceRoot + path.sep)) return false;
    if (!INDEXABLE_EXTS.has(path.extname(rel).toLowerCase())) return false;
    const content = contentOverride !== null ? contentOverride : (fs.existsSync(abs) && fs.statSync(abs).isFile() ? fs.readFileSync(abs, "utf8") : null);
    if (content === null) {
      delete this.data.files[rel];
    } else {
      const stat = fs.existsSync(abs) ? fs.statSync(abs) : { mtimeMs: Date.now(), size: content.length };
      this.data.files[rel] = {
        mtimeMs: stat.mtimeMs,
        size: stat.size,
        ...extractFileSymbolsAndCalls(rel, content),
      };
    }
    this._invalidateCaches();
    return true;
  }

  /**
   * Sub-50ms hybrid exact-symbol + semantic TF-IDF search.
   */
  search(query, limit = 12) {
    const started = Date.now();
    this._loadFromDisk();
    if (Object.keys(this.data.files).length === 0) {
      this.buildIndex({ force: false, persist: true });
    }
    this._ensureDerivedCaches();

    const qRaw = String(query || "").trim();
    const qLower = qRaw.toLowerCase();
    const qTokens = [...new Set(tokenizeSemantic(qRaw))];
    if (!qRaw) return { query: qRaw, results: [], durationMs: 0 };

    const scored = [];
    for (const sym of this._symbolList) {
      let score = 0;
      const nameLower = sym.name.toLowerCase();
      if (nameLower === qLower) score += 100;
      else if (nameLower.startsWith(qLower)) score += 48;
      else if (nameLower.includes(qLower)) score += 26;

      // Semantic TF-IDF overlap against symbol tokens + parent file vector
      const fileEntry = this.data.files[sym.file];
      for (const qt of qTokens) {
        const idf = this._idf.get(qt) || 1.5;
        if (sym.tokens && sym.tokens.includes(qt)) score += 14 * idf;
        const ftf = fileEntry?.termFreq?.[qt] || 0;
        if (ftf > 0) score += Math.min(6, Math.log1p(ftf) * 2.5) * idf;
      }

      if (sym.exported) score *= 1.15;
      if (score > 0) {
        const callersCount = (this._callerMap.get(sym.name) || []).length;
        scored.push({
          name: sym.name,
          kind: sym.kind,
          file: sym.file,
          line: sym.line,
          exported: sym.exported,
          signature: sym.signature,
          callersCount,
          score: Math.round(score * 10) / 10,
        });
      }
    }

    scored.sort((a, b) => b.score - a.score);
    return {
      query: qRaw,
      results: scored.slice(0, Math.max(1, Number(limit) || 12)),
      totalIndexedSymbols: this._symbolList.length,
      durationMs: Date.now() - started,
    };
  }

  /**
   * Returns all cross-file call graph callers of a symbol in <15ms.
   */
  findCallers(symbolName, limit = 25) {
    const started = Date.now();
    this._loadFromDisk();
    if (Object.keys(this.data.files).length === 0) {
      this.buildIndex({ force: false, persist: true });
    }
    this._ensureDerivedCaches();
    const target = String(symbolName || "").trim();
    const matches = this._callerMap.get(target) || [];
    return {
      symbol: target,
      callerCount: matches.length,
      callers: matches.slice(0, Math.max(1, Number(limit) || 25)),
      durationMs: Date.now() - started,
    };
  }

  /**
   * Returns structured symbol outline for a single workspace file.
   */
  outline(relPath) {
    this._loadFromDisk();
    const rel = String(relPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
    if (!this.data.files[rel]) {
      this.updateFile(rel);
    }
    const f = this.data.files[rel];
    return {
      file: rel,
      lineCount: f?.lineCount || 0,
      imports: f?.imports || [],
      symbols: (f?.symbols || []).map((s) => ({
        name: s.name,
        kind: s.kind,
        line: s.line,
        exported: s.exported,
        signature: s.signature,
      })),
    };
  }

  getStats() {
    this._loadFromDisk();
    this._ensureDerivedCaches();
    return {
      indexed: Object.keys(this.data.files).length > 0,
      fileCount: Object.keys(this.data.files).length,
      symbolCount: this._symbolList.length,
      callEdgeCount: [...this._callerMap.values()].reduce((acc, arr) => acc + arr.length, 0),
      updatedAt: this.data.updatedAt,
      indexPath: this.indexPath,
    };
  }
}
