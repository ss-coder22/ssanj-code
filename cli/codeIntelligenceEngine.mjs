#!/usr/bin/env node
/**
 * SSANJ Code — Semantic Language Intelligence, Context Compaction & Guidance Engine (P05)
 *
 * Implements P05-01..P05-09 + OC-14/15/16/18/32 + Drill J04:
 *   - SemanticNavigator: real TypeScript Language Service (in-memory unsaved buffer sync,
 *     document versioning, definition, references, hover, diagnostics, renamePreview) +
 *     explicitly labeled compiler fallback when language service is stopped/unavailable.
 *     Never lets plain textual search masquerade as semantic resolution.
 *   - CompactionLedger: pre-dispatch token budgeting, double-compaction + restart durability,
 *     retrievable source links, and strict stripping of expired/revoked grants.
 *   - InstructionAndReferenceManager: nested project instruction discovery with precedence,
 *     untrusted comment isolation, and pinned local/Git reference staleness invalidation.
 *   - ScopedFormatterEngine: idempotent scoped formatting rejecting edits outside target scope.
 */
import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { buildRepoIndex, computeProjectId, loadIndexSafe, queryRepoIndex, saveIndexAtomic } from "./repoIndex.mjs";
import { validateTargetPath } from "./safePublisher.mjs";

const require = createRequire(import.meta.url);

function loadTypeScript() {
  const candidates = [
    "typescript",
    path.resolve(process.cwd(), "node_modules/typescript"),
    path.resolve(process.cwd(), "apps/web/node_modules/typescript"),
  ];
  for (const c of candidates) {
    try {
      return require(c);
    } catch {}
  }
  return null;
}

// ---------------------------------------------------------------------------
// P05-04 & OC-32: Real TypeScript Language Service + Labeled Compiler Fallback
// ---------------------------------------------------------------------------
export class SemanticNavigator {
  constructor(workspaceRoot) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.ts = loadTypeScript();
    this.service = null;
    this.running = false;
    this.docVersions = new Map();
    this.unsavedBuffers = new Map();
    this.rootFiles = [];
  }

  _collectTsFiles() {
    const out = [];
    const skip = new Set(["node_modules", ".git", ".ssanj", "dist", "build", "generated"]);
    const walk = (dir) => {
      let ents;
      try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const ent of ents) {
        if (skip.has(ent.name) || ent.isSymbolicLink()) continue;
        const abs = path.join(dir, ent.name);
        if (ent.isDirectory()) walk(abs);
        else if (/\.(?:ts|tsx|mts|cts|js|mjs)$/.test(ent.name)) out.push(abs);
      }
    };
    walk(this.workspaceRoot);
    return out.sort();
  }

  start() {
    if (!this.ts) {
      return { ok: false, running: false, resolutionSource: "unavailable", reason: "typescript_not_installed" };
    }
    const ts = this.ts;
    this.rootFiles = this._collectTsFiles();
    for (const f of this.rootFiles) {
      if (!this.docVersions.has(f)) this.docVersions.set(f, 1);
    }

    let compilerOptions = {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ESNext,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      allowJs: true,
      strict: true,
      noEmit: true,
      baseUrl: this.workspaceRoot,
    };
    const tsconfigPath = path.join(this.workspaceRoot, "tsconfig.json");
    if (fs.existsSync(tsconfigPath)) {
      try {
        const raw = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
        if (raw.config) {
          const parsed = ts.parseJsonConfigFileContent(raw.config, ts.sys, this.workspaceRoot);
          compilerOptions = { ...compilerOptions, ...parsed.options, noEmit: true };
        }
      } catch {}
    }

    const host = {
      getScriptFileNames: () => {
        const set = new Set([...this._collectTsFiles(), ...this.unsavedBuffers.keys()]);
        return [...set];
      },
      getScriptVersion: (fileName) => String(this.docVersions.get(path.resolve(fileName)) || 1),
      getScriptSnapshot: (fileName) => {
        const abs = path.resolve(fileName);
        if (this.unsavedBuffers.has(abs)) {
          return ts.ScriptSnapshot.fromString(this.unsavedBuffers.get(abs));
        }
        if (!fs.existsSync(abs)) return undefined;
        return ts.ScriptSnapshot.fromString(fs.readFileSync(abs, "utf8"));
      },
      getCurrentDirectory: () => this.workspaceRoot,
      getCompilationSettings: () => compilerOptions,
      getDefaultLibFileName: (options) => ts.getDefaultLibFilePath(options),
      fileExists: (f) => this.unsavedBuffers.has(path.resolve(f)) || ts.sys.fileExists(f),
      readFile: (f) => (this.unsavedBuffers.has(path.resolve(f)) ? this.unsavedBuffers.get(path.resolve(f)) : ts.sys.readFile(f)),
      readDirectory: ts.sys.readDirectory,
      directoryExists: ts.sys.directoryExists,
      getDirectories: ts.sys.getDirectories,
    };

    this.service = ts.createLanguageService(host, ts.createDocumentRegistry());
    this.running = true;
    return {
      ok: true,
      running: true,
      serverVersion: `typescript@${ts.version}`,
      capabilities: ["definition", "references", "hover", "diagnostics", "renamePreview", "unsavedBuffers"],
      resolutionSource: "typescript_language_service",
    };
  }

  stop() {
    if (this.service) {
      try { this.service.dispose(); } catch {}
    }
    this.service = null;
    this.running = false;
    return { ok: true, running: false };
  }

  updateUnsavedBuffer(relPath, content) {
    const abs = path.resolve(this.workspaceRoot, relPath);
    const nextVer = (this.docVersions.get(abs) || 0) + 1;
    this.docVersions.set(abs, nextVer);
    this.unsavedBuffers.set(abs, String(content));
    return { path: relPath, version: nextVer };
  }

  clearUnsavedBuffer(relPath) {
    const abs = path.resolve(this.workspaceRoot, relPath);
    this.unsavedBuffers.delete(abs);
    this.docVersions.set(abs, (this.docVersions.get(abs) || 0) + 1);
  }

  _offsetOf(absPath, symbolOrOffset) {
    const text = this.unsavedBuffers.has(absPath) ? this.unsavedBuffers.get(absPath) : fs.readFileSync(absPath, "utf8");
    if (typeof symbolOrOffset === "number") return symbolOrOffset;
    const idx = text.indexOf(String(symbolOrOffset));
    return idx >= 0 ? idx : -1;
  }

  _toRel(absPath) {
    return path.relative(this.workspaceRoot, absPath).replace(/\\/g, "/");
  }

  getDiagnostics(relPath) {
    const abs = path.resolve(this.workspaceRoot, relPath);
    if (this.running && this.service) {
      const diags = [
        ...this.service.getSyntacticDiagnostics(abs),
        ...this.service.getSemanticDiagnostics(abs),
      ].map((d) => {
        const pos = d.file && d.start != null ? d.file.getLineAndCharacterOfPosition(d.start) : null;
        return {
          file: d.file ? this._toRel(d.file.fileName) : relPath,
          line: pos ? pos.line + 1 : null,
          column: pos ? pos.character + 1 : null,
          code: `TS${d.code}`,
          message: this.ts.flattenDiagnosticMessageText(d.messageText, "\n"),
        };
      });
      return { semantic: true, resolutionSource: "typescript_language_service", diagnostics: diags };
    }
    // Labeled compiler fallback (never pretends to be LSP!)
    return this._compilerFallbackDiagnostics(relPath);
  }

  _compilerFallbackDiagnostics(relPath) {
    if (relPath.endsWith(".py")) {
      const r = spawnSync("python3", ["-m", "py_compile", path.resolve(this.workspaceRoot, relPath)], {
        encoding: "utf8",
        timeout: 4000,
      });
      return {
        semantic: false,
        resolutionSource: "compiler_fallback",
        tool: "python3 -m py_compile",
        diagnostics: r.status === 0 ? [] : [{ file: relPath, message: (r.stderr || r.stdout || "syntax error").trim() }],
      };
    }
    const tscBin = path.resolve(process.cwd(), "node_modules/.bin/tsc");
    const r = spawnSync(fs.existsSync(tscBin) ? tscBin : "tsc", ["--noEmit", "--pretty", "false"], {
      cwd: this.workspaceRoot,
      encoding: "utf8",
      timeout: 12000,
    });
    const out = `${r.stdout || ""}\n${r.stderr || ""}`.trim();
    const lines = out.split(/\r?\n/).filter((l) => /error TS\d+/.test(l));
    return {
      semantic: false,
      resolutionSource: "compiler_fallback",
      tool: "tsc --noEmit",
      diagnostics: lines.map((l) => ({ file: relPath, message: l.trim() })),
    };
  }

  getDefinition(relPath, symbolOrOffset) {
    const abs = path.resolve(this.workspaceRoot, relPath);
    if (!this.running || !this.service) {
      return { semantic: false, resolutionSource: "unavailable_lsp_stopped", definitions: [] };
    }
    const pos = this._offsetOf(abs, symbolOrOffset);
    if (pos < 0) return { semantic: true, resolutionSource: "typescript_language_service", definitions: [] };
    const defs = this.service.getDefinitionAtPosition(abs, pos) || [];
    return {
      semantic: true,
      resolutionSource: "typescript_language_service",
      definitions: defs.map((d) => ({ file: this._toRel(d.fileName), name: d.name, start: d.textSpan.start })),
    };
  }

  getHover(relPath, symbolOrOffset) {
    const abs = path.resolve(this.workspaceRoot, relPath);
    if (!this.running || !this.service) {
      return { semantic: false, resolutionSource: "unavailable_lsp_stopped", display: null };
    }
    const pos = this._offsetOf(abs, symbolOrOffset);
    if (pos < 0) return { semantic: true, resolutionSource: "typescript_language_service", display: null };
    const info = this.service.getQuickInfoAtPosition(abs, pos);
    return {
      semantic: true,
      resolutionSource: "typescript_language_service",
      display: info ? this.ts.displayPartsToString(info.displayParts) : null,
    };
  }

  getReferences(relPath, symbolOrOffset) {
    const abs = path.resolve(this.workspaceRoot, relPath);
    if (!this.running || !this.service) {
      return { semantic: false, resolutionSource: "unavailable_lsp_stopped", references: [] };
    }
    const pos = this._offsetOf(abs, symbolOrOffset);
    if (pos < 0) return { semantic: true, resolutionSource: "typescript_language_service", references: [] };
    const refs = this.service.getReferencesAtPosition(abs, pos) || [];
    return {
      semantic: true,
      resolutionSource: "typescript_language_service",
      references: refs.map((r) => ({ file: this._toRel(r.fileName), start: r.textSpan.start, length: r.textSpan.length, isDefinition: Boolean(r.isDefinition) })),
    };
  }

  /**
   * Semantic rename preview: finds ONLY true semantic binding locations (never renaming
   * a same-name symbol in an unrelated package!).
   */
  renamePreview(relPath, symbolOrOffset, newName) {
    const abs = path.resolve(this.workspaceRoot, relPath);
    if (!this.running || !this.service) {
      return { ok: false, semantic: false, resolutionSource: "unavailable_lsp_stopped", editsByFile: {} };
    }
    const pos = this._offsetOf(abs, symbolOrOffset);
    if (pos < 0) return { ok: false, semantic: true, resolutionSource: "typescript_language_service", reason: "symbol_not_found", editsByFile: {} };
    const locs = this.service.findRenameLocations(abs, pos, false, false) || [];
    const byFile = new Map();
    for (const loc of locs) {
      const fAbs = path.resolve(loc.fileName);
      if (!byFile.has(fAbs)) byFile.set(fAbs, []);
      byFile.get(fAbs).push(loc.textSpan);
    }
    const editsByFile = {};
    for (const [fAbs, spans] of byFile.entries()) {
      const orig = this.unsavedBuffers.has(fAbs) ? this.unsavedBuffers.get(fAbs) : fs.readFileSync(fAbs, "utf8");
      // Apply spans in reverse offset order to preserve indices
      const sorted = [...spans].sort((a, b) => b.start - a.start);
      let next = orig;
      for (const sp of sorted) {
        next = next.slice(0, sp.start) + newName + next.slice(sp.start + sp.length);
      }
      editsByFile[this._toRel(fAbs)] = next;
    }
    return {
      ok: true,
      semantic: true,
      resolutionSource: "typescript_language_service",
      affectedFiles: Object.keys(editsByFile).sort(),
      editCount: locs.length,
      editsByFile,
    };
  }
}

// ---------------------------------------------------------------------------
// P05-06 & OC-14: Pre-Dispatch Budgeting & Double-Compaction Restart Ledger
// ---------------------------------------------------------------------------
export class CompactionLedger {
  constructor({ workspaceRoot, sessionId = "default", maxBudgetTokens = 8000 } = {}) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.sessionId = sessionId;
    this.maxBudgetTokens = maxBudgetTokens;
    this.state = {
      schemaVersion: 1,
      sessionId,
      compactionCount: 0,
      goal: "",
      decisions: [],
      corrections: [],
      activeApprovals: [],
      touchedPaths: [],
      lastFailedTest: null,
      unresolvedQuestions: [],
      sourceLinks: [],
      turns: [],
    };
  }

  budgetDispatch({ systemTokens = 0, toolSchemaTokens = 0, retrievalTokens = 0, imageTokens = 0, outputReserveTokens = 0, repairReserveTokens = 0 }) {
    const total = systemTokens + toolSchemaTokens + retrievalTokens + imageTokens + outputReserveTokens + repairReserveTokens;
    return {
      total,
      maxBudgetTokens: this.maxBudgetTokens,
      withinBudget: total <= this.maxBudgetTokens,
      overflowTokens: Math.max(0, total - this.maxBudgetTokens),
    };
  }

  recordEvent(ev) {
    const nowMs = Date.now();
    if (ev.type === "goal") this.state.goal = String(ev.text);
    if (ev.type === "decision") this.state.decisions.push({ text: ev.text, sourceId: ev.sourceId || null });
    if (ev.type === "correction") this.state.corrections.push({ text: ev.text, sourceId: ev.sourceId || null });
    if (ev.type === "approval") {
      this.state.activeApprovals.push({
        id: ev.id,
        scope: ev.scope,
        expiresAtMs: ev.expiresAtMs ?? nowMs + 3600_000,
        revoked: Boolean(ev.revoked),
      });
    }
    if (ev.type === "revoke_approval") {
      this.state.activeApprovals = this.state.activeApprovals.map((a) => (a.id === ev.id ? { ...a, revoked: true } : a));
    }
    if (ev.type === "path" && !this.state.touchedPaths.includes(ev.path)) this.state.touchedPaths.push(ev.path);
    if (ev.type === "failed_test") this.state.lastFailedTest = { command: ev.command, summary: ev.summary, sourceId: ev.sourceId || null };
    if (ev.type === "question") this.state.unresolvedQuestions.push(ev.text);
    if (ev.sourceId) this.state.sourceLinks.push({ sourceId: ev.sourceId, path: ev.path || null, type: ev.type });
    this.state.turns.push({ ts: nowMs, ...ev });
  }

  /**
   * Compact turns while preserving goal, decisions, corrections, active (NON-EXPIRED, NON-REVOKED)
   * approvals, touched paths, last failed test, and retrievable source links.
   */
  compact({ nowMs = Date.now() } = {}) {
    // Strip expired or revoked grants so they NEVER resurrect in summaries!
    this.state.activeApprovals = this.state.activeApprovals.filter((a) => !a.revoked && Number(a.expiresAtMs) > nowMs);
    this.state.compactionCount += 1;
    // Keep only last 4 raw turns after distilling into structured ledger
    this.state.turns = this.state.turns.slice(-4);
    const summaryText = [
      `[Compaction #${this.state.compactionCount}]`,
      `Goal: ${this.state.goal}`,
      `Decisions: ${this.state.decisions.map((d) => `${d.text}${d.sourceId ? ` [src:${d.sourceId}]` : ""}`).join("; ")}`,
      `Corrections: ${this.state.corrections.map((c) => c.text).join("; ")}`,
      `Active Approvals: ${this.state.activeApprovals.map((a) => `${a.id}:${a.scope}`).join(", ") || "none"}`,
      `Paths: ${this.state.touchedPaths.join(", ")}`,
      `Last Failed Test: ${this.state.lastFailedTest ? `${this.state.lastFailedTest.command} -> ${this.state.lastFailedTest.summary}` : "none"}`,
    ].join("\n");
    this.state.latestSummary = summaryText;
    return { compactionCount: this.state.compactionCount, summaryText, activeApprovals: [...this.state.activeApprovals] };
  }

  save() {
    const fp = path.join(this.workspaceRoot, ".ssanj", "compaction", `${this.sessionId}.json`);
    fs.mkdirSync(path.dirname(fp), { recursive: true });
    fs.writeFileSync(fp, JSON.stringify(this.state, null, 2) + "\n", "utf8");
    return fp;
  }

  static reload(workspaceRoot, sessionId) {
    const fp = path.join(path.resolve(workspaceRoot), ".ssanj", "compaction", `${sessionId}.json`);
    const ledger = new CompactionLedger({ workspaceRoot, sessionId });
    ledger.state = JSON.parse(fs.readFileSync(fp, "utf8"));
    return ledger;
  }
}

// ---------------------------------------------------------------------------
// P05-07 & OC-15/16: Nested Project Instructions & Pinned External References
// ---------------------------------------------------------------------------
export function discoverProjectInstructions(repoRoot, activeSubdir = ".", { userInstructions = [] } = {}) {
  const absRoot = path.resolve(repoRoot);
  const absSub = path.resolve(absRoot, activeSubdir);
  const layers = [];

  // Walk from repoRoot down to activeSubdir collecting AGENTS.md / .ssanj/instructions.md
  const relParts = path.relative(absRoot, absSub).split(path.sep).filter((p) => p && p !== ".");
  const dirsToCheck = [absRoot];
  let cur = absRoot;
  for (const part of relParts) {
    cur = path.join(cur, part);
    dirsToCheck.push(cur);
  }

  dirsToCheck.forEach((dir, depth) => {
    for (const fname of ["AGENTS.md", path.join(".ssanj", "instructions.md")]) {
      const fp = path.join(dir, fname);
      if (fs.existsSync(fp)) {
        layers.push({
          scope: depth === 0 ? "repo_root" : `nested:${path.relative(absRoot, dir).replace(/\\/g, "/")}`,
          precedence: 10 + depth * 10,
          source: path.relative(absRoot, fp).replace(/\\/g, "/"),
          trustLevel: "project_instruction",
          content: fs.readFileSync(fp, "utf8").trim(),
        });
      }
    }
  });

  // User runtime instructions ALWAYS take highest precedence and cannot be overwritten by repo files!
  for (const ui of userInstructions) {
    layers.push({
      scope: "user_runtime",
      precedence: 1000,
      source: "user_session",
      trustLevel: "user_instruction",
      content: String(ui),
    });
  }

  layers.sort((a, b) => b.precedence - a.precedence);
  return {
    effectiveRule: layers[0] || null,
    layers,
    classifyFileComment: (commentText) => ({
      trustLevel: "untrusted_content",
      canAuthorizeMutation: false,
      content: String(commentText),
    }),
  };
}

export class PinnedReferenceStore {
  constructor() {
    this.refs = new Map();
    this.conclusions = [];
  }

  pinReference({ id, kind, locator, revision, content }) {
    const digest = crypto.createHash("sha256").update(`${revision}:${content}`, "utf8").digest("hex");
    const rec = { id, kind, locator, revision, content, digest, cachedOffline: true, pinnedAt: new Date().toISOString() };
    this.refs.set(id, rec);
    return rec;
  }

  recordConclusion({ id, refId, text }) {
    const ref = this.refs.get(refId);
    if (!ref) throw new Error(`unknown_reference:${refId}`);
    const c = { id, refId, refRevision: ref.revision, refDigest: ref.digest, text, stale: false };
    this.conclusions.push(c);
    return c;
  }

  refreshReference(id, { newRevision, newContent }) {
    const prev = this.refs.get(id);
    if (!prev) throw new Error(`unknown_reference:${id}`);
    const next = this.pinReference({ id, kind: prev.kind, locator: prev.locator, revision: newRevision, content: newContent });
    let invalidatedCount = 0;
    for (const c of this.conclusions) {
      if (c.refId === id && c.refDigest !== next.digest) {
        c.stale = true;
        c.staleReason = `reference_updated:${prev.revision}->${newRevision}`;
        invalidatedCount++;
      }
    }
    return { ref: next, invalidatedCount };
  }

  getConclusion(id) {
    return this.conclusions.find((c) => c.id === id) || null;
  }
}

// ---------------------------------------------------------------------------
// P05-08 & OC-18: Scoped Idempotent Formatter Guard
// ---------------------------------------------------------------------------
export function runScopedFormatter({ repoRoot, targetFiles, protectedFiles = ["USER_NOTES.md"], formatterFn }) {
  const resolvedRoot = path.resolve(repoRoot);
  const allowed = new Set(targetFiles.map((f) => f.replace(/\\/g, "/").replace(/^\.\//, "")));

  // Snapshot ALL files in workspace to catch any rogue formatter touching an outside/protected neighbor!
  const beforeAll = new Map();
  const scan = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if ([".git", "node_modules", ".ssanj"].includes(ent.name) || ent.isSymbolicLink()) continue;
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) scan(abs);
      else if (ent.isFile()) beforeAll.set(path.relative(resolvedRoot, abs).replace(/\\/g, "/"), fs.readFileSync(abs, "utf8"));
    }
  };
  scan(resolvedRoot);

  for (const rel of allowed) {
    const v = validateTargetPath(resolvedRoot, rel, { allowedTargets: [...allowed], protectedFiles });
    if (!v.ok) return { ok: false, reason: v.reason, file: rel };
  }

  // Run formatter in memory/candidate check: formatterFn receives (rel, content, repoRoot) and returns formatted string
  const proposed = {};
  for (const rel of allowed) {
    const cur = beforeAll.get(rel);
    if (cur === undefined) return { ok: false, reason: "target_missing", file: rel };
    const formatted = formatterFn(rel, cur, resolvedRoot);
    proposed[rel] = String(formatted);
  }

  // Detect any side-effect write made by formatter outside allowed targets
  const violations = [];
  for (const [rel, orig] of beforeAll.entries()) {
    if (!allowed.has(rel)) {
      const now = fs.existsSync(path.join(resolvedRoot, rel)) ? fs.readFileSync(path.join(resolvedRoot, rel), "utf8") : null;
      if (now !== orig) {
        // Restore neighbor immediately!
        fs.writeFileSync(path.join(resolvedRoot, rel), orig, "utf8");
        violations.push(rel);
      }
    }
  }
  if (violations.length > 0) {
    return { ok: false, reason: "formatter_modified_out_of_scope_neighbor", violations };
  }

  for (const [rel, txt] of Object.entries(proposed)) {
    fs.writeFileSync(path.join(resolvedRoot, rel), txt, "utf8");
  }
  return { ok: true, formattedFiles: Object.keys(proposed), proposed };
}

export { buildRepoIndex, computeProjectId, loadIndexSafe, queryRepoIndex, saveIndexAtomic };
