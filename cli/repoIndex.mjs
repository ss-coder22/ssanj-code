/**
 * SSANJ Code — Project-Scoped, Content-Hash-Bound Atomic Repository Index & Retriever (Phase 04B).
 *
 * Features:
 * - Binds index strictly to realpath projectId, branch, HEAD, workspace alias map, and content SHA-256.
 * - Enforces root containment (rejecting escaping symlinks) and excludes build/vendor/node_modules/binaries.
 * - Extracts definitions, imports, re-exports, aliases, callers, and package boundaries (JS/TS/Python).
 * - Atomic save (temp file + rename) with corrupt/interrupted-cache recovery.
 * - Supports incremental refresh (detecting same-length edits, renames, deletions, branch/alias changes)
 *   and explicit incomplete-context reporting for missing workspace packages.
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const INDEX_SCHEMA_VERSION = 2;
const EXCLUDED_DIRS = new Set(["node_modules", ".git", "dist", "build", ".ssanj", "vendor", "__pycache__", ".next", "coverage"]);
const CODE_EXTS = new Set([".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".py", ".json"]);

export function sha256(bufOrStr) {
  return crypto.createHash("sha256").update(bufOrStr).digest("hex");
}

export function computeProjectId(workspaceRoot) {
  const real = fs.realpathSync(workspaceRoot);
  return sha256(real).slice(0, 24);
}

function safeGit(cwd, args) {
  try {
    return execFileSync("git", args, { cwd, encoding: "utf8", stdio: "pipe", timeout: 3000 }).trim();
  } catch {
    return "no-git";
  }
}

function readAliasMap(workspaceRoot) {
  const aliases = {};
  const tsconfigPath = path.join(workspaceRoot, "tsconfig.json");
  if (fs.existsSync(tsconfigPath)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(tsconfigPath, "utf8"));
      const pathsObj = cfg?.compilerOptions?.paths || {};
      for (const [k, arr] of Object.entries(pathsObj)) {
        if (Array.isArray(arr) && arr[0]) {
          aliases[k.replace(/\*$/, "")] = String(arr[0]).replace(/\*$/, "").replace(/^\.\//, "");
        }
      }
    } catch {}
  }
  return aliases;
}

function parseFileSymbols(relPath, content) {
  const defs = [];
  const imports = [];
  const reexports = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // JS/TS definitions
    const mFn = line.match(/^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class)\s+([A-Za-z_$][\w$]*)/);
    if (mFn) defs.push({ name: mFn[1], kind: line.includes("class") ? "class" : "function", line: i + 1 });
    const mConst = line.match(/^\s*export\s+(?:const|let|var|type|interface)\s+([A-Za-z_$][\w$]*)/);
    if (mConst) defs.push({ name: mConst[1], kind: "export_symbol", line: i + 1 });
    const mCjs = line.match(/^\s*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=/);
    if (mCjs) defs.push({ name: mCjs[1], kind: "cjs_export", line: i + 1 });
    // Python definitions
    const mPy = line.match(/^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_]\w*)/);
    if (mPy && relPath.endsWith(".py")) defs.push({ name: mPy[1], kind: "py_def", line: i + 1 });

    // Imports (ES static, type-only, side-effect, static dynamic, CommonJS require, Python relative/absolute)
    const mImp = line.match(/(?:import\s+(?:type\s+)?.*?from\s+|require\s*\(\s*)['"]([^'"]+)['"]/);
    if (mImp) imports.push(mImp[1]);
    const mSide = line.match(/^\s*import\s+['"]([^'"]+)['"]/);
    if (mSide) imports.push(mSide[1]);
    const mDyn = line.match(/\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/);
    if (mDyn) imports.push(mDyn[1]);
    if (relPath.endsWith(".py")) {
      const mPyRel = line.match(/^\s*from\s+(\.+[A-Za-z0-9_.]*)\s+import\b/);
      if (mPyRel) imports.push(`py:${mPyRel[1]}`);
      const mPyAbs = line.match(/^\s*(?:from|import)\s+([A-Za-z_][A-Za-z0-9_.]*)/);
      if (mPyAbs && !mPyRel) imports.push(`pyabs:${mPyAbs[1]}`);
    }

    // Re-exports (including type-only barrel re-exports)
    const mRe = line.match(/^\s*export\s+(?:type\s+)?(?:\*|\{[^}]+\})\s+from\s+['"]([^'"]+)['"]/);
    if (mRe) reexports.push(mRe[1]);
  }

  // Token bag for behavior/text fallback
  const tokens = [...new Set(content.toLowerCase().match(/[a-z][a-z0-9_]{2,}/g) || [])].slice(0, 120);
  return { defs, imports, reexports, tokens };
}

function walkWorkspace(workspaceRoot) {
  const realRoot = fs.realpathSync(workspaceRoot);
  const files = [];
  const excluded = { excludedDirs: 0, escapingSymlinks: 0, unsupportedExt: 0, binaries: 0 };

  function visit(dir) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      const abs = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) {
        try {
          const target = fs.realpathSync(abs);
          if (target !== realRoot && !target.startsWith(realRoot + path.sep)) {
            excluded.escapingSymlinks++;
            continue;
          }
        } catch {
          excluded.escapingSymlinks++;
          continue;
        }
      }
      if (ent.isDirectory()) {
        if (EXCLUDED_DIRS.has(ent.name)) {
          excluded.excludedDirs++;
          continue;
        }
        visit(abs);
        continue;
      }
      const ext = path.extname(ent.name).toLowerCase();
      if (!CODE_EXTS.has(ext)) {
        excluded.unsupportedExt++;
        continue;
      }
      const rel = path.relative(realRoot, abs).replace(/\\/g, "/");
      files.push({ rel, abs });
    }
  }

  visit(realRoot);
  files.sort((a, b) => a.rel.localeCompare(b.rel));
  return { files, excluded };
}

function detectMissingPackages(workspaceRoot) {
  const missing = [];
  const pkgPath = path.join(workspaceRoot, "package.json");
  if (!fs.existsSync(pkgPath)) return missing;
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    const wsList = Array.isArray(pkg.workspaces) ? pkg.workspaces : (pkg.workspaces?.packages || []);
    for (const w of wsList) {
      if (!w.includes("*")) {
        const abs = path.join(workspaceRoot, w);
        if (!fs.existsSync(abs) || fs.readdirSync(abs).length === 0) missing.push(w);
      }
    }
  } catch {}
  return missing;
}

function readWorkspacePackageMap(workspaceRoot, fileList) {
  const pkgMap = {};
  for (const rel of fileList) {
    if (!rel.endsWith("/package.json") && rel !== "package.json") continue;
    try {
      const j = JSON.parse(fs.readFileSync(path.join(workspaceRoot, rel), "utf8"));
      if (!j?.name) continue;
      const dir = path.posix.dirname(rel).replace(/^\.$/, "");
      const mainEntry =
        (typeof j.exports === "string" ? j.exports : j.exports?.["."]?.default || j.exports?.["."]?.import || j.exports?.["."]) ||
        j.module ||
        j.main ||
        "index.ts";
      const cleanEntry = String(mainEntry).replace(/^\.\//, "");
      pkgMap[j.name] = { dir, entry: dir ? path.posix.join(dir, cleanEntry) : cleanEntry };
    } catch {}
  }
  return pkgMap;
}

export function buildRepoIndex(workspaceRoot, { previousIndex = null, unsavedBuffers = null, signal = null } = {}) {
  const t0 = performance.now();
  const realRoot = fs.realpathSync(workspaceRoot);
  const projectId = computeProjectId(realRoot);
  const branch = safeGit(realRoot, ["rev-parse", "--abbrev-ref", "HEAD"]);
  const headSha = safeGit(realRoot, ["rev-parse", "HEAD"]);
  const aliases = readAliasMap(realRoot);
  const aliasDigest = sha256(JSON.stringify(aliases));
  const missingPackages = detectMissingPackages(realRoot);

  // If branch, project, or alias map changed, discard previous entries cleanly
  const canReusePrev =
    previousIndex &&
    previousIndex.schemaVersion === INDEX_SCHEMA_VERSION &&
    previousIndex.projectId === projectId &&
    previousIndex.branch === branch &&
    previousIndex.aliasDigest === aliasDigest;

  const prevFiles = canReusePrev ? (previousIndex.files || {}) : {};
  const { files: walked, excluded } = walkWorkspace(realRoot);
  const nextFiles = {};
  let reindexedCount = 0;
  let reusedCount = 0;
  let totalSourceBytes = 0;

  for (const { rel, abs } of walked) {
    if (signal?.aborted) {
      return { aborted: true, projectId, workspaceRoot: realRoot, recoveredPrevious: Boolean(previousIndex) };
    }
    const hasUnsaved = unsavedBuffers && Object.prototype.hasOwnProperty.call(unsavedBuffers, rel);
    let rawBuf;
    try {
      rawBuf = hasUnsaved ? Buffer.from(String(unsavedBuffers[rel]), "utf8") : fs.readFileSync(abs);
    } catch { continue; }
    // Skip binary files containing null bytes
    if (rawBuf.includes(0)) {
      excluded.binaries++;
      continue;
    }
    totalSourceBytes += rawBuf.length;
    const contentSha = sha256(rawBuf);
    const prev = prevFiles[rel];
    if (prev && prev.sha256 === contentSha) {
      nextFiles[rel] = prev;
      reusedCount++;
    } else {
      const content = rawBuf.toString("utf8");
      const parsed = parseFileSymbols(rel, content);
      nextFiles[rel] = {
        rel,
        sha256: contentSha,
        bytes: rawBuf.length,
        unsavedOverlay: Boolean(hasUnsaved),
        packageRoot: rel.includes("/") ? rel.split("/").slice(0, 2).join("/") : ".",
        isTest: /(?:^|\/)(?:__tests__|tests?|specs?)\/|\.(?:test|spec)\.[a-z]+$/i.test(rel),
        ...parsed,
      };
      reindexedCount++;
    }
  }

  // Build reverse caller graph (file -> files that import or reference its exports)
  const callersByFile = {};
  const reexportTargets = {};
  const fileList = Object.keys(nextFiles);
  const pkgMap = readWorkspacePackageMap(realRoot, fileList);
  for (const rel of fileList) {
    callersByFile[rel] = [];
    reexportTargets[rel] = [];
  }

  const resolveImportPath = (fromRel, imp) => {
    if (imp.startsWith("py:")) {
      const spec = imp.slice(3);
      const dots = spec.match(/^\.+/)?.[0].length || 1;
      const mod = spec.slice(dots).replace(/\./g, "/");
      let baseDir = path.posix.dirname(fromRel);
      for (let d = 1; d < dots; d++) baseDir = path.posix.dirname(baseDir);
      const cand = mod ? path.posix.normalize(path.posix.join(baseDir, mod)) : baseDir;
      return fileList.find((f) => f === `${cand}.py` || f === `${cand}/__init__.py`) || null;
    }
    if (imp.startsWith("pyabs:")) {
      const mod = imp.slice(6).replace(/\./g, "/");
      return fileList.find((f) => f === `${mod}.py` || f.endsWith(`/${mod}.py`) || f === `${mod}/__init__.py`) || null;
    }
    if (imp.startsWith(".")) {
      const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromRel), imp));
      const noJsExt = base.replace(/\.(?:mjs|cjs|js)$/, "");
      return (
        fileList.find(
          (f) =>
            f === base ||
            f === `${noJsExt}.ts` ||
            f === `${noJsExt}.tsx` ||
            f === `${noJsExt}.mjs` ||
            f === `${noJsExt}.js` ||
            f.startsWith(base + ".") ||
            f === `${base}/index.ts` ||
            f === `${base}/index.tsx` ||
            f === `${base}/index.mjs` ||
            f === `${base}/index.js`,
        ) || null
      );
    }
    // Workspace package map match (exact package or subpath)
    for (const [pkgName, info] of Object.entries(pkgMap)) {
      if (imp === pkgName) {
        const entryNoExt = info.entry.replace(/\.(?:mjs|cjs|js|ts)$/, "");
        const hit = fileList.find((f) => f === info.entry || f === `${entryNoExt}.ts` || f === `${entryNoExt}.mjs` || f === `${entryNoExt}.js`);
        if (hit) return hit;
      } else if (imp.startsWith(pkgName + "/")) {
        const sub = path.posix.join(info.dir, imp.slice(pkgName.length + 1));
        const hit = fileList.find((f) => f === sub || f.startsWith(sub + ".") || f === `${sub}/index.ts` || f === `${sub}/index.mjs` || f === `${sub}/index.js`);
        if (hit) return hit;
      }
    }
    // tsconfig alias match
    for (const [aliasPrefix, targetPrefix] of Object.entries(aliases)) {
      if (imp.startsWith(aliasPrefix)) {
        const mapped = targetPrefix + imp.slice(aliasPrefix.length);
        const hit = fileList.find(
          (f) =>
            f === mapped ||
            f.startsWith(mapped + ".") ||
            f === `${mapped}/index.ts` ||
            f === `${mapped}/index.mjs` ||
            f === `${mapped}/index.js`,
        );
        if (hit) return hit;
      }
    }
    return null;
  };

  for (const rel of fileList) {
    const rec = nextFiles[rel];
    for (const imp of rec.imports) {
      const resolved = resolveImportPath(rel, imp);
      if (resolved && resolved !== rel && !callersByFile[resolved].includes(rel)) {
        callersByFile[resolved].push(rel);
      }
    }
    for (const re of rec.reexports) {
      const resolved = resolveImportPath(rel, re);
      if (resolved && resolved !== rel) {
        if (!callersByFile[resolved].includes(rel)) callersByFile[resolved].push(rel);
        if (!reexportTargets[rel].includes(resolved)) reexportTargets[rel].push(resolved);
      }
    }
  }

  // Propagate barrel callers transitively (cycle-safe BFS!) so callers of index.ts reach exported target files
  for (const barrel of fileList) {
    if (reexportTargets[barrel].length === 0) continue;
    const visited = new Set([barrel]);
    const queue = [...reexportTargets[barrel]];
    while (queue.length > 0) {
      const target = queue.shift();
      if (visited.has(target)) continue;
      visited.add(target);
      for (const caller of callersByFile[barrel]) {
        if (caller !== target && !callersByFile[target].includes(caller)) {
          callersByFile[target].push(caller);
        }
      }
      for (const nextT of reexportTargets[target] || []) {
        if (!visited.has(nextT)) queue.push(nextT);
      }
    }
  }

  return {
    schemaVersion: INDEX_SCHEMA_VERSION,
    projectId,
    workspaceRoot: realRoot,
    branch,
    headSha,
    aliasDigest,
    aliases,
    incompleteContext: missingPackages.length > 0,
    missingPackages,
    fileCount: fileList.length,
    totalSourceBytes,
    excluded,
    buildMs: Math.round(performance.now() - t0),
    reindexedCount,
    reusedCount,
    files: nextFiles,
    callersByFile,
  };
}

export function saveIndexAtomic(workspaceRoot, indexObj) {
  const dir = path.join(workspaceRoot, ".ssanj");
  fs.mkdirSync(dir, { recursive: true });
  const target = path.join(dir, "repo-index.json");
  const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(indexObj), "utf8");
  fs.renameSync(tmp, target);
  return target;
}

export function loadIndexSafe(workspaceRoot) {
  const target = path.join(workspaceRoot, ".ssanj", "repo-index.json");
  if (!fs.existsSync(target)) return { ok: false, reason: "missing", index: null };
  try {
    const parsed = JSON.parse(fs.readFileSync(target, "utf8"));
    if (parsed?.schemaVersion !== INDEX_SCHEMA_VERSION || parsed?.projectId !== computeProjectId(workspaceRoot)) {
      return { ok: false, reason: "schema_or_project_mismatch", index: null };
    }
    return { ok: true, reason: null, index: parsed };
  } catch {
    return { ok: false, reason: "corrupt_json", index: null };
  }
}

/**
 * Query the repository index with project isolation, package scoping, caller expansion,
 * and explicit no-answer detection.
 */
export function queryRepoIndex(index, { query, packageHint = null, includeCallers = true, topK = 5 } = {}) {
  const t0 = performance.now();
  const q = String(query || "").trim();
  const qLower = q.toLowerCase();
  const qTerms = [...new Set(qLower.match(/[a-z0-9_]{2,}/g) || [])];

  const scored = [];
  for (const [rel, rec] of Object.entries(index.files || {})) {
    let score = 0;
    const relLower = rel.toLowerCase();

    if (packageHint && relLower.includes(packageHint.toLowerCase())) score += 8;
    if (relLower === qLower || relLower.endsWith("/" + qLower)) score += 30;

    for (const d of rec.defs || []) {
      const dn = d.name.toLowerCase();
      if (dn === qLower || qTerms.includes(dn)) score += 25;
      else if (qTerms.some((t) => dn.includes(t) && t.length >= 4)) score += 10;
    }

    for (const t of qTerms) {
      if (relLower.includes(t)) score += 6;
      if ((rec.tokens || []).includes(t)) score += 3;
    }

    if (score > 0) {
      scored.push({ rel, score, defs: rec.defs, callers: index.callersByFile?.[rel] || [], isTest: rec.isTest, sha256: rec.sha256 });
    }
  }

  scored.sort((a, b) => b.score - a.score || a.rel.localeCompare(b.rel));
  const top = scored.slice(0, topK);

  // Expand direct callers if requested, ranking callers that actually reference query terms first!
  const rawCallers = includeCallers ? [...new Set(top.flatMap((x) => x.callers || []))] : [];
  const expandedCallers = rawCallers
    .map((cRel) => {
      const rec = index.files?.[cRel];
      const toks = rec?.tokens || [];
      let cScore = 0;
      if (toks.includes(qLower)) cScore += 20;
      for (const t of qTerms) {
        if (toks.includes(t)) cScore += 8;
        if (cRel.toLowerCase().includes(t)) cScore += 4;
      }
      return { cRel, cScore };
    })
    .sort((a, b) => b.cScore - a.cScore || a.cRel.localeCompare(b.cRel))
    .slice(0, topK)
    .map((x) => x.cRel);

  return {
    projectId: index.projectId,
    query: q,
    noAnswer: top.length === 0,
    incompleteContext: Boolean(index.incompleteContext),
    missingPackages: index.missingPackages || [],
    topCandidates: top,
    expandedCallers,
    queryMs: Number((performance.now() - t0).toFixed(2)),
  };
}
