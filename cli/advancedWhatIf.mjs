#!/usr/bin/env node
/**
 * SSANJ Code — Advanced What If Engine for Arbitrary Real-World Git Repositories (P1.3: Predict Pillar)
 *
 * Works on ANY git repo without hardcoded repo structure:
 *  1. Reads actual modified/untracked files via `git status --porcelain` (or explicit changedFiles).
 *  2. Scans source files (.ts, .tsx, .js, .mjs, .cjs, .py) to build a real reverse-import dependency graph.
 *  3. Computes direct + transitive blast radius (up to depth 3), impacted test files, and risk tier.
 *  4. Checks proposed changes against cross-session Project Memory (`cli/projectMemory.mjs`).
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { checkPatchAgainstMemory } from "./projectMemory.mjs";

const SOURCE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"]);
const IGNORE_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", "__pycache__", ".venv", "coverage"]);

function walkSourceFiles(rootDir, maxFiles = 2500) {
  const out = [];
  const stack = [rootDir];
  while (stack.length > 0 && out.length < maxFiles) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (out.length >= maxFiles) break;
      if (IGNORE_DIRS.has(ent.name)) continue;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        stack.push(full);
      } else if (SOURCE_EXTS.has(path.extname(ent.name))) {
        out.push(path.relative(rootDir, full).replace(/\\/g, "/"));
      }
    }
  }
  return out;
}

function extractImports(relFile, content) {
  const dir = path.posix.dirname(relFile);
  const imports = [];
  // JS/TS import/export/require/side-effect/dynamic-import relative paths
  const jsRe = /(?:import\s+[^;"']*?\s+from\s+|export\s+[^;"']*?\s+from\s+|(?:import|require)\s*\(\s*|import\s+)["'](\.[^"']+)["']/g;
  let m;
  while ((m = jsRe.exec(content)) !== null) {
    const resolved = path.posix.normalize(path.posix.join(dir, m[1]));
    imports.push(resolved);
  }
  // Python relative/local imports
  if (relFile.endsWith(".py")) {
    const pyRe = /^\s*(?:from\s+(\.*(?:[a-zA-Z0-9_.]+)?)\s+import|import\s+([a-zA-Z0-9_.]+))/gm;
    while ((m = pyRe.exec(content)) !== null) {
      const raw = m[1] || m[2] || "";
      const dotMatch = /^(\.+)(.*)$/.exec(raw);
      if (dotMatch) {
        const levelsUp = dotMatch[1].length - 1;
        let baseDir = dir;
        for (let k = 0; k < levelsUp; k++) baseDir = path.posix.dirname(baseDir);
        const rest = dotMatch[2].replace(/\./g, "/");
        const resolved = path.posix.normalize(path.posix.join(baseDir, rest));
        if (resolved && resolved !== ".") imports.push(resolved);
      } else {
        const mod = raw.replace(/\./g, "/");
        if (mod) imports.push(mod);
      }
    }
  }
  return imports;
}

function stripExt(p) {
  return p.replace(/\.(ts|tsx|js|jsx|mjs|cjs|py)$/, "").replace(/\/index$/, "");
}

function isTestFile(rel) {
  return /(?:__tests__|\.test\.|\.spec\.|_test\.py$|test_[^/]+\.py$)/i.test(rel);
}

export function analyzeRepoWhatIf(repoRoot, options = {}) {
  const t0 = performance.now();
  let changedFiles = Array.isArray(options.changedFiles) ? options.changedFiles : null;
  if (!changedFiles) {
    try {
      const status = execFileSync("git", ["-C", repoRoot, "status", "--porcelain"], {
        encoding: "utf8",
        timeout: 8000,
      });
      changedFiles = status
        .split(/\r?\n/)
        .map((l) => l.slice(3).trim().replace(/^"|"$/g, ""))
        .filter(Boolean)
        .map((f) => f.replace(/\\/g, "/"));
    } catch {
      changedFiles = [];
    }
  }

  const allFiles = walkSourceFiles(repoRoot, options.maxFiles || 2500);
  const byStem = new Map();
  for (const f of allFiles) {
    const stem = stripExt(f);
    if (!byStem.has(stem)) byStem.set(stem, []);
    byStem.get(stem).push(f);
  }

  // Build reverse dependency graph: targetFile -> Set(importers)
  const reverseDeps = new Map();
  for (const f of allFiles) {
    let text = "";
    try {
      text = fs.readFileSync(path.join(repoRoot, f), "utf8");
    } catch {
      continue;
    }
    for (const rawImp of extractImports(f, text)) {
      const stem = stripExt(rawImp);
      const targets = byStem.get(stem) || [];
      for (const tgt of targets) {
        if (!reverseDeps.has(tgt)) reverseDeps.set(tgt, new Set());
        reverseDeps.get(tgt).add(f);
      }
    }
  }

  // BFS blast radius up to depth 3
  const impacted = new Set();
  const impactedTests = new Set();
  const queue = changedFiles.map((f) => ({ f, depth: 0 }));
  const visited = new Set(changedFiles);

  while (queue.length > 0) {
    const { f, depth } = queue.shift();
    if (isTestFile(f)) impactedTests.add(f);
    if (depth >= 3) continue;
    for (const dep of reverseDeps.get(f) || []) {
      if (!visited.has(dep)) {
        visited.add(dep);
        impacted.add(dep);
        if (isTestFile(dep)) impactedTests.add(dep);
        queue.push({ f: dep, depth: depth + 1 });
      }
    }
  }

  // Check Project Memory rules on changed files
  const proposedMap = {};
  for (const f of changedFiles) {
    const full = path.join(repoRoot, f);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) {
      try {
        proposedMap[f] = fs.readFileSync(full, "utf8");
      } catch {}
    }
  }
  const memoryAudit = checkPatchAgainstMemory(repoRoot, proposedMap);

  const blastCount = impacted.size;
  const riskLevel =
    !memoryAudit.ok || blastCount >= 25
      ? "high"
      : blastCount >= 5 || changedFiles.length >= 10
        ? "medium"
        : "low";

  return {
    repoRoot,
    scannedFiles: allFiles.length,
    changedFilesCount: changedFiles.length,
    changedFiles: changedFiles.slice(0, 30),
    impactedDependentsCount: blastCount,
    impactedDependents: [...impacted].slice(0, 30),
    impactedTestsCount: impactedTests.size,
    impactedTests: [...impactedTests].slice(0, 30),
    memoryAudit,
    riskLevel,
    elapsedMs: Math.round(performance.now() - t0),
  };
}

if (process.argv[1] && process.argv[1].endsWith("advancedWhatIf.mjs")) {
  const target = process.argv[2] || process.cwd();
  console.log(JSON.stringify(analyzeRepoWhatIf(target), null, 2));
}
