// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Zero-dependency file glob and text grep engine for SSANJ Code CLI & Swarm.
// Uses ripgrep (rg) when available and transparently falls back to pure Node.js
// when rg is missing (Windows/macOS/Linux/WSL) so agents are never blind.

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const SKIP_DIRS = new Set([".git", "node_modules", ".ssanj", "dist", "build", ".next", "coverage", ".turbo", ".cache"]);
const SECRET_FILE_RE = /(?:^|\/)(?:\.env(?:\.[^/]+)?|.*\.pem|.*\.key|.*\.p12|.*\.pfx|id_rsa|id_ed25519)$/i;
const RG_SECRET_EXCLUDES = [
  "--glob", "!.env",
  "--glob", "!.env.*",
  "--glob", "!**/.env",
  "--glob", "!**/.env.*",
  "--glob", "!*.pem",
  "--glob", "!**/*.pem",
  "--glob", "!*.key",
  "--glob", "!**/*.key",
  "--glob", "!*.p12",
  "--glob", "!**/*.p12",
  "--glob", "!*.pfx",
  "--glob", "!**/*.pfx",
  "--glob", "!id_rsa",
  "--glob", "!**/id_rsa",
  "--glob", "!id_ed25519",
  "--glob", "!**/id_ed25519",
  "--glob", "!.git/**",
  "--glob", "!node_modules/**",
];

let rgAvailableCache = null;

export function hasRipgrep() {
  if (rgAvailableCache !== null) return rgAvailableCache;
  try {
    const probe = spawnSync("rg", ["--version"], { encoding: "utf8", timeout: 2000 });
    rgAvailableCache = probe.status === 0 && !probe.error;
  } catch {
    rgAvailableCache = false;
  }
  return rgAvailableCache;
}

function globToRegex(rawPattern) {
  const pat = String(rawPattern || "*").replace(/\\/g, "/").replace(/^\.\//, "").trim();
  if (!pat || pat === "*" || pat === "**" || pat === "**/*") return { re: /.*/, matchBasename: false };
  const matchBasename = !pat.includes("/");
  let rx = "^";
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i];
    if (ch === "*") {
      if (pat[i + 1] === "*") {
        if (pat[i + 2] === "/") {
          rx += "(?:.*/)?";
          i += 2;
        } else {
          rx += ".*";
          i += 1;
        }
      } else {
        rx += "[^/]*";
      }
    } else if (ch === "?") {
      rx += "[^/]";
    } else if (ch === "{") {
      const end = pat.indexOf("}", i + 1);
      if (end > i) {
        const alts = pat
          .slice(i + 1, end)
          .split(",")
          .map((a) => a.replace(/[.+^$|()\[\]\\]/g, "\\$&"))
          .join("|");
        rx += "(?:" + alts + ")";
        i = end;
      } else {
        rx += "\\{";
      }
    } else if (/[.+^$|()\[\]\\]/.test(ch)) {
      rx += "\\" + ch;
    } else {
      rx += ch;
    }
  }
  rx += "$";
  return { re: new RegExp(rx, "i"), matchBasename };
}

function walkFiles(baseRoot, maxFiles = 8000) {
  const out = [];
  const stack = [""];
  while (stack.length > 0 && out.length < maxFiles) {
    const relDir = stack.pop();
    const absDir = relDir ? path.join(baseRoot, relDir) : baseRoot;
    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        stack.push(relDir ? relDir + "/" + ent.name : ent.name);
      } else if (ent.isFile()) {
        const rel = relDir ? relDir + "/" + ent.name : ent.name;
        if (!SECRET_FILE_RE.test(rel)) {
          out.push(rel);
          if (out.length >= maxFiles) break;
        }
      }
    }
  }
  return out;
}

export function globFiles(baseRoot, pattern = "*", { limit = 80 } = {}) {
  const pat = String(pattern || "*").trim() || "*";
  if (hasRipgrep()) {
    const res = spawnSync("rg", ["--files", "--hidden", "--glob", pat, ...RG_SECRET_EXCLUDES], {
      cwd: baseRoot,
      encoding: "utf8",
      timeout: 5000,
    });
    if (!res.error && res.status !== null && (res.status === 0 || res.status === 1)) {
      const lines = String(res.stdout || "")
        .trim()
        .split(/\r?\n/)
        .map((l) => l.replace(/\\/g, "/"))
        .filter((l) => l && !SECRET_FILE_RE.test(l) && !SKIP_DIRS.has(l.split("/")[0]))
        .slice(0, limit);
      return { engine: "ripgrep", files: lines, output: lines.join("\n") || "(no matching files)" };
    }
  }
  const { re, matchBasename } = globToRegex(pat);
  const all = walkFiles(baseRoot);
  const matched = [];
  for (const rel of all) {
    const target = matchBasename ? path.posix.basename(rel) : rel;
    if (re.test(target) || re.test(rel)) {
      matched.push(rel);
      if (matched.length >= limit) break;
    }
  }
  return { engine: "node-fs", files: matched, output: matched.join("\n") || "(no matching files)" };
}

export function grepText(baseRoot, query, { maxPerFile = 25, maxTotal = 80, maxChars = 4000 } = {}) {
  const q = String(query || "").trim();
  if (!q) return { engine: "node-fs", output: "(empty query)" };
  if (hasRipgrep()) {
    const args = ["-n", "--max-count", String(maxPerFile), ...RG_SECRET_EXCLUDES, "--", q, "."];
    let res = spawnSync("rg", args, { cwd: baseRoot, encoding: "utf8", timeout: 5000 });
    if (!res.error && res.status === 2) {
      res = spawnSync("rg", ["-F", ...args], { cwd: baseRoot, encoding: "utf8", timeout: 5000 });
    }
    if (!res.error && res.status !== null && (res.status === 0 || res.status === 1)) {
      const out = String(res.stdout || "").trim().slice(0, maxChars) || "(no matches)";
      return { engine: "ripgrep", output: out };
    }
  }

  let matcher = null;
  try {
    const re = new RegExp(q);
    matcher = (line) => re.test(line);
  } catch {
    matcher = (line) => line.includes(q);
  }

  const hits = [];
  const files = walkFiles(baseRoot);
  for (const rel of files) {
    const abs = path.join(baseRoot, rel);
    let stat;
    try {
      stat = fs.statSync(abs);
    } catch {
      continue;
    }
    if (stat.size > 1024 * 1024) continue;
    let buf;
    try {
      buf = fs.readFileSync(abs);
    } catch {
      continue;
    }
    // Skip binary files
    if (buf.subarray(0, 4096).includes(0)) continue;
    const text = buf.toString("utf8");
    const lines = text.split(/\r?\n/);
    let fileHits = 0;
    for (let i = 0; i < lines.length; i++) {
      if (matcher(lines[i])) {
        hits.push(`${rel}:${i + 1}: ${lines[i].trim().slice(0, 220)}`);
        fileHits++;
        if (fileHits >= maxPerFile || hits.length >= maxTotal) break;
      }
    }
    if (hits.length >= maxTotal) break;
  }

  const out = hits.join("\n").slice(0, maxChars) || "(no matches)";
  return { engine: "node-fs", output: out };
}
