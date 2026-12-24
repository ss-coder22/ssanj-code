#!/usr/bin/env node
/**
 * SSANJ Code — Cross-Session Project Memory (P1.1: Protect Pillar)
 * Persists architectural decisions, invariants, and protected-file rules in `.ssanj/memory.json`
 * and checks proposed patches against stored rules before any edit lands.
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export const MEMORY_REL_PATH = path.join(".ssanj", "memory.json");

function defaultStore() {
  return {
    schemaVersion: 1,
    updatedAt: new Date().toISOString(),
    decisions: [],
  };
}

export function loadProjectMemory(repoRoot) {
  const filePath = path.join(repoRoot, MEMORY_REL_PATH);
  if (!fs.existsSync(filePath)) return defaultStore();
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (parsed && parsed.schemaVersion === 1 && Array.isArray(parsed.decisions)) {
      return parsed;
    }
  } catch {}
  return defaultStore();
}

export function saveProjectMemory(repoRoot, store) {
  const filePath = path.join(repoRoot, MEMORY_REL_PATH);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const next = {
    schemaVersion: 1,
    updatedAt: new Date().toISOString(),
    decisions: Array.isArray(store.decisions) ? store.decisions : [],
  };
  fs.writeFileSync(filePath, JSON.stringify(next, null, 2) + "\n", "utf8");
  return next;
}

/**
 * Record an architectural decision or protection rule across sessions.
 * @param {string} repoRoot
 * @param {{ title: string, rationale: string, scopePaths?: string[], forbidPatterns?: string[], requirePatterns?: string[], protectedFiles?: string[], severity?: 'block'|'warn' }} entry
 */
export function recordDecision(repoRoot, entry) {
  const store = loadProjectMemory(repoRoot);
  const id = `dec_${crypto.createHash("sha256").update(`${entry.title}|${Date.now()}`).digest("hex").slice(0, 10)}`;
  const record = {
    id,
    title: String(entry.title || "").trim(),
    rationale: String(entry.rationale || "").trim(),
    scopePaths: Array.isArray(entry.scopePaths) ? entry.scopePaths : [],
    forbidPatterns: Array.isArray(entry.forbidPatterns) ? entry.forbidPatterns : [],
    requirePatterns: Array.isArray(entry.requirePatterns) ? entry.requirePatterns : [],
    protectedFiles: Array.isArray(entry.protectedFiles) ? entry.protectedFiles : [],
    severity: entry.severity === "warn" ? "warn" : "block",
    createdAt: new Date().toISOString(),
  };
  const scopeSig = (paths) => JSON.stringify([...(Array.isArray(paths) ? paths : [])].map((p) => String(p).replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "")).sort());
  const recScopeSig = scopeSig(record.scopePaths);
  const deduped = store.decisions.filter((d) => !(d.title === record.title && scopeSig(d.scopePaths) === recScopeSig));
  deduped.push(record);
  saveProjectMemory(repoRoot, { ...store, decisions: deduped });
  return record;
}

/**
 * Evaluate proposed file edits `{ [relPath]: newContent }` against all stored cross-session rules.
 */
export function checkPatchAgainstMemory(repoRoot, proposedFiles) {
  const store = loadProjectMemory(repoRoot);
  const violations = [];

  for (const [rawRel, content] of Object.entries(proposedFiles || {})) {
    const rel = rawRel.replace(/\\/g, "/").replace(/^\.\//, "");
    const text = String(content ?? "");
    for (const dec of store.decisions) {
      if (dec.protectedFiles.some((pf) => pf.replace(/\\/g, "/") === rel)) {
        violations.push({
          decisionId: dec.id,
          title: dec.title,
          severity: dec.severity,
          file: rel,
          reason: `Protected file '${rel}' cannot be modified (${dec.rationale})`,
        });
        continue;
      }
      const inScope =
        dec.scopePaths.length === 0 ||
        dec.scopePaths.some((sp) => {
          const normScope = sp.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
          return normScope === "" || rel === normScope || rel.startsWith(`${normScope}/`);
        });
      if (!inScope) continue;

      for (const pat of dec.forbidPatterns) {
        if (new RegExp(pat, "m").test(text)) {
          violations.push({
            decisionId: dec.id,
            title: dec.title,
            severity: dec.severity,
            file: rel,
            reason: `Matched forbidden pattern /${pat}/ (${dec.rationale})`,
          });
        }
      }
      for (const reqPat of dec.requirePatterns) {
        if (!new RegExp(reqPat, "m").test(text)) {
          violations.push({
            decisionId: dec.id,
            title: dec.title,
            severity: dec.severity,
            file: rel,
            reason: `Missing required invariant /${reqPat}/ (${dec.rationale})`,
          });
        }
      }
    }
  }

  return {
    ok: !violations.some((v) => v.severity === "block"),
    violations,
    decisionsChecked: store.decisions.length,
  };
}

export function formatMemoryContextForPrompt(repoRoot) {
  const store = loadProjectMemory(repoRoot);
  if (store.decisions.length === 0) return "";
  const lines = store.decisions.map(
    (d) => `- [${d.severity.toUpperCase()}] ${d.title}: ${d.rationale}${d.protectedFiles.length ? ` (protected: ${d.protectedFiles.join(", ")})` : ""}`,
  );
  return `Project Memory (Protected Decisions):\n${lines.join("\n")}`;
}
