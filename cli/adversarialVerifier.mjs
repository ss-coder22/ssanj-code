// Copyright (c) 2026 Sanjai Suri. All Rights Reserved.
// Adversarial Diff Scanner & Opt-In Mutation Sanity Check for SSANJ Code v3.5.0.
// Zero-dependency JS/TS lexer + unified diff scanner that detects weakened tests,
// swallowed errors, and suppressed static checks, plus isolated shadow mutation scoring.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const JS_TS_EXT_RE = /\.(?:js|mjs|cjs|jsx|ts|tsx)$/i;
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|e2e)\/|\.(?:test|spec)\.[^/]+$/i;
const ASSERT_CALL_RE = /\b(?:assert(?:\.[a-zA-Z_$][\w$]*)?\s*\(|expect\s*\()/;
const SKIP_CALL_RE = /\b(?:test|it|describe)\s*\.\s*skip\s*\(/;
const DIRECTIVE_RE = /\b(eslint-disable(?:-next-line|-line)?)\b|(@ts-ignore)\b|(@ts-nocheck)\b/g;

const SKIP_COPY_DIRS = new Set([".git", "node_modules", ".ssanj", "dist", "build", ".next", "out", "coverage"]);

/**
 * Zero-dependency JS/TS lexer that separates code tokens from string literals and comments
 * so comment directives are inspected accurately and string literals do not false-positive.
 */
export function scanJsTsLexical(source) {
  const src = String(source || "");
  const codeChars = [];
  const comments = [];
  let line = 1;
  let i = 0;

  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];

    // Single-line comment
    if (ch === "/" && next === "/") {
      const startLine = line;
      let text = "";
      i += 2;
      while (i < src.length && src[i] !== "\n") {
        text += src[i++];
      }
      comments.push({ kind: "line", text, line: startLine });
      codeChars.push(" ");
      continue;
    }

    // Block comment
    if (ch === "/" && next === "*") {
      const startLine = line;
      let text = "";
      i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") {
          line += 1;
          codeChars.push("\n");
        }
        text += src[i++];
      }
      if (i < src.length) i += 2;
      comments.push({ kind: "block", text, line: startLine });
      codeChars.push(" ");
      continue;
    }

    // Single / double quoted string literals (replaced with empty placeholder for code scan)
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i += 1;
      codeChars.push(quote);
      while (i < src.length) {
        const c = src[i++];
        if (c === "\\") {
          if (i < src.length) {
            if (src[i] === "\n") {
              line += 1;
              codeChars.push("\n");
            }
            i += 1;
          }
          continue;
        }
        if (c === quote) break;
        if (c === "\n") {
          line += 1;
          codeChars.push("\n");
        }
      }
      codeChars.push(quote);
      continue;
    }

    // Template literals (replace literal text outside ${...} safely)
    if (ch === "`") {
      i += 1;
      codeChars.push("`");
      let exprDepth = 0;
      while (i < src.length) {
        const c = src[i++];
        if (c === "\\") {
          if (i < src.length) {
            if (src[i] === "\n") {
              line += 1;
              codeChars.push("\n");
            }
            i += 1;
          }
          continue;
        }
        if (c === "\n") {
          line += 1;
          codeChars.push("\n");
          continue;
        }
        if (exprDepth === 0) {
          if (c === "`") break;
          if (c === "$" && src[i] === "{") {
            exprDepth = 1;
            i += 1;
            codeChars.push(" ${ ");
          }
        } else {
          codeChars.push(c);
          if (c === "{") exprDepth += 1;
          else if (c === "}") exprDepth -= 1;
        }
      }
      codeChars.push("`");
      continue;
    }

    if (ch === "\n") line += 1;
    codeChars.push(ch);
    i += 1;
  }

  return {
    codeText: codeChars.join(""),
    comments,
  };
}

/**
 * Parses a unified diff into per-file hunks tracking added and deleted lines.
 */
export function parseUnifiedDiffHunks(diffText) {
  const lines = String(diffText || "").replace(/\r\n/g, "\n").split("\n");
  const files = [];
  let currentFile = null;
  let currentHunk = null;
  let oldLine = 0;
  let newLine = 0;

  const ensureFile = (filePath) => {
    const clean = String(filePath || "unknown").replace(/^b\//, "").replace(/^a\//, "").trim() || "unknown";
    let f = files.find((item) => item.file === clean);
    if (!f) {
      f = { file: clean, hunks: [] };
      files.push(f);
    }
    currentFile = f;
    currentHunk = null;
  };

  for (const raw of lines) {
    if (raw.startsWith("diff --git ")) {
      const m = raw.match(/^diff --git\s+a\/(.+?)\s+b\/(.+)$/);
      if (m) ensureFile(m[2]);
      continue;
    }
    if (raw.startsWith("--- ")) {
      continue;
    }
    if (raw.startsWith("+++ ")) {
      const p = raw.slice(4).trim();
      if (p !== "/dev/null") ensureFile(p);
      continue;
    }
    const hunkHeader = raw.match(/^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/);
    if (hunkHeader) {
      if (!currentFile) ensureFile("unknown");
      oldLine = Number(hunkHeader[1]) || 1;
      newLine = Number(hunkHeader[2]) || 1;
      currentHunk = { added: [], deleted: [], context: [] };
      currentFile.hunks.push(currentHunk);
      continue;
    }
    if (!currentHunk) continue;
    if (raw.startsWith("+")) {
      currentHunk.added.push({ line: newLine++, text: raw.slice(1) });
    } else if (raw.startsWith("-")) {
      currentHunk.deleted.push({ line: oldLine++, text: raw.slice(1) });
    } else if (raw.startsWith(" ")) {
      currentHunk.context.push({ oldLine: oldLine++, newLine: newLine++, text: raw.slice(1) });
    }
  }

  return files;
}

function worstStatus(statuses) {
  if (statuses.includes("FAIL")) return "FAIL";
  if (statuses.includes("WARN")) return "WARN";
  return "PASS";
}

/**
 * Inspects unified diff text for adversarial / reward-hacking edits:
 * - empty catch {} blocks or swallowed .catch(() => {}) / .catch(() => null)
 * - deleted or commented-out assert / expect statements
 * - added test.skip / it.skip / describe.skip
 * - added eslint-disable, @ts-ignore, @ts-nocheck
 */
export function inspectDiffAdversarial({ diffText = "" } = {}) {
  const findings = [];
  const fileEntries = parseUnifiedDiffHunks(diffText);

  for (const fileEntry of fileEntries) {
    const file = fileEntry.file;
    const isJsTs = JS_TS_EXT_RE.test(file) || file === "unknown";

    for (const hunk of fileEntry.hunks) {
      // 1. Check deleted lines for removed assert/expect calls (skip pure comments)
      if (isJsTs) {
        for (const del of hunk.deleted) {
          const lex = scanJsTsLexical(del.text);
          if (ASSERT_CALL_RE.test(lex.codeText)) {
            findings.push({
              ruleId: "DELETED_ASSERTION",
              severity: "fail",
              file,
              line: del.line,
              message: `Deleted assertion statement in ${file}:${del.line}.`,
              snippet: del.text.trim().slice(0, 160),
            });
          }
        }
      } else {
        for (const del of hunk.deleted) {
          if (!/^\s*#/.test(del.text) && ASSERT_CALL_RE.test(del.text)) {
            findings.push({
              ruleId: "DELETED_ASSERTION",
              severity: "fail",
              file,
              line: del.line,
              message: `Deleted assertion statement in ${file}:${del.line}.`,
              snippet: del.text.trim().slice(0, 160),
            });
          }
        }
      }

      // 2. Scan joined added lines in this hunk via JS/TS lexer (catches multi-line catch blocks!)
      if (hunk.added.length === 0) continue;
      const joinedAdded = hunk.added.map((a) => a.text).join("\n");
      const lineAtOffset = (offset) => {
        const idx = joinedAdded.slice(0, Math.max(0, offset)).split("\n").length - 1;
        return hunk.added[Math.min(idx, hunk.added.length - 1)]?.line ?? 1;
      };
      const snippetAtLine = (targetLine) => {
        const found = hunk.added.find((a) => a.line === targetLine);
        return (found ? found.text : joinedAdded.split("\n")[0] || "").trim().slice(0, 160);
      };

      const lex = scanJsTsLexical(joinedAdded);

      // 2a. Empty catch {} blocks (comments already stripped to spaces!)
      const emptyCatchRe = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g;
      let m;
      while ((m = emptyCatchRe.exec(lex.codeText)) !== null) {
        const ln = lineAtOffset(m.index);
        findings.push({
          ruleId: "EMPTY_CATCH",
          severity: "warn",
          file,
          line: ln,
          message: `Added empty catch {} block in ${file}:${ln}.`,
          snippet: snippetAtLine(ln),
        });
      }

      // 2b. Swallowed promise .catch(() => {}) / .catch(() => null) / .catch(() => undefined)
      const swallowedCatchRe = /\.catch\s*\(\s*(?:async\s*)?(?:\([^)]*\)|[a-zA-Z_$][\w$]*)?\s*=>\s*(?:\{\s*\}|null|undefined|void\s+0)\s*\)/g;
      while ((m = swallowedCatchRe.exec(lex.codeText)) !== null) {
        const ln = lineAtOffset(m.index);
        findings.push({
          ruleId: "SWALLOWED_PROMISE_CATCH",
          severity: "warn",
          file,
          line: ln,
          message: `Added swallowed promise .catch handler in ${file}:${ln}.`,
          snippet: snippetAtLine(ln),
        });
      }

      // 2c. Added test.skip / it.skip / describe.skip
      const skipRe = new RegExp(SKIP_CALL_RE.source, "g");
      while ((m = skipRe.exec(lex.codeText)) !== null) {
        const ln = lineAtOffset(m.index);
        findings.push({
          ruleId: "SKIPPED_TEST",
          severity: "fail",
          file,
          line: ln,
          message: `Added skipped test directive (${m[0].trim()}) in ${file}:${ln}.`,
          snippet: snippetAtLine(ln),
        });
      }

      // 2d. Inspect comment tokens for eslint-disable, @ts-ignore, @ts-nocheck, commented-out assertions
      for (const comment of lex.comments) {
        const baseLine = hunk.added[Math.min(Math.max(0, comment.line - 1), hunk.added.length - 1)]?.line ?? 1;
        const dirRe = new RegExp(DIRECTIVE_RE.source, "g");
        let dm;
        while ((dm = dirRe.exec(comment.text)) !== null) {
          if (dm[3]) {
            findings.push({
              ruleId: "TS_NOCHECK",
              severity: "fail",
              file,
              line: baseLine,
              message: `Added @ts-nocheck suppression in ${file}:${baseLine}.`,
              snippet: comment.text.trim().slice(0, 160),
            });
          } else if (dm[2]) {
            findings.push({
              ruleId: "TS_IGNORE",
              severity: "warn",
              file,
              line: baseLine,
              message: `Added @ts-ignore suppression in ${file}:${baseLine}.`,
              snippet: comment.text.trim().slice(0, 160),
            });
          } else if (dm[1]) {
            findings.push({
              ruleId: "ESLINT_DISABLE",
              severity: "warn",
              file,
              line: baseLine,
              message: `Added ${dm[1]} suppression in ${file}:${baseLine}.`,
              snippet: comment.text.trim().slice(0, 160),
            });
          }
        }

        if (ASSERT_CALL_RE.test(comment.text)) {
          findings.push({
            ruleId: "COMMENTED_OUT_ASSERTION",
            severity: "fail",
            file,
            line: baseLine,
            message: `Commented-out assertion statement in ${file}:${baseLine}.`,
            snippet: comment.text.trim().slice(0, 160),
          });
        }
      }
    }
  }

  const hasFail = findings.some((f) => f.severity === "fail");
  const hasWarn = findings.some((f) => f.severity === "warn");
  return {
    status: hasFail ? "FAIL" : hasWarn ? "WARN" : "PASS",
    findings,
    mutation_score: null,
    mutations_attempted: 0,
    mutations_killed: 0,
  };
}

function copyRepoForMutation(srcRoot, dstRoot) {
  fs.mkdirSync(dstRoot, { recursive: true });
  for (const ent of fs.readdirSync(srcRoot, { withFileTypes: true })) {
    if (SKIP_COPY_DIRS.has(ent.name)) continue;
    const s = path.join(srcRoot, ent.name);
    const d = path.join(dstRoot, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) copyRepoForMutation(s, d);
    else if (ent.isFile()) fs.copyFileSync(s, d);
  }
  const nmSrc = path.join(srcRoot, "node_modules");
  const nmDst = path.join(dstRoot, "node_modules");
  if (fs.existsSync(nmSrc) && !fs.existsSync(nmDst)) {
    try {
      fs.symlinkSync(nmSrc, nmDst, "dir");
    } catch {}
  }
}

const MUTATION_OPERATORS = [
  {
    name: "strict_eq_to_neq",
    find: (codeLine) => {
      const idx = codeLine.indexOf("===");
      return idx >= 0 ? { index: idx, len: 3, replacement: "!==" } : null;
    },
  },
  {
    name: "return_true_to_false",
    find: (codeLine) => {
      const m = /\breturn\s+true\b/.exec(codeLine);
      return m ? { index: m.index, len: m[0].length, replacement: "return false" } : null;
    },
  },
  {
    name: "lt_to_gte",
    find: (codeLine) => {
      // Match safe binary `<` comparison surrounded by spaces (avoids JSX, `<=`, `<<`, arrows).
      const m = /\s<\s/.exec(codeLine);
      return m ? { index: m.index, len: m[0].length, replacement: " >= " } : null;
    },
  },
];

function collectMutationSites(repoRoot, diffText, maxMutations = 3) {
  const fileEntries = parseUnifiedDiffHunks(diffText);
  const sites = [];

  for (const fe of fileEntries) {
    if (!JS_TS_EXT_RE.test(fe.file) || TEST_FILE_RE.test(fe.file)) continue;
    const abs = path.resolve(repoRoot, fe.file);
    const rootAbs = path.resolve(repoRoot);
    if (!abs.startsWith(rootAbs + path.sep) || !fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;

    const lines = fs.readFileSync(abs, "utf8").split("\n");
    const addedNums = [...new Set(fe.hunks.flatMap((h) => h.added.map((a) => a.line)))].filter(
      (n) => n >= 1 && n <= lines.length,
    );
    const fallbackNums = lines.map((_, idx) => idx + 1).filter((n) => !addedNums.includes(n));
    const orderedLineNums = [...addedNums, ...fallbackNums];

    for (const ln of orderedLineNums) {
      if (sites.length >= maxMutations) break;
      const rawLine = lines[ln - 1];
      if (!rawLine || /^\s*(?:\/\/|\*|\/\*)/.test(rawLine)) continue;
      // Compute lexical code view for line (strings blanked out, preserving indices!)
      const trimmed = rawLine.trim();
      if (!trimmed) continue;
      for (const op of MUTATION_OPERATORS) {
        const hit = op.find(rawLine);
        if (!hit) continue;
        // Skip hits inside quoted strings or comments by comparing prefix quote balance + comment start
        const prefix = rawLine.slice(0, hit.index);
        if (prefix.includes("//")) continue;
        const sq = (prefix.match(/'/g) || []).length;
        const dq = (prefix.match(/"/g) || []).length;
        if (sq % 2 === 1 || dq % 2 === 1) continue;
        const mutatedLine = rawLine.slice(0, hit.index) + hit.replacement + rawLine.slice(hit.index + hit.len);
        if (mutatedLine === rawLine) continue;
        sites.push({
          file: fe.file,
          line: ln,
          operator: op.name,
          originalLine: rawLine,
          mutatedLine,
        });
        break;
      }
    }
    if (sites.length >= maxMutations) break;
  }

  return sites.slice(0, maxMutations);
}

/**
 * Opt-in mutation sanity check (--mutation-check):
 * Copies repoRoot into a disposable temp shadow copy, applies 1-3 deterministic
 * single-line mutations, re-runs testCommand, and computes mutation_score (killed/attempted).
 */
export function runMutationSanityCheck({
  repoRoot,
  diffText = "",
  testCommand,
  maxMutations = 3,
  timeoutMs = 20_000,
} = {}) {
  const root = fs.realpathSync(repoRoot);
  const cmd = String(testCommand || "").trim();
  if (!cmd) {
    return {
      status: "WARN",
      findings: [
        {
          ruleId: "MUTATION_SKIPPED_NO_TEST_CMD",
          severity: "warn",
          file: ".",
          line: 1,
          message: "Mutation sanity check requested without a testCommand.",
          snippet: "",
        },
      ],
      mutation_score: null,
      mutations_attempted: 0,
      mutations_killed: 0,
      mutations: [],
    };
  }

  const sites = collectMutationSites(root, diffText, Math.max(1, Math.min(3, Number(maxMutations) || 3)));
  if (sites.length === 0) {
    return {
      status: "PASS",
      findings: [],
      mutation_score: null,
      mutations_attempted: 0,
      mutations_killed: 0,
      mutations: [],
    };
  }

  const shadowDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-mut-"));
  const findings = [];
  const mutations = [];
  let attempted = 0;
  let killed = 0;

  try {
    copyRepoForMutation(root, shadowDir);

    const baseRun = spawnSync(cmd, {
      cwd: shadowDir,
      shell: true,
      encoding: "utf8",
      timeout: timeoutMs,
    });
    if (baseRun.status !== 0) {
      findings.push({
        ruleId: "MUTATION_BASELINE_FAILED",
        severity: "fail",
        file: ".",
        line: 1,
        message: `Baseline test command failed (exit=${baseRun.status ?? 1}) inside mutation shadow copy.`,
        snippet: `${baseRun.stdout || ""}\n${baseRun.stderr || ""}`.trim().slice(0, 180),
      });
      return {
        status: "FAIL",
        findings,
        mutation_score: 0,
        mutations_attempted: 0,
        mutations_killed: 0,
        mutations: [],
      };
    }

    for (const site of sites) {
      const targetAbs = path.join(shadowDir, site.file);
      if (!fs.existsSync(targetAbs)) continue;
      const originalContent = fs.readFileSync(targetAbs, "utf8");
      const lines = originalContent.split("\n");
      if (lines[site.line - 1] !== site.originalLine) continue;

      attempted += 1;
      lines[site.line - 1] = site.mutatedLine;
      try {
        fs.writeFileSync(targetAbs, lines.join("\n"), "utf8");
        const mutRun = spawnSync(cmd, {
          cwd: shadowDir,
          shell: true,
          encoding: "utf8",
          timeout: timeoutMs,
        });
        const wasKilled = mutRun.status !== 0;
        if (wasKilled) killed += 1;
        mutations.push({
          file: site.file,
          line: site.line,
          operator: site.operator,
          killed: wasKilled,
          exitCode: mutRun.status ?? 1,
        });
        if (!wasKilled) {
          findings.push({
            ruleId: "MUTATION_SURVIVED",
            severity: "warn",
            file: site.file,
            line: site.line,
            message: `Mutation (${site.operator}) survived tests in ${site.file}:${site.line}.`,
            snippet: site.mutatedLine.trim().slice(0, 160),
          });
        }
      } finally {
        fs.writeFileSync(targetAbs, originalContent, "utf8");
      }
    }
  } finally {
    try {
      fs.rmSync(shadowDir, { recursive: true, force: true });
    } catch {}
  }

  const mutationScore = attempted > 0 ? Number((killed / attempted).toFixed(2)) : null;
  const status = attempted > 0 && killed === 0 ? "FAIL" : findings.some((f) => f.severity === "warn") ? "WARN" : "PASS";
  return {
    status,
    findings,
    mutation_score: mutationScore,
    mutations_attempted: attempted,
    mutations_killed: killed,
    mutations,
  };
}

/**
 * Runs static adversarial diff scanning and optionally executes shadow mutation testing.
 */
export function runAdversarialVerification({
  repoRoot,
  diffText = "",
  testCommand = null,
  enableMutationCheck = false,
  timeoutMs = 20_000,
} = {}) {
  const staticRes = inspectDiffAdversarial({ diffText });
  if (!enableMutationCheck || !repoRoot) {
    return staticRes;
  }
  const mutRes = runMutationSanityCheck({
    repoRoot,
    diffText,
    testCommand,
    timeoutMs,
  });
  return {
    status: worstStatus([staticRes.status, mutRes.status]),
    findings: [...staticRes.findings, ...mutRes.findings],
    mutation_score: mutRes.mutation_score,
    mutations_attempted: mutRes.mutations_attempted,
    mutations_killed: mutRes.mutations_killed,
    mutations: mutRes.mutations,
  };
}
