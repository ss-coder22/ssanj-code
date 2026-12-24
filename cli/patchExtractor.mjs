/**
 * Production Patch Extraction, Stream Reassembly, Validation & Atomic Staging Engine (Phase 01B).
 *
 * Separates transport/stream reassembly, line-boundary fence & diff parsing,
 * path/scope/stale-base validation, syntax verification on a staged copy, and atomic promotion.
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { DELETE_SENTINEL, preserveFormatting, validateTargetPath } from "./safePublisher.mjs";

export function sha256(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

/**
 * Reassemble streamed assistant events/chunks before parsing.
 * - Decodes split UTF-8 byte chunks cleanly.
 * - Deduplicates repeated event IDs.
 * - Rejects HTTP 200 explicit stream errors, canceled attempts, and delayed events from older attempts.
 * - Ignores empty metadata deltas while preserving literal text content.
 */
export function reassembleAssistantStream(input, { activeAttemptId = null } = {}) {
  if (typeof input === "string") {
    return { ok: true, text: input, reason: null, duplicateEventsSkipped: 0 };
  }
  if (!input || typeof input !== "object") {
    return { ok: false, text: "", reason: "blank_or_invalid_response" };
  }

  // Single non-stream response object
  if (!Array.isArray(input)) {
    if (input.error || input.providerError) {
      return { ok: false, text: "", reason: "provider_or_stream_error", detail: String(input.error?.message || input.error || "provider_error") };
    }
    if (input.canceled || input.finish_reason === "cancelled") {
      return { ok: false, text: "", reason: "canceled_attempt" };
    }
    if (input.finish_reason === "length") {
      return { ok: false, text: String(input.text || ""), reason: "truncated_length" };
    }
    const txt = extractObjectText(input);
    if (txt === null) return { ok: false, text: "", reason: "unsupported_response_shape" };
    return { ok: true, text: txt, reason: null, duplicateEventsSkipped: 0 };
  }

  // Stream event array
  const decoder = new TextDecoder("utf-8");
  const seenEventIds = new Set();
  let duplicateEventsSkipped = 0;
  let canceled = false;
  let truncated = false;
  let streamError = null;
  const parts = [];

  for (const ev of input) {
    if (!ev || typeof ev !== "object") continue;
    if (ev.eventId != null) {
      if (seenEventIds.has(ev.eventId)) {
        duplicateEventsSkipped++;
        continue;
      }
      seenEventIds.add(ev.eventId);
    }
    // Reject delayed events from a different/older attempt
    if (activeAttemptId != null && ev.attemptId != null && ev.attemptId !== activeAttemptId) {
      continue;
    }
    if (ev.error || ev.type === "error" || ev.finish_reason === "error") {
      streamError = String(ev.error?.message || ev.error || "explicit_stream_error");
      continue;
    }
    if (ev.canceled || ev.type === "canceled" || ev.finish_reason === "cancelled") {
      canceled = true;
      continue;
    }
    if (ev.finish_reason === "length") {
      truncated = true;
    }
    if (ev.role && ev.role !== "assistant") continue;
    if (ev.type === "metadata" || ev.type === "tool" || ev.type === "tool_call") continue;

    if (ev.bytes instanceof Uint8Array || Buffer.isBuffer(ev.bytes)) {
      parts.push(decoder.decode(ev.bytes, { stream: true }));
      continue;
    }

    if (ev.delta && typeof ev.delta === "object") {
      const c = ev.delta.content;
      if (typeof c === "string") parts.push(c);
      else if (c && typeof c === "object" && Object.keys(c).length === 0) {
        // Empty metadata delta object (e.g. Cloudflare `{}` quirk) — ignore
      } else if (c && typeof c === "object" && typeof c.text === "string") {
        parts.push(c.text);
      }
      continue;
    }

    if (typeof ev.text === "string") {
      parts.push(ev.text);
    }
  }
  parts.push(decoder.decode()); // flush remaining UTF-8

  if (streamError) {
    return { ok: false, text: "", reason: "stream_error", detail: streamError, duplicateEventsSkipped };
  }
  if (canceled) {
    return { ok: false, text: "", reason: "canceled_attempt", duplicateEventsSkipped };
  }
  const text = parts.join("");
  if (truncated) {
    return { ok: false, text, reason: "truncated_length", duplicateEventsSkipped };
  }
  return { ok: true, text, reason: null, duplicateEventsSkipped };
}

function extractObjectText(obj) {
  if (typeof obj.text === "string") return obj.text;
  if (typeof obj.content === "string") return obj.content;
  if (obj.choices?.[0]?.message?.content != null) {
    const c = obj.choices[0].message.content;
    if (typeof c === "string") return c;
  }
  return null;
}

/**
 * Line-boundary Markdown fence scanner.
 * Matches closing fences strictly by delimiter char (` or ~) and length >= opening fence length,
 * preserving literal triple-backticks inside regexes, strings, and template literals.
 */
export function parseFencedBlocks(text) {
  const lines = String(text || "").split(/\r?\n/);
  const blocks = [];
  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;
  let info = "";
  let fileHint = null;
  let buf = [];
  let pendingFileHeader = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!inFence) {
      const fh = line.match(/^\s*(?:\/\/\s*)?FILE:\s*([^\s`'"<>]+)\s*$/i);
      if (fh) {
        pendingFileHeader = fh[1].trim();
        continue;
      }
      const open = line.match(/^[ ]{0,3}(`{3,}|~{3,})(.*)$/);
      if (open) {
        inFence = true;
        fenceChar = open[1][0];
        fenceLen = open[1].length;
        info = open[2].trim();
        // Optional inline filename after language tag: ```js src/a.js
        const infoParts = info.split(/\s+/).filter(Boolean);
        const inlinePath = infoParts.length >= 2 && /[./]/.test(infoParts[1]) ? infoParts[1] : null;
        fileHint = pendingFileHeader || inlinePath;
        pendingFileHeader = null;
        buf = [];
      } else if (line.trim() !== "") {
        // Non-empty non-fence line clears stale FILE: header
        pendingFileHeader = null;
      }
    } else {
      const closeRe = new RegExp(`^[ ]{0,3}${fenceChar}{${fenceLen},}[ \\t]*$`);
      if (closeRe.test(line)) {
        blocks.push({
          lang: info.split(/\s+/)[0] || "",
          fileHint,
          content: buf.join("\n") + "\n",
          closed: true,
        });
        inFence = false;
        fenceChar = "";
        fenceLen = 0;
        info = "";
        fileHint = null;
        buf = [];
      } else {
        buf.push(line);
      }
    }
  }

  if (inFence) {
    return { blocks, hasUnclosedFence: true };
  }
  return { blocks, hasUnclosedFence: false };
}

/**
 * Parse and apply a unified diff against current file contents (in memory, never mutating disk).
 */
export function parseUnifiedDiff(text) {
  const lines = String(text || "").split(/\r?\n/);
  const fileDiffs = [];
  let cur = null;
  let curHunk = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("--- ")) {
      const next = lines[i + 1] || "";
      if (next.startsWith("+++ ")) {
        const bPath = next.slice(4).trim().replace(/^b\//, "").split(/\t/)[0];
        cur = { path: bPath, hunks: [] };
        fileDiffs.push(cur);
        curHunk = null;
        i++;
        continue;
      }
    }
    if (!cur) continue;
    const hm = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (hm) {
      curHunk = {
        oldStart: Number(hm[1]),
        oldCount: hm[2] === undefined ? 1 : Number(hm[2]),
        newStart: Number(hm[3]),
        newCount: hm[4] === undefined ? 1 : Number(hm[4]),
        lines: [],
      };
      cur.hunks.push(curHunk);
      continue;
    }
    if (curHunk && (line.startsWith(" ") || line.startsWith("+") || line.startsWith("-") || line === "\\ No newline at end of file")) {
      curHunk.lines.push(line);
    }
  }

  return fileDiffs.filter((f) => f.hunks.length > 0);
}

export function applyUnifiedDiffToContent(originalContent, fileDiff) {
  const hadCrlf = originalContent.includes("\r\n");
  const hadTrailingNewline = originalContent.endsWith("\n");
  const norm = originalContent.replace(/\r\n/g, "\n");
  const origLines = norm.endsWith("\n") ? norm.slice(0, -1).split("\n") : norm.split("\n");
  const out = [...origLines];
  let offset = 0;

  for (const hunk of fileDiff.hunks) {
    const idx = Math.max(0, hunk.oldStart - 1 + offset);
    const expectedOld = [];
    const replacement = [];
    for (const l of hunk.lines) {
      if (l.startsWith("\\")) continue;
      if (l.startsWith(" ")) {
        expectedOld.push(l.slice(1));
        replacement.push(l.slice(1));
      } else if (l.startsWith("-")) {
        expectedOld.push(l.slice(1));
      } else if (l.startsWith("+")) {
        replacement.push(l.slice(1));
      }
    }
    // Verify context lines match before applying
    for (let k = 0; k < expectedOld.length; k++) {
      if (out[idx + k] !== expectedOld[k]) {
        return { ok: false, reason: "diff_context_mismatch", detail: `Line ${idx + k + 1} mismatch in ${fileDiff.path}` };
      }
    }
    out.splice(idx, expectedOld.length, ...replacement);
    offset += replacement.length - expectedOld.length;
  }

  let joined = out.join("\n") + (hadTrailingNewline ? "\n" : "");
  if (hadCrlf) joined = joined.replace(/\n/g, "\r\n");
  return { ok: true, content: joined };
}

function looksLikeProseOnly(text, targetPath) {
  const trimmed = text.trim();
  if (!trimmed) return true;
  // Legitimate JSON object/array for .json target
  if (targetPath && targetPath.endsWith(".json")) {
    try { JSON.parse(trimmed); return false; } catch {}
  }
  const lines = trimmed.split(/\r?\n/);
  const codeSignals = /^(import |export |const |let |var |function |class |def |async |return |module\.exports|#!\/|<!doctype|<html|\{|\[)/;
  if (lines.some((l) => codeSignals.test(l.trim()))) return false;
  return true;
}

function normalizeRelPath(p) {
  return String(p || "").trim().replace(/^[`'"\s]+|[`'"\s]+$/g, "").replace(/\\/g, "/").replace(/^\.\//, "");
}

/**
 * Extract candidate file map from assistant text according to permitted targets and formats.
 * Returns { ok, reason, format, files: Record<string, string> }.
 */
export function extractCandidatePatch(rawText, {
  targetFiles = [],
  existingContents = {},
  allowRawSingleFile = true,
} = {}) {
  const text = String(rawText || "");
  if (!text.trim()) {
    return { ok: false, reason: "blank_response", files: {} };
  }

  const normalizedTargets = targetFiles.map(normalizeRelPath);

  // 1. Check for unified diff (either raw or inside a ```diff fence)
  const { blocks, hasUnclosedFence } = parseFencedBlocks(text);
  if (hasUnclosedFence) {
    return { ok: false, reason: "truncated_or_unclosed_fence", files: {} };
  }

  const diffSource = blocks.length === 1 && /^(diff|patch)$/i.test(blocks[0].lang) ? blocks[0].content : text;
  const parsedDiffs = parseUnifiedDiff(diffSource);
  if (parsedDiffs.length > 0) {
    const files = {};
    for (const fd of parsedDiffs) {
      const rel = normalizeRelPath(fd.path);
      if (files[rel] !== undefined) {
        return { ok: false, reason: "conflicting_target_in_diff", detail: rel, files: {} };
      }
      const orig = existingContents[rel];
      if (orig === undefined) {
        // Still record target so scope validator rejects unknown/out-of-scope paths cleanly
        files[rel] = "__MISSING_BASE__";
        continue;
      }
      const applied = applyUnifiedDiffToContent(orig, fd);
      if (!applied.ok) {
        return { ok: false, reason: applied.reason, detail: applied.detail, files: {} };
      }
      files[rel] = applied.content;
    }
    return { ok: true, reason: null, format: "unified_diff", files };
  }

  // 0. Explicit file deletion directives (`DELETE: path/to/file`)
  const deleteLines = text.split(/\r?\n/).map((l) => l.match(/^\s*(?:\/\/\s*)?DELETE:\s*([^\s`'"<>]+)\s*$/i)).filter(Boolean);
  if (deleteLines.length > 0 && blocks.length === 0 && parsedDiffs.length === 0) {
    const files = {};
    for (const m of deleteLines) {
      const rel = normalizeRelPath(m[1]);
      if (files[rel] !== undefined) {
        return { ok: false, reason: "conflicting_duplicate_target", detail: rel, files: {} };
      }
      files[rel] = DELETE_SENTINEL;
    }
    return { ok: true, reason: null, format: "explicit_delete", files };
  }

  // 2. Named fenced blocks (FILE: path)
  const namedBlocks = blocks.filter((b) => b.fileHint);
  if (namedBlocks.length > 0) {
    if (namedBlocks.length !== blocks.length) {
      return { ok: false, reason: "ambiguous_mixed_named_and_unnamed_blocks", files: {} };
    }
    const files = {};
    for (const b of namedBlocks) {
      const rel = normalizeRelPath(b.fileHint);
      if (files[rel] !== undefined) {
        return { ok: false, reason: "conflicting_duplicate_target", detail: rel, files: {} };
      }
      files[rel] = b.content;
    }
    return { ok: true, reason: null, format: "named_fenced_blocks", files };
  }

  // 3. Unnamed fenced blocks
  if (blocks.length > 1) {
    return { ok: false, reason: "ambiguous_competing_blocks", files: {} };
  }
  if (blocks.length === 1) {
    if (normalizedTargets.length !== 1) {
      return { ok: false, reason: "unnamed_block_for_multi_target", files: {} };
    }
    return { ok: true, reason: null, format: "single_fenced_block", files: { [normalizedTargets[0]]: blocks[0].content } };
  }

  // 4. Structured JSON envelope `{ files: { "path": "content" } }`
  try {
    const parsed = JSON.parse(text.trim());
    if (parsed && typeof parsed === "object" && parsed.files && typeof parsed.files === "object" && !Array.isArray(parsed.files)) {
      const files = {};
      for (const [k, v] of Object.entries(parsed.files)) {
        if (typeof v !== "string") return { ok: false, reason: "malformed_structured_files", files: {} };
        files[normalizeRelPath(k)] = v;
      }
      return { ok: true, reason: null, format: "structured_json", files };
    }
  } catch {}

  // 5. Raw single-file source (only when permitted and unambiguous)
  if (allowRawSingleFile && normalizedTargets.length === 1) {
    const target = normalizedTargets[0];
    if (looksLikeProseOnly(text, target)) {
      return { ok: false, reason: "prose_only_no_patch", files: {} };
    }
    return { ok: true, reason: null, format: "raw_single_file", files: { [target]: text } };
  }

  return { ok: false, reason: "no_usable_patch", files: {} };
}

/**
 * Preserve original file's line-ending convention (CRLF vs LF) and trailing newline when applying.
 */
export function preserveLineEndings(originalContent, newContent) {
  return preserveFormatting(originalContent, newContent);
}

/**
 * Validate complete patch on an isolated staged copy before promoting ANY file to repoRoot.
 * Checks:
 * - Path containment inside repoRoot + permitted targetFiles + not in protectedFiles
 * - Stale base file digest (expectedBaseDigests)
 * - Line-ending preservation
 * - Syntax/JSON validity across ALL modified files atomically
 */
export function validateAndStagePatch({
  repoRoot,
  extractedFiles,
  targetFiles = [],
  protectedFiles = ["USER_NOTES.md"],
  expectedBaseDigests = {},
  promote = false,
}) {
  const allowedSet = new Set(targetFiles.map(normalizeRelPath));
  const protectedSet = new Set(protectedFiles.map(normalizeRelPath));
  const resolvedRoot = path.resolve(repoRoot);
  const entries = Object.entries(extractedFiles || {});

  if (entries.length === 0) {
    return { ok: false, reason: "empty_patch", promoted: false, digests: {} };
  }

  const normalizedFiles = {};
  for (const [rawRel, rawContent] of entries) {
    const v = validateTargetPath(resolvedRoot, rawRel, { allowedTargets: targetFiles, protectedFiles });
    if (!v.ok) {
      return { ok: false, reason: v.reason, detail: v.detail || rawRel, promoted: false, digests: {} };
    }
    const rel = v.rel;
    const abs = v.abs;

    const currentContent = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : "";
    if (expectedBaseDigests[rel] && sha256(currentContent) !== expectedBaseDigests[rel]) {
      return { ok: false, reason: "stale_base_file", detail: rel, promoted: false, digests: {} };
    }

    if (rawContent === DELETE_SENTINEL) {
      normalizedFiles[rel] = DELETE_SENTINEL;
      continue;
    }

    const preserved = preserveLineEndings(currentContent, rawContent);
    normalizedFiles[rel] = preserved;
  }

  // Stage all candidate files into an isolated temp directory and validate syntax atomically
  const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-stage-"));
  const digests = {};
  try {
    for (const [rel, content] of Object.entries(normalizedFiles)) {
      if (content === DELETE_SENTINEL) {
        digests[rel] = { renderedDigest: null, testedDigest: null, deleted: true };
        continue;
      }
      const stageAbs = path.join(stageDir, rel);
      fs.mkdirSync(path.dirname(stageAbs), { recursive: true });
      fs.writeFileSync(stageAbs, content, "utf8");
      digests[rel] = { renderedDigest: sha256(content), testedDigest: sha256(content) };

      if (/\.(js|cjs|mjs)$/i.test(rel)) {
        try {
          execFileSync(process.execPath, ["--check", stageAbs], { stdio: "pipe", timeout: 5000 });
        } catch (e) {
          return {
            ok: false,
            reason: "syntax_validation_failed",
            detail: `${rel}: ${String(e?.stderr || e?.message || e).slice(0, 200)}`,
            promoted: false,
            digests: {},
          };
        }
      } else if (/\.json$/i.test(rel)) {
        try {
          JSON.parse(content);
        } catch (e) {
          return {
            ok: false,
            reason: "json_validation_failed",
            detail: `${rel}: ${String(e?.message || e)}`,
            promoted: false,
            digests: {},
          };
        }
      }
    }

    // All files validated cleanly — promote atomically if requested
    if (promote) {
      for (const [rel, content] of Object.entries(normalizedFiles)) {
        const abs = path.resolve(resolvedRoot, rel);
        if (content === DELETE_SENTINEL) {
          if (fs.existsSync(abs)) fs.unlinkSync(abs);
        } else {
          fs.mkdirSync(path.dirname(abs), { recursive: true });
          fs.writeFileSync(abs, content, "utf8");
        }
      }
    }

    return { ok: true, reason: null, promoted: Boolean(promote), files: normalizedFiles, digests };
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
}

/**
 * Full end-to-end production pipeline: stream reassembly -> patch extraction -> atomic staging & validation.
 */
export function processModelPatchResponse({
  rawResponse,
  repoRoot,
  targetFiles,
  protectedFiles = ["USER_NOTES.md"],
  expectedBaseDigests = {},
  activeAttemptId = null,
  allowRawSingleFile = true,
  promote = false,
}) {
  const reassembled = reassembleAssistantStream(rawResponse, { activeAttemptId });
  if (!reassembled.ok) {
    return { ok: false, stage: "transport", reason: reassembled.reason, detail: reassembled.detail || null, promoted: false };
  }

  const existingContents = {};
  for (const rel of targetFiles.map(normalizeRelPath)) {
    const abs = path.resolve(repoRoot, rel);
    if (fs.existsSync(abs)) existingContents[rel] = fs.readFileSync(abs, "utf8");
  }

  const extracted = extractCandidatePatch(reassembled.text, {
    targetFiles,
    existingContents,
    allowRawSingleFile,
  });
  if (!extracted.ok) {
    return { ok: false, stage: "extraction", reason: extracted.reason, detail: extracted.detail || null, promoted: false };
  }

  const staged = validateAndStagePatch({
    repoRoot,
    extractedFiles: extracted.files,
    targetFiles,
    protectedFiles,
    expectedBaseDigests,
    promote,
  });
  if (!staged.ok) {
    return { ok: false, stage: "validation", reason: staged.reason, detail: staged.detail || null, promoted: false };
  }

  return {
    ok: true,
    stage: promote ? "promoted" : "staged",
    format: extracted.format,
    files: staged.files,
    digests: staged.digests,
    promoted: staged.promoted,
    duplicateEventsSkipped: reassembled.duplicateEventsSkipped || 0,
  };
}
