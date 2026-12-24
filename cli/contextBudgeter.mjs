/**
 * Request Context Budgeter, Symbol-Aware Bounded Context Selector & Anchored Patcher (Phase 01C).
 *
 * Measures request components separately, distinguishes model context vs single-request vs
 * rolling TPM vs daily quota limits, extracts relevant slices for oversized files without ever
 * overwriting the full file with an excerpt, and classifies provider errors cleanly.
 */
import crypto from "node:crypto";

export function sha256(s) {
  return crypto.createHash("sha256").update(String(s), "utf8").digest("hex");
}

export function estimateTokens(text) {
  const s = String(text || "");
  return s.length === 0 ? 0 : Math.ceil(s.length / 4);
}

/**
 * Compute detailed pre-send request budget breakdown.
 */
export function estimateRequestBudget({
  systemPrompt = "",
  toolSchemas = "",
  history = "",
  targetFilesText = "",
  relatedText = "",
  testsText = "",
  wrapperText = "",
  outputReserveTokens = 2048,
  limits = {},
}) {
  const breakdown = {
    systemTokens: { value: estimateTokens(systemPrompt), kind: "estimated" },
    toolSchemaTokens: { value: estimateTokens(toolSchemas), kind: "estimated" },
    historyTokens: { value: estimateTokens(history), kind: "estimated" },
    targetFileTokens: { value: estimateTokens(targetFilesText), kind: "estimated" },
    relatedTokens: { value: estimateTokens(relatedText), kind: "estimated" },
    testTokens: { value: estimateTokens(testsText), kind: "estimated" },
    wrapperTokens: { value: estimateTokens(wrapperText), kind: "estimated" },
    outputReserveTokens: { value: Number(outputReserveTokens) || 0, kind: "exact" },
  };

  const inputTokens =
    breakdown.systemTokens.value +
    breakdown.toolSchemaTokens.value +
    breakdown.historyTokens.value +
    breakdown.targetFileTokens.value +
    breakdown.relatedTokens.value +
    breakdown.testTokens.value +
    breakdown.wrapperTokens.value;

  const totalRequiredTokens = inputTokens + breakdown.outputReserveTokens.value;

  const modelContextLimit = limits.modelContextLimit ?? 128000;
  const singleRequestLimit = limits.singleRequestLimit ?? modelContextLimit;
  const rollingTpmLimit = limits.rollingTpmLimit ?? Infinity;
  const dailyQuotaRemaining = limits.dailyQuotaRemaining ?? Infinity;
  const billingStatus = limits.billingStatus || "free_tier";

  const effectiveLimit = Math.min(modelContextLimit, singleRequestLimit, rollingTpmLimit);
  const fits = totalRequiredTokens <= effectiveLimit && totalRequiredTokens <= dailyQuotaRemaining;
  const overflowTokens = Math.max(0, totalRequiredTokens - effectiveLimit);

  let strategy = "full_file";
  if (dailyQuotaRemaining <= 0) strategy = "quota_exhausted";
  else if (!fits) strategy = "bounded_slice";

  return {
    fits,
    strategy,
    inputTokens,
    totalRequiredTokens,
    effectiveLimit,
    overflowTokens,
    limits: { modelContextLimit, singleRequestLimit, rollingTpmLimit, dailyQuotaRemaining, billingStatus },
    breakdown,
  };
}

/**
 * Select a bounded, line-numbered context slice around relevant symbols/keywords in a large file.
 * Preserves the full file outside model context; never replaces the whole file with the slice.
 */
export function selectRelevantContextSlice(fullContent, {
  keywords = [],
  maxSliceLines = 120,
  contextPadding = 12,
} = {}) {
  const baseDigest = sha256(fullContent);
  const lines = String(fullContent).split(/\r?\n/);

  // Collect top-level import/header lines (up to first 25 lines)
  const importEnd = Math.min(
    lines.length,
    Math.max(1, lines.findIndex((l, i) => i > 0 && !/^(import |const |let |var |\/\/|\/\*|\s*\*|\s*$)/.test(l))),
  );
  const headerLines = lines.slice(0, Math.min(importEnd, 20));

  // Score every line by keyword match
  const cleanKeywords = keywords.filter((k) => k && k.length >= 3);
  const matchIndices = [];
  for (let i = 0; i < lines.length; i++) {
    const low = lines[i].toLowerCase();
    if (cleanKeywords.some((kw) => low.includes(kw.toLowerCase()))) {
      matchIndices.push(i);
    }
  }

  // Pick densest cluster of matches so repeated symbol names select the primary implementation block
  let bestStart = 0;
  let bestCount = -1;
  if (matchIndices.length > 0) {
    for (const idx of matchIndices) {
      const winEnd = idx + maxSliceLines;
      const count = matchIndices.filter((m) => m >= idx && m < winEnd).length;
      if (count > bestCount) {
        bestCount = count;
        bestStart = Math.max(0, idx - contextPadding);
      }
    }
  }

  const startLine = bestStart + 1; // 1-based inclusive
  const endLine = Math.min(lines.length, bestStart + maxSliceLines); // 1-based inclusive
  const sliceText = lines.slice(startLine - 1, endLine).join("\n");

  return {
    baseDigest,
    totalLines: lines.length,
    headerPreview: headerLines.join("\n"),
    startLine,
    endLine,
    sliceText,
    estimatedSliceTokens: estimateTokens(sliceText),
    matchCount: matchIndices.length,
  };
}

/**
 * Apply an anchored search-and-replace edit against the full file.
 * - Verifies baseDigest to prevent stale edits.
 * - Rejects zero matches or ambiguous (>1) matches.
 * - Guarantees the untouched remainder of the file stays byte-identical.
 */
export function applyAnchoredEdit(fullContent, { expectedBaseDigest, search, replace }) {
  const actualDigest = sha256(fullContent);
  if (expectedBaseDigest && actualDigest !== expectedBaseDigest) {
    return { ok: false, reason: "stale_base_file", content: fullContent };
  }
  if (!search || typeof search !== "string") {
    return { ok: false, reason: "empty_search_anchor", content: fullContent };
  }

  const firstIdx = fullContent.indexOf(search);
  if (firstIdx === -1) {
    return { ok: false, reason: "anchor_not_found", content: fullContent };
  }
  const secondIdx = fullContent.indexOf(search, firstIdx + 1);
  if (secondIdx !== -1) {
    return { ok: false, reason: "ambiguous_anchor_multiple_matches", content: fullContent };
  }

  const beforePrefix = fullContent.slice(0, firstIdx);
  const afterSuffix = fullContent.slice(firstIdx + search.length);
  const updated = beforePrefix + replace + afterSuffix;

  return {
    ok: true,
    reason: null,
    content: updated,
    beforeDigest: actualDigest,
    afterDigest: sha256(updated),
    untouchedPrefixSha256: sha256(beforePrefix),
    untouchedSuffixSha256: sha256(afterSuffix),
  };
}

/**
 * Apply a bounded line-range replacement against the full file, keeping prefix & suffix byte-identical.
 */
export function applyLineRangeEdit(fullContent, { expectedBaseDigest, startLine, endLine, replacement }) {
  const actualDigest = sha256(fullContent);
  if (expectedBaseDigest && actualDigest !== expectedBaseDigest) {
    return { ok: false, reason: "stale_base_file", content: fullContent };
  }
  const hadCrlf = fullContent.includes("\r\n");
  const norm = fullContent.replace(/\r\n/g, "\n");
  const lines = norm.split("\n");
  if (startLine < 1 || endLine > lines.length || startLine > endLine) {
    return { ok: false, reason: "invalid_line_range", content: fullContent };
  }
  const prefixLines = lines.slice(0, startLine - 1);
  const suffixLines = lines.slice(endLine);
  const repLines = String(replacement).replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  let updated = [...prefixLines, ...repLines, ...suffixLines].join("\n");
  if (hadCrlf) updated = updated.replace(/\n/g, "\r\n");

  return {
    ok: true,
    reason: null,
    content: updated,
    beforeDigest: actualDigest,
    afterDigest: sha256(updated),
    untouchedPrefixSha256: sha256(prefixLines.join("\n")),
    untouchedSuffixSha256: sha256(suffixLines.join("\n")),
  };
}

/**
 * Classify provider HTTP/error responses without conflating auth errors with daily quota exhaustion.
 */
export function classifyProviderError({ httpStatus, bodyText = "", retryAfterHeader = null }) {
  const text = String(bodyText || "");
  if (httpStatus === 401 || httpStatus === 403) {
    return { category: "auth_or_permission_error", retryable: false, retryAfterSec: null };
  }
  if (httpStatus === 413 || /request too large|context_length_exceeded|max_model_len/i.test(text)) {
    return { category: "request_too_large", retryable: false, retryAfterSec: null };
  }
  if (httpStatus === 429) {
    if (/daily.*allocation|daily.*limit|quota.*exhausted|10,000 neurons/i.test(text)) {
      return { category: "hard_daily_quota_exhausted", retryable: false, retryAfterSec: null };
    }
    const sec = retryAfterHeader ? Number(retryAfterHeader) : null;
    return {
      category: "rate_limit_retryable",
      retryable: true,
      retryAfterSec: Number.isFinite(sec) && sec > 0 ? sec : 10,
    };
  }
  if (httpStatus >= 500) {
    return { category: "transient_server_error", retryable: true, retryAfterSec: 3 };
  }
  return { category: "unknown_provider_error", retryable: false, retryAfterSec: null };
}
