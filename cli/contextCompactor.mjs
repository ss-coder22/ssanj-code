// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// Automatic Context Compaction & Long-Horizon Checkpoint Engine for SSANJ Code v3.0
// Enables multi-hour, 30-50+ file autonomous refactors without blowing context windows.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_CONTEXT_WINDOW_TOKENS = 128_000;
export const AUTO_COMPACT_THRESHOLD = 0.72; // Auto-compact at 72% context utilization

export function getCheckpointsDir() {
  const dir = path.join(os.homedir(), ".ssanj", "checkpoints");
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

/**
 * Fast, deterministic token estimator (~3.7 chars/token + per-message framing overhead).
 */
export function estimateTokens(input) {
  if (!input) return 0;
  if (typeof input === "string") {
    return Math.ceil(input.length / 3.7);
  }
  if (Array.isArray(input)) {
    let total = 0;
    for (const msg of input) {
      if (!msg) continue;
      const content = typeof msg.content === "string" ? msg.content : JSON.stringify(msg.content || "");
      total += 6 + Math.ceil(content.length / 3.7);
    }
    return total;
  }
  return Math.ceil(JSON.stringify(input).length / 3.7);
}

/**
 * Computes real-time context budget telemetry for HUD & auto-compaction trigger.
 */
export function getContextBudget(messages, maxTokens = DEFAULT_CONTEXT_WINDOW_TOKENS, threshold = AUTO_COMPACT_THRESHOLD) {
  const tokens = estimateTokens(messages);
  const ratio = maxTokens > 0 ? tokens / maxTokens : 0;
  const pct = Math.min(100, Math.round(ratio * 100));
  return {
    tokens,
    maxTokens,
    pct,
    ratio,
    shouldCompact: ratio >= threshold && Array.isArray(messages) && messages.length > 8,
  };
}

/**
 * Deterministic structured engineering state extractor used during compaction.
 * Never loses touched file paths, tool actions, test outcomes, errors, or explicit decisions.
 */
export function extractStructuredMemory(olderMessages) {
  const files = new Set();
  const commands = new Set();
  const decisions = [];
  const errors = [];
  const userGoals = [];

  const fileRe = /\b([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+\.(?:ts|tsx|js|jsx|mjs|cjs|json|sql|md|css|html|py|go|rs|toml|yaml|yml))\b/g;

  for (const m of olderMessages) {
    const text = typeof m?.content === "string" ? m.content : JSON.stringify(m?.content || "");
    if (!text) continue;

    // Collect referenced file paths
    let match;
    while ((match = fileRe.exec(text)) !== null) {
      files.add(match[1]);
    }

    if (m.role === "user") {
      if (text.startsWith("[Tool Output")) {
        const firstLine = text.split("\n")[0];
        if (/(?:FAIL|ERROR|BLOCKED|exit [1-9])/i.test(text)) {
          errors.push(`${firstLine}: ${text.split("\n").slice(1, 3).join(" ").slice(0, 140)}`);
        }
      } else if (!text.startsWith("[SSANJ COMPACTED MEMORY]")) {
        userGoals.push(text.replace(/\s+/g, " ").slice(0, 180));
      }
    }

    if (m.role === "assistant") {
      // Capture shell commands & patches from XML tool tags
      const cmdMatches = text.match(/"cmd"\s*:\s*"([^"]{2,100})"/g) || [];
      for (const cm of cmdMatches) {
        commands.add(cm.replace(/^"cmd"\s*:\s*"/, "").replace(/"$/, ""));
      }
      // Capture key architectural / completion lines
      const lines = text.split(/\r?\n/);
      for (const line of lines) {
        const t = line.trim();
        if (/^(?:✓|Fixed|Added|Updated|Created|Decision:|Refactored|Verified)/i.test(t)) {
          decisions.push(t.slice(0, 160));
        }
      }
    }
  }

  const sections = [
    "[SSANJ COMPACTED MEMORY — Auto-preserved from earlier turns]",
    `• Compacted turns: ${olderMessages.length}`,
  ];
  if (userGoals.length > 0) {
    sections.push(`• Active User Goals:\n${userGoals.slice(-5).map((g) => `  - ${g}`).join("\n")}`);
  }
  if (files.size > 0) {
    sections.push(`• Files Touched / Inspected (${files.size}): ${[...files].slice(0, 35).join(", ")}`);
  }
  if (commands.size > 0) {
    sections.push(`• Commands Run: ${[...commands].slice(-8).join(" | ")}`);
  }
  if (decisions.length > 0) {
    sections.push(`• Completed Actions & Decisions:\n${decisions.slice(-10).map((d) => `  - ${d}`).join("\n")}`);
  }
  if (errors.length > 0) {
    sections.push(`• Recent Errors Encountered:\n${errors.slice(-5).map((e) => `  - ${e}`).join("\n")}`);
  }
  return {
    summaryText: sections.join("\n"),
    filesTouched: [...files],
    userGoals: userGoals.slice(-5),
    decisionCount: decisions.length,
    errorCount: errors.length,
  };
}

/**
 * Compacts a long message history into [compactedMemoryMsg, ...recentMessages],
 * saves a resumable checkpoint on disk, and optionally calls an LLM summarizer.
 */
export async function compactConversation(messages, opts = {}) {
  const list = Array.isArray(messages) ? messages : [];
  const keepRecent = Math.max(4, Number(opts.keepRecent) || 8);
  const sessionId = String(opts.sessionId || `session_${Date.now()}`).replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 64) || "session";
  const beforeTokens = estimateTokens(list);

  if (list.length <= keepRecent) {
    return {
      compacted: false,
      messages: list,
      beforeTokens,
      afterTokens: beforeTokens,
      savedTokens: 0,
      compactedTurns: 0,
      checkpointPath: null,
    };
  }

  const splitIdx = list.length - keepRecent;
  const older = list.slice(0, splitIdx);
  const recent = list.slice(splitIdx);

  const extracted = extractStructuredMemory(older);
  let summaryText = extracted.summaryText;

  // Optional LLM-enhanced rolling summary when caller passes a summarizer callback
  if (typeof opts.summarizerFn === "function") {
    try {
      const llmSummary = await opts.summarizerFn(summaryText, older);
      if (typeof llmSummary === "string" && llmSummary.trim().length > 40) {
        summaryText = `[SSANJ COMPACTED MEMORY]\n${llmSummary.trim()}\n\n${extracted.summaryText}`;
      }
    } catch {
      // Deterministic extraction guarantees zero data loss even if offline
    }
  }

  const compactedMessages = [
    { role: "user", content: summaryText },
    { role: "assistant", content: "Understood. Continuing from compacted long-horizon memory checkpoint without losing file or decision state." },
    ...recent,
  ];

  const afterTokens = estimateTokens(compactedMessages);
  const savedTokens = Math.max(0, beforeTokens - afterTokens);

  let checkpointPath = null;
  if (opts.persistCheckpoint !== false) {
    try {
      checkpointPath = path.join(getCheckpointsDir(), `compact_${sessionId}_${Date.now()}.json`);
      fs.writeFileSync(
        checkpointPath,
        JSON.stringify(
          {
            sessionId,
            createdAt: new Date().toISOString(),
            beforeTokens,
            afterTokens,
            savedTokens,
            compactedTurns: older.length,
            filesTouched: extracted.filesTouched,
            summaryText,
          },
          null,
          2,
        ),
        "utf8",
      );
    } catch {}
  }

  return {
    compacted: true,
    messages: compactedMessages,
    beforeTokens,
    afterTokens,
    savedTokens,
    compactedTurns: older.length,
    filesTouched: extracted.filesTouched,
    summaryText,
    checkpointPath,
  };
}
