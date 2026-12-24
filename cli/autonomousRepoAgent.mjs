#!/usr/bin/env node
/**
 * SSANJ Code — Autonomous Multi-File Repository Agent (P02 Hardened: Build + Verify + Predict + Protect + Recover)
 *
 * Uses `parallelRoleOrchestrator` (Planner -> Coder -> Isolated Verifier + What-If + Reviewer -> Safe Publisher)
 * + `projectMemory` protection + conflict-safe selective rollback preserving unrelated & concurrent human edits.
 * Supports local Ollama (`$0.00`) or OpenRouter via env vars.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { runRoleSeparatedPipeline } from "./parallelRoleOrchestrator.mjs";
import { formatMemoryContextForPrompt } from "./projectMemory.mjs";
import { processModelPatchResponse, sha256 } from "./patchExtractor.mjs";
import { estimateRequestBudget, selectRelevantContextSlice } from "./contextBudgeter.mjs";

const OLLAMA_URL = process.env.OLLAMA_URL || "http://127.0.0.1:11434";
const DEFAULT_MODEL = process.env.SSANJ_REPO_AGENT_MODEL || "qwen2.5-coder:7b";

async function callLocalOllama(messages, model = DEFAULT_MODEL) {
  const res = await fetch(`${OLLAMA_URL}/api/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model,
      stream: false,
      options: { temperature: 0, num_predict: 1536 },
      messages,
    }),
    signal: AbortSignal.timeout(90000),
  });
  if (!res.ok) throw new Error(`Ollama HTTP ${res.status}`);
  const data = await res.json();
  return String(data?.message?.content || "");
}

export function extractValidatedRepoPatch({
  rawResponse,
  repoRoot,
  targetFiles,
  protectedFiles = ["USER_NOTES.md"],
  expectedBaseDigests = {},
  activeAttemptId = null,
  promote = false,
}) {
  return processModelPatchResponse({
    rawResponse,
    repoRoot,
    targetFiles,
    protectedFiles,
    expectedBaseDigests,
    activeAttemptId,
    allowRawSingleFile: targetFiles.length === 1,
    promote,
  });
}

export async function solveRepoIssue({
  repoRoot,
  issueDescription,
  targetFiles,
  testCommand,
  model = DEFAULT_MODEL,
  maxRepairAttempts = 1,
  requireChange = true,
  allowAlreadySatisfied = false,
  reconcileMode = "strict",
  persistJournal = true,
  signal = null,
}) {
  return runRoleSeparatedPipeline({
    repoRoot,
    taskDescription: issueDescription,
    maxRepairAttempts,
    requireChange,
    reconcileMode,
    persistJournal,
    signal,
    plannerFn: async () => ({
      targetFiles,
      invariants: ["Preserve all unrelated files", "Pass independent test command"],
      testCommand,
    }),
    coderFn: async ({ plan, attempt, feedback }) => {
      const memCtx = formatMemoryContextForPrompt(repoRoot);
      const fileDump = plan.targetFiles
        .map((rel) => {
          const abs = path.join(repoRoot, rel);
          const content = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : "";
          return `FILE: ${rel}\n\`\`\`js\n${content.trim()}\n\`\`\``;
        })
        .join("\n\n");
      const userMsg = [
        `Issue: ${issueDescription}`,
        memCtx,
        feedback ? `Previous attempt failed:\n${feedback}\nFix all remaining bugs.` : "",
        "Current files:",
        fileDump,
        "Return ONLY the fixed contents of the target files in exact format:",
        ...plan.targetFiles.map((rel) => `FILE: ${rel}\n\`\`\`js\n...\n\`\`\``),
      ]
        .filter(Boolean)
        .join("\n\n");

      const expectedBaseDigests = Object.fromEntries(
        plan.targetFiles.map((rel) => {
          const abs = path.join(repoRoot, rel);
          return [rel, fs.existsSync(abs) ? sha256(fs.readFileSync(abs, "utf8")) : ""];
        }),
      );
      const raw = await callLocalOllama(
        [
          { role: "system", content: "You are SSANJ Autonomous Repo Agent. Output ONLY exact FILE blocks with working fixes. No prose." },
          { role: "user", content: userMsg },
        ],
        model,
      );

      // P02-05: Distinguish genuine already-satisfied no-op (only when opted in + witnessed) from blank/unparseable responses
      if (allowAlreadySatisfied && /^\s*NO_CHANGE_ALREADY_SATISFIED\b/i.test(raw)) {
        try {
          const out = execFileSync(process.execPath, [path.join(repoRoot, plan.testCommand)], {
            cwd: repoRoot,
            encoding: "utf8",
            timeout: 5000,
          });
          return { __ssanjAlreadySatisfied: true, verifiedWitness: { testCommand: plan.testCommand, output: out.trim() } };
        } catch (err) {
          return {
            __ssanjPatchError: true,
            reason: "already_satisfied_witness_failed",
            detail: String(err?.stderr || err?.stdout || err?.message || err).slice(-250),
          };
        }
      }

      const parsed = extractValidatedRepoPatch({
        rawResponse: raw,
        repoRoot,
        targetFiles: plan.targetFiles,
        expectedBaseDigests,
        activeAttemptId: attempt,
        promote: false,
      });

      if (!parsed.ok) {
        return {
          __ssanjPatchError: true,
          reason: parsed.reason || "no_usable_patch",
          detail: parsed.detail || null,
        };
      }

      // Check whether the extracted files actually make any change relative to current base
      const hasEffectiveChange = Object.entries(parsed.files || {}).some(([rel, nextContent]) => {
        const abs = path.join(repoRoot, rel);
        if (!fs.existsSync(abs)) return true;
        return fs.readFileSync(abs, "utf8") !== nextContent;
      });
      if (requireChange && !hasEffectiveChange) {
        return {
          __ssanjPatchError: true,
          reason: "no_effective_change",
          detail: "Proposed files are identical to current base on a change-required task.",
        };
      }

      return parsed.files;
    },
    verifierFn: async ({ repoRoot: candidateRoot, plan }) => {
      try {
        const out = execFileSync(process.execPath, [path.join(candidateRoot, plan.testCommand)], {
          cwd: candidateRoot,
          encoding: "utf8",
          timeout: 5000,
        });
        return { ok: true, output: out.trim() };
      } catch (err) {
        return { ok: false, output: String(err?.stderr || err?.stdout || err?.message || err).slice(-350) };
      }
    },
    reviewerFn: async ({ verifyRes, whatIfRes }) => {
      if (!verifyRes.ok) return { approved: false, reason: "Verifier failed" };
      if (whatIfRes?.memoryAudit && !whatIfRes.memoryAudit.ok) {
        return { approved: false, reason: "Project Memory violation" };
      }
      return { approved: true, reason: "All tests pass and What-If/Memory checks clean" };
    },
  });
}
