#!/usr/bin/env node
/**
 * SSANJ Code — Parallel Role-Separated Multi-Agent Orchestrator (P02 Hardened: Build + Verify + Protect + Recover)
 *
 * Separates four independent roles with isolated contexts and strict handoff contracts:
 *   1. Planner  — decomposes the task into target files, invariants, and verification commands.
 *   2. Coder    — generates proposed file edits strictly within the planned scope.
 *   3. Verifier — runs independent tests + Project Memory protection checks inside an ISOLATED
 *                 candidate workspace so repoRoot is never modified transiently before approval.
 *   4. Reviewer — audits the diff + What-If blast radius independently and can VETO unsafe diffs.
 *
 * Publication uses the shared transactional `safePublisher`:
 *   - Every exception (planner, coder, verifier, reviewer, repair, cleanup) leaves repoRoot untouched.
 *   - Concurrent human edits are never overwritten; overlapping changes return an explicit conflict.
 *   - Unparseable or empty edits on change-required tasks fail cleanly instead of returning ok:true.
 */
import { checkPatchAgainstMemory } from "./projectMemory.mjs";
import { analyzeRepoWhatIf } from "./advancedWhatIf.mjs";
import {
  captureGitState,
  capturePreimages,
  createIsolatedCandidate,
  normalizeRelPath,
  publishCandidateTransaction,
  selectiveUndoFile,
} from "./safePublisher.mjs";

export async function runRoleSeparatedPipeline({
  repoRoot,
  taskDescription,
  plannerFn,
  coderFn,
  verifierFn,
  reviewerFn,
  maxRepairAttempts = 1,
  protectedFiles = [],
  requireChange = true,
  reconcileMode = "strict",
  persistJournal = true,
  signal = null,
  faultHook = null,
}) {
  const t0 = performance.now();
  const trace = [];
  const initialGitState = captureGitState(repoRoot);

  // Role 1: Planner (isolated read-only planning)
  let plan;
  try {
    if (signal?.aborted) {
      return { ok: false, rolledBack: true, reason: "aborted_before_plan", trace, elapsedMs: Math.round(performance.now() - t0) };
    }
    plan = await plannerFn({ repoRoot, taskDescription });
  } catch (err) {
    const msg = String(err?.message || err);
    trace.push({ role: "planner", error: msg });
    return {
      ok: false,
      rolledBack: true,
      reason: "planner_exception",
      error: msg,
      trace,
      elapsedMs: Math.round(performance.now() - t0),
    };
  }

  const targetFiles = Array.isArray(plan?.targetFiles) ? plan.targetFiles.map(normalizeRelPath) : [];
  trace.push({ role: "planner", targetFiles, invariants: plan?.invariants || [] });

  // Capture read-only preimages for planned files (never used for blind overwrite rollback!)
  const preimages = capturePreimages(repoRoot, targetFiles);

  let lastFeedback = null;
  let lastReason = "attempts_exhausted";
  let lastError = null;
  let previousCandidateFingerprint = null;

  for (let attempt = 0; attempt <= maxRepairAttempts; attempt++) {
    if (signal?.aborted) {
      trace.push({ attempt, aborted: true });
      return {
        ok: false,
        rolledBack: true,
        reason: "aborted",
        lastFeedback,
        trace,
        elapsedMs: Math.round(performance.now() - t0),
      };
    }

    // Role 2: Coder (produces proposed file map without touching repoRoot)
    let rawPatch;
    try {
      rawPatch = await coderFn({ repoRoot, taskDescription, plan, attempt, feedback: lastFeedback });
    } catch (err) {
      const msg = String(err?.message || err);
      lastError = msg;
      lastReason = attempt === 0 ? "coder_exception" : "repair_coder_exception";
      lastFeedback = `Coder exception on attempt ${attempt}: ${msg}`;
      trace.push({ role: "coder", attempt, error: msg });
      break;
    }

    // Explicit parse/transport error object returned by repo agent or coder
    if (rawPatch && typeof rawPatch === "object" && rawPatch.__ssanjPatchError) {
      lastReason = rawPatch.reason || "patch_parse_error";
      lastFeedback = `Patch extraction failed (${lastReason}): ${rawPatch.detail || "no usable patch"}`;
      trace.push({ role: "coder", attempt, patchError: lastReason, detail: rawPatch.detail || null });
      continue;
    }

    // Explicit verified no-op (only allowed when task does not require edits OR caller explicitly supplies independent witness)
    if (rawPatch && typeof rawPatch === "object" && rawPatch.__ssanjAlreadySatisfied === true) {
      if (requireChange && !rawPatch.verifiedWitness) {
        lastReason = "unverified_noop_rejected";
        lastFeedback = "Already-satisfied no-op requires an explicit independent witness.";
        trace.push({ role: "coder", attempt, rejectedReason: lastReason });
        continue;
      }
      trace.push({ role: "coder", attempt, alreadySatisfied: true, witness: rawPatch.verifiedWitness || null });
      return {
        ok: true,
        attempt,
        noChange: true,
        alreadySatisfied: true,
        rolledBack: false,
        trace,
        elapsedMs: Math.round(performance.now() - t0),
      };
    }

    const patch = rawPatch && typeof rawPatch === "object" ? rawPatch : {};
    const touched = Object.keys(patch).map(normalizeRelPath);

    // P02-05: For change-required tasks, empty patch must NEVER count as solved
    if (touched.length === 0) {
      if (requireChange) {
        lastReason = "empty_patch_no_change";
        lastFeedback = "No usable file changes were proposed for a change-required task.";
        trace.push({ role: "coder", attempt, rejectedReason: lastReason });
        continue;
      }
    }

    // Scope guard: reject edits outside planned target files BEFORE staging
    const outOfScope = touched.filter((f) => !targetFiles.includes(f));
    if (outOfScope.length > 0) {
      lastReason = "out_of_scope_target";
      trace.push({ role: "coder", attempt, rejectedOutOfScope: outOfScope });
      lastFeedback = `Out-of-scope files modified: ${outOfScope.join(", ")}. Restrict edits to ${targetFiles.join(", ")}.`;
      continue;
    }

    // Stop on identical repeated candidate (bounded repair no-progress guard)
    const candidateFingerprint = JSON.stringify(
      Object.keys(patch)
        .sort()
        .map((k) => [k, patch[k]]),
    );
    if (attempt > 0 && candidateFingerprint === previousCandidateFingerprint) {
      lastReason = "no_progress_identical_repair";
      lastFeedback = "Proposed repair is byte-identical to previous failed candidate.";
      trace.push({ role: "coder", attempt, stoppedReason: lastReason });
      break;
    }
    previousCandidateFingerprint = candidateFingerprint;

    // Protect pillar: check Project Memory before staging
    const memCheck = checkPatchAgainstMemory(repoRoot, patch);
    if (!memCheck.ok) {
      lastReason = "project_memory_violation";
      trace.push({ role: "protect_gate", attempt, violations: memCheck.violations });
      lastFeedback = `Project Memory blocked patch: ${memCheck.violations.map((v) => v.reason).join("; ")}`;
      continue;
    }

    // Stage candidate in isolated temp workspace (repoRoot remains 100% untouched!)
    const staged = createIsolatedCandidate({
      repoRoot,
      patch,
      allowedTargets: targetFiles,
      protectedFiles,
      preimages,
    });
    if (!staged.ok) {
      lastReason = staged.reason || "staging_rejected";
      lastFeedback = `Candidate staging rejected (${lastReason}): ${staged.detail || ""}`.trim();
      trace.push({ role: "stager", attempt, rejectedReason: lastReason, detail: staged.detail || null });
      continue;
    }

    let verifyRes = null;
    let whatIfRes = null;
    let reviewRes = null;
    let stageException = null;

    try {
      // Role 3: Verifier & What-If run inside isolated candidate workspace
      try {
        [verifyRes, whatIfRes] = await Promise.all([
          Promise.resolve(verifierFn({ repoRoot: staged.candidateDir, originalRepoRoot: repoRoot, plan, attempt })),
          Promise.resolve(analyzeRepoWhatIf(staged.candidateDir, { changedFiles: touched })),
        ]);
      } catch (err) {
        stageException = { role: "verifier", message: String(err?.message || err) };
      }

      if (!stageException) {
        // Role 4: Reviewer audits the staged diff + What-If blast radius independently
        try {
          reviewRes = await reviewerFn({
            repoRoot: staged.candidateDir,
            originalRepoRoot: repoRoot,
            plan,
            patch,
            verifyRes,
            whatIfRes,
            attempt,
          });
        } catch (err) {
          stageException = { role: "reviewer", message: String(err?.message || err) };
        }
      }

      if (stageException) {
        lastReason = `${stageException.role}_exception`;
        lastError = stageException.message;
        lastFeedback = `${stageException.role} threw exception: ${stageException.message}`;
        trace.push({ attempt, role: stageException.role, error: stageException.message });
        break;
      }

      trace.push({
        attempt,
        verifierOk: Boolean(verifyRes?.ok),
        reviewerApproved: Boolean(reviewRes?.approved),
        whatIfRisk: whatIfRes?.riskLevel,
        impactedDependents: whatIfRes?.impactedDependentsCount,
      });

      if (signal?.aborted) {
        lastReason = "aborted_before_publish";
        trace.push({ attempt, aborted: true });
        break;
      }

      if (verifyRes?.ok && reviewRes?.approved) {
        // Protected atomic publication with preimage + Git re-validation
        const pub = publishCandidateTransaction({
          repoRoot,
          ops: staged.ops,
          preimages,
          initialGitState,
          reconcileMode,
          persistJournal,
          faultHook,
        });

        if (!pub.ok) {
          lastReason = pub.reason || "publish_rejected";
          lastFeedback = pub.detail || `Publication paused (${lastReason})`;
          trace.push({
            attempt,
            role: "publisher",
            conflict: Boolean(pub.conflict),
            reason: lastReason,
            conflicts: pub.conflicts || [],
          });
          return {
            ok: false,
            attempt,
            rolledBack: Boolean(pub.rolledBack),
            conflict: Boolean(pub.conflict),
            conflicts: pub.conflicts || [],
            reason: lastReason,
            lastFeedback,
            trace,
            elapsedMs: Math.round(performance.now() - t0),
          };
        }

        // Build selective Time-Machine undo handle using post-merge base (preserving concurrent human edits!)
        const undoRecords = staged.ops.map((op) => {
          const pre = preimages.get(op.rel);
          const pubInfo = pub.publishedFiles.find((f) => f.rel === op.rel);
          return {
            rel: op.rel,
            baseExisted: pubInfo ? Boolean(pubInfo.preExisted) : Boolean(pre?.existed),
            baseContent: pubInfo ? (pubInfo.preContent ?? null) : (pre?.content ?? null),
            agentAfterContent: pubInfo ? (pubInfo.afterContent ?? null) : (op.isDelete ? null : op.content),
            agentAfterSha256: pubInfo?.afterSha256 ?? op.afterSha256,
          };
        });

        return {
          ok: true,
          attempt,
          txId: pub.txId,
          journalPath: pub.journalPath,
          publishedFiles: pub.publishedFiles,
          rolledBack: false,
          whatIf: whatIfRes,
          review: reviewRes,
          trace,
          elapsedMs: Math.round(performance.now() - t0),
          selectiveUndo: () =>
            undoRecords.map((rec) => ({
              file: rec.rel,
              ...selectiveUndoFile({ repoRoot, ...rec }),
            })),
        };
      }

      lastReason = !verifyRes?.ok ? "verifier_failed" : "reviewer_vetoed";
      lastFeedback = !verifyRes?.ok
        ? `Verifier failed: ${verifyRes?.output || "tests failed"}`
        : `Reviewer vetoed: ${reviewRes?.reason || "unsafe diff"}`;
    } finally {
      // Always clean up isolated candidate directory on every normal or exceptional exit
      staged.cleanup();
    }
  }

  // No candidate was ever published to repoRoot; all human edits & unrelated files remain untouched
  return {
    ok: false,
    rolledBack: true,
    reason: lastReason,
    error: lastError,
    lastFeedback,
    trace,
    elapsedMs: Math.round(performance.now() - t0),
  };
}
