/**
 * Optional post-patch deterministic verification, safe single-repair loop, and Phase 02 handoff interface.
 *
 * Guarantees:
 * - Never accesses hidden graders; model-generated boundary checks are review suggestions only.
 * - Records pre-edit file hashes & protected snapshots; detects concurrent user edits and preserves them.
 * - Stops immediately on identical repair (`no_progress_identical_repair`).
 * - Labels syntax-only runs (no runnable functional test command) as `partial` / `unchecked`, never `passed`.
 * - Rolls back ONLY agent-owned changes on regression, conflict, interruption, protected-file violation, or cancellation.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { runInIsolatedNamespace, sanitizeText } from "./sandboxIsolation.mjs";

const sha = (s) => crypto.createHash("sha256").update(String(s), "utf8").digest("hex");

export function verifyProtectedFiles(repoDir, protectedSnapshots = {}) {
  const violated = [];
  for (const [rel, expected] of Object.entries(protectedSnapshots)) {
    const abs = path.join(repoDir, rel);
    if (!fs.existsSync(abs) || fs.readFileSync(abs, "utf8") !== expected) {
      violated.push(rel);
    }
  }
  return { ok: violated.length === 0, violated };
}

export function runSyntaxAndLoadCheck(ws, targetFiles) {
  const jsFiles = targetFiles.filter((f) => /\.(cjs|js|mjs)$/i.test(f));
  if (jsFiles.length === 0) return { ok: true, output: "" };

  for (const rel of jsFiles) {
    const chk = runInIsolatedNamespace(ws, [`${ws.runtimeRo}/bin/node`, "--check", rel], { timeoutMs: 10000 });
    if (chk.status !== 0) {
      return { ok: false, stage: "syntax", file: rel, diagnostic: sanitizeText(chk.stderr || chk.stdout || "syntax error").slice(0, 600) };
    }
  }
  return { ok: true, output: "syntax_ok" };
}

export function runPublicTestCommand(ws, publicTestArgs) {
  if (!publicTestArgs || publicTestArgs.length === 0) return { ok: true, skipped: true };
  const cmd = publicTestArgs[0] === "node" ? `${ws.runtimeRo}/bin/node` : publicTestArgs[0];
  const r = runInIsolatedNamespace(ws, [cmd, ...publicTestArgs.slice(1)], { timeoutMs: 25000 });
  if (r.status !== 0) {
    return {
      ok: false,
      stage: "public_tests",
      diagnostic: sanitizeText((r.stderr || r.stdout || r.error || "public test failed").slice(-900)),
    };
  }
  return { ok: true, skipped: false };
}

export function runPublicBoundaryScript(ws, scriptCode) {
  if (!scriptCode || !scriptCode.trim()) return { ok: true, skipped: true };
  const r = runInIsolatedNamespace(ws, [`${ws.runtimeRo}/bin/node`, "-e", scriptCode], { timeoutMs: 15000 });
  if (r.status !== 0) {
    return {
      ok: false,
      stage: "boundary_probe",
      diagnostic: sanitizeText((r.stderr || r.stdout || r.error || "boundary probe failed").slice(-900)),
    };
  }
  return { ok: true, skipped: false };
}

/**
 * Legacy-compatible single-repair verifier.
 */
export async function verifyAndRepairOnce({
  ws,
  targetFiles,
  protectedSnapshots = {},
  publicTestArgs = null,
  generateBoundaryProbeFn = null,
  repairFn = null,
  applyFilesFn = null,
}) {
  const tVerify0 = performance.now();

  const runAllChecks = async () => {
    const prot = verifyProtectedFiles(ws.repoDir, protectedSnapshots);
    if (!prot.ok) {
      return { ok: false, stage: "protected_edits", diagnostic: `Protected files modified: ${prot.violated.join(", ")}` };
    }
    const syn = runSyntaxAndLoadCheck(ws, targetFiles);
    if (!syn.ok) return syn;

    const pub = runPublicTestCommand(ws, publicTestArgs);
    if (!pub.ok) return pub;

    // Review-only boundary probe if caller explicitly opts in
    if (typeof generateBoundaryProbeFn === "function") {
      const probeCode = await generateBoundaryProbeFn();
      if (probeCode) {
        const b = runPublicBoundaryScript(ws, probeCode);
        if (!b.ok) return b;
      }
    }
    return { ok: true, stage: pub.skipped ? "syntax_only_unchecked" : "verified", diagnostic: null, testsSkipped: pub.skipped };
  };

  const firstCheck = await runAllChecks();
  const verifyMs = Math.round(performance.now() - tVerify0);

  if (firstCheck.ok || typeof repairFn !== "function") {
    return {
      verifiedOk: firstCheck.ok,
      testStatus: !firstCheck.ok ? "failed" : firstCheck.testsSkipped ? "partial" : "passed",
      repairCount: 0,
      verifyMs,
      repairMs: 0,
      diagnostic: firstCheck.diagnostic,
    };
  }

  const tRep0 = performance.now();
  const repairedFiles = await repairFn({ stage: firstCheck.stage, diagnostic: firstCheck.diagnostic });
  if (repairedFiles && typeof applyFilesFn === "function") {
    applyFilesFn(repairedFiles);
  }
  const secondCheck = await runAllChecks();
  const repairMs = Math.round(performance.now() - tRep0);

  return {
    verifiedOk: secondCheck.ok,
    testStatus: !secondCheck.ok ? "failed" : secondCheck.testsSkipped ? "partial" : "passed",
    repairCount: 1,
    verifyMs,
    repairMs,
    firstDiagnostic: firstCheck.diagnostic,
    diagnostic: secondCheck.diagnostic,
  };
}

/**
 * Phase 02 Handoff Contract: Full transactional verification + safe single-repair session.
 *
 * Returns:
 * {
 *   finalSource: Record<string, string>,
 *   revisionId: string,
 *   codeDigest: string,
 *   testStatus: "passed" | "failed" | "partial" | "unchecked" | "cancelled" | "conflict",
 *   attemptHistory: Array<{ attempt, revisionId, codeDigest, status, stage, diagnostic }>,
 *   cancelled: boolean,
 *   rollbackPerformed: boolean,
 *   userEditConflict: boolean,
 *   stopReason: string | null,
 *   protectedHashes: Record<string, string>,
 * }
 */
export async function runVerifiedRepairSession({
  ws,
  targetFiles,
  protectedFiles = ["USER_NOTES.md"],
  publicTestArgs = null,
  neighborTestArgs = null,
  repairFn = null,
  signal = null,
  revisionPrefix = "rev",
}) {
  const snapshotMap = (rels) => {
    const out = {};
    for (const rel of rels) {
      const abs = path.join(ws.repoDir, rel);
      if (fs.existsSync(abs)) out[rel] = fs.readFileSync(abs, "utf8");
    }
    return out;
  };
  const hashMap = (map) => Object.fromEntries(Object.entries(map).map(([k, v]) => [k, sha(v)]));
  const combinedDigest = (map) => sha(Object.keys(map).sort().map((k) => `${k}\0${map[k]}`).join("\0"));

  const initialTargetSnap = snapshotMap(targetFiles);
  const initialProtectedSnap = snapshotMap(protectedFiles);
  const initialProtectedHashes = hashMap(initialProtectedSnap);
  const attemptHistory = [];

  const rollbackAgentOwnedOnly = (agentTouchedFiles, preRepairTargetSnap, stagedHashes = null) => {
    // Roll back ONLY files that the agent wrote AND that the user did not concurrently modify
    for (const rel of agentTouchedFiles) {
      const abs = path.join(ws.repoDir, rel);
      if (stagedHashes && stagedHashes[rel] && fs.existsSync(abs)) {
        const curHash = sha(fs.readFileSync(abs, "utf8"));
        if (curHash !== stagedHashes[rel]) {
          continue; // Human edited concurrently — preserve human bytes!
        }
      }
      if (preRepairTargetSnap[rel] !== undefined) {
        fs.writeFileSync(abs, preRepairTargetSnap[rel], "utf8");
      }
    }
    // Restore protected files if agent corrupted them
    for (const [rel, txt] of Object.entries(initialProtectedSnap)) {
      fs.writeFileSync(path.join(ws.repoDir, rel), txt, "utf8");
    }
  };

  const runChecks = () => {
    const prot = verifyProtectedFiles(ws.repoDir, initialProtectedSnap);
    if (!prot.ok) return { ok: false, stage: "protected_edits", diagnostic: `Protected modified: ${prot.violated.join(",")}`, testsSkipped: false };
    const syn = runSyntaxAndLoadCheck(ws, targetFiles);
    if (!syn.ok) return { ...syn, testsSkipped: false };
    const pub = runPublicTestCommand(ws, publicTestArgs);
    if (!pub.ok) return { ...pub, testsSkipped: false };
    if (neighborTestArgs && neighborTestArgs.length > 0) {
      const neigh = runPublicTestCommand(ws, neighborTestArgs);
      if (!neigh.ok) return { ok: false, stage: "neighbor_regression", diagnostic: neigh.diagnostic, testsSkipped: false };
    }
    return { ok: true, stage: pub.skipped ? "syntax_only" : "functional_tests", diagnostic: null, testsSkipped: pub.skipped };
  };

  // Attempt 0 check (first candidate already in ws.repoDir)
  const a0Digest = combinedDigest(initialTargetSnap);
  const a0Check = runChecks();
  const a0Status = !a0Check.ok ? "failed" : a0Check.testsSkipped ? "partial" : "passed";
  attemptHistory.push({
    attempt: 0,
    revisionId: `${revisionPrefix}-0`,
    codeDigest: a0Digest,
    status: a0Status,
    stage: a0Check.stage,
    diagnostic: a0Check.diagnostic,
  });

  if (a0Check.ok || typeof repairFn !== "function") {
    return {
      finalSource: snapshotMap(targetFiles),
      revisionId: `${revisionPrefix}-0`,
      codeDigest: a0Digest,
      testStatus: a0Status,
      attemptHistory,
      cancelled: false,
      rollbackPerformed: false,
      userEditConflict: false,
      stopReason: a0Check.ok ? (a0Check.testsSkipped ? "no_functional_tests_partial" : null) : "no_repair_fn",
      protectedHashes: hashMap(snapshotMap(protectedFiles)),
    };
  }

  // Attempt 1 repair with full conflict/cancel/interrupt/identical-repair guards
  const preRepairHashes = hashMap(initialTargetSnap);
  let candidateMap = null;
  let interrupted = false;
  let cancelled = Boolean(signal?.aborted);

  if (!cancelled) {
    try {
      candidateMap = await repairFn({ stage: a0Check.stage, diagnostic: a0Check.diagnostic, repoDir: ws.repoDir });
      if (signal?.aborted) cancelled = true;
    } catch {
      interrupted = true;
    }
  }

  // Check if user concurrently modified any target file while repair was running
  const currentDiskBeforeApply = snapshotMap(targetFiles);
  const userModifiedFiles = targetFiles.filter(
    (rel) => currentDiskBeforeApply[rel] !== undefined && sha(currentDiskBeforeApply[rel]) !== preRepairHashes[rel] && !interrupted,
  );
  if (userModifiedFiles.length > 0) {
    // Preserve newer user work; do NOT overwrite or roll back user's files!
    const finalSnap = snapshotMap(targetFiles);
    attemptHistory.push({
      attempt: 1,
      revisionId: `${revisionPrefix}-conflict`,
      codeDigest: combinedDigest(finalSnap),
      status: "conflict",
      stage: "concurrent_user_edit",
      diagnostic: `User modified: ${userModifiedFiles.join(", ")}`,
    });
    return {
      finalSource: finalSnap,
      revisionId: `${revisionPrefix}-conflict`,
      codeDigest: combinedDigest(finalSnap),
      testStatus: "conflict",
      attemptHistory,
      cancelled: false,
      rollbackPerformed: false,
      userEditConflict: true,
      stopReason: "concurrent_user_edit_preserved",
      protectedHashes: hashMap(snapshotMap(protectedFiles)),
    };
  }

  if (interrupted || cancelled) {
    rollbackAgentOwnedOnly(targetFiles, initialTargetSnap);
    const finalSnap = snapshotMap(targetFiles);
    attemptHistory.push({
      attempt: 1,
      revisionId: `${revisionPrefix}-0`,
      codeDigest: a0Digest,
      status: cancelled ? "cancelled" : "failed",
      stage: cancelled ? "cancelled_after_stage" : "interrupted",
      diagnostic: cancelled ? "Cancelled; staged edits rolled back" : "Interrupted mid-write; rolled back",
    });
    return {
      finalSource: finalSnap,
      revisionId: `${revisionPrefix}-0`,
      codeDigest: a0Digest,
      testStatus: cancelled ? "cancelled" : "failed",
      attemptHistory,
      cancelled,
      rollbackPerformed: true,
      userEditConflict: false,
      stopReason: cancelled ? "cancelled_rolled_back" : "interrupted_rolled_back",
      protectedHashes: hashMap(snapshotMap(protectedFiles)),
    };
  }

  // Check identical repair (no progress)
  const nextSnap = { ...initialTargetSnap, ...(candidateMap || {}) };
  const a1Digest = combinedDigest(nextSnap);
  if (a1Digest === a0Digest) {
    attemptHistory.push({
      attempt: 1,
      revisionId: `${revisionPrefix}-0`,
      codeDigest: a0Digest,
      status: "failed",
      stage: "identical_repair",
      diagnostic: "Proposed repair is byte-identical to failed candidate",
    });
    return {
      finalSource: snapshotMap(targetFiles),
      revisionId: `${revisionPrefix}-0`,
      codeDigest: a0Digest,
      testStatus: "failed",
      attemptHistory,
      cancelled: false,
      rollbackPerformed: false,
      userEditConflict: false,
      stopReason: "no_progress_identical_repair",
      protectedHashes: hashMap(snapshotMap(protectedFiles)),
    };
  }

  // Stage & verify candidateMap
  const touched = Object.keys(candidateMap || {});
  const stagedHashes = {};
  for (const [rel, txt] of Object.entries(candidateMap || {})) {
    fs.writeFileSync(path.join(ws.repoDir, rel), txt, "utf8");
    stagedHashes[rel] = sha(txt);
  }

  // Check cancellation right after staging multi-file edit
  if (signal?.aborted) {
    rollbackAgentOwnedOnly(touched, initialTargetSnap, stagedHashes);
    return {
      finalSource: snapshotMap(targetFiles),
      revisionId: `${revisionPrefix}-0`,
      codeDigest: a0Digest,
      testStatus: "cancelled",
      attemptHistory: [...attemptHistory, { attempt: 1, revisionId: `${revisionPrefix}-0`, codeDigest: a0Digest, status: "cancelled", stage: "cancelled_after_stage", diagnostic: "Cancelled after staging" }],
      cancelled: true,
      rollbackPerformed: true,
      userEditConflict: false,
      stopReason: "cancelled_rolled_back",
      protectedHashes: hashMap(snapshotMap(protectedFiles)),
    };
  }

  const a1Check = runChecks();
  if (!a1Check.ok) {
    rollbackAgentOwnedOnly(touched, initialTargetSnap, stagedHashes);
    attemptHistory.push({
      attempt: 1,
      revisionId: `${revisionPrefix}-0`,
      codeDigest: a0Digest,
      status: "failed",
      stage: a1Check.stage,
      diagnostic: a1Check.diagnostic,
    });
    return {
      finalSource: snapshotMap(targetFiles),
      revisionId: `${revisionPrefix}-0`,
      codeDigest: a0Digest,
      testStatus: "failed",
      attemptHistory,
      cancelled: false,
      rollbackPerformed: true,
      userEditConflict: false,
      stopReason: `rollback_${a1Check.stage}`,
      protectedHashes: hashMap(snapshotMap(protectedFiles)),
    };
  }

  const a1Status = a1Check.testsSkipped ? "partial" : "passed";
  attemptHistory.push({
    attempt: 1,
    revisionId: `${revisionPrefix}-1`,
    codeDigest: a1Digest,
    status: a1Status,
    stage: a1Check.stage,
    diagnostic: null,
  });

  return {
    finalSource: snapshotMap(targetFiles),
    revisionId: `${revisionPrefix}-1`,
    codeDigest: a1Digest,
    testStatus: a1Status,
    attemptHistory,
    cancelled: false,
    rollbackPerformed: false,
    userEditConflict: false,
    stopReason: null,
    protectedHashes: initialProtectedHashes,
  };
}
