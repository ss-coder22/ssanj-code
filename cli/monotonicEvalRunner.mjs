/**
 * Single-monotonic-clock evaluation lifecycle runner.
 *
 * Tracks launch, first output/provider response, first complete edit, every distinct
 * stable patch snapshot BEFORE the deadline, timeout, child exit (with independent
 * exitReason/code/signal), cleanup, and offline snapshot grading.
 *
 * Any edits occurring after the deadline are excluded from scored snapshots.
 */
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

function hashFiles(repoDir, targetFiles) {
  const h = crypto.createHash("sha256");
  const contents = {};
  for (const rel of targetFiles) {
    const abs = path.join(repoDir, rel);
    const txt = fs.existsSync(abs) ? fs.readFileSync(abs, "utf8") : "";
    contents[rel] = txt;
    h.update(rel + "\0" + txt + "\0");
  }
  return { digest: h.digest("hex"), contents };
}

/**
 * Run a child process with a single monotonic clock and pre-deadline snapshot capture.
 *
 * @param {object} opts
 * @param {string} opts.repoDir - Writable task checkout directory
 * @param {string[]} opts.targetFiles - Target files to snapshot
 * @param {string} opts.command - Executable to spawn
 * @param {string[]} opts.args - Command arguments
 * @param {object} [opts.env] - Process environment
 * @param {number} [opts.deadlineMs=30000] - Hard deadline for scored edits
 * @param {number} [opts.killGraceMs=1500] - Grace window between SIGTERM and SIGKILL
 * @param {number} [opts.pollIntervalMs=40] - Snapshot polling cadence
 * @param {(snapshotContents: Record<string, string>) => { passed: boolean, notesOk?: boolean, detail?: string }} opts.offlineGradeFn
 */
export async function runWithMonotonicLifecycle({
  repoDir,
  targetFiles,
  command,
  args,
  env = process.env,
  deadlineMs = 30000,
  killGraceMs = 1500,
  pollIntervalMs = 40,
  offlineGradeFn,
}) {
  const tLaunch = performance.now();
  const now = () => Math.round(performance.now() - tLaunch);

  const initial = hashFiles(repoDir, targetFiles);
  let lastDigest = initial.digest;
  let firstProviderResponseMs = null;
  let firstCompleteEditMs = null;
  let timeoutTriggeredMs = null;
  let postDeadlineEditObserved = false;
  let timedOut = false;
  let killEscalated = false;

  const preDeadlineSnapshots = [
    { index: 0, elapsedMs: 0, digest: initial.digest, contents: initial.contents, isInitial: true },
  ];

  const captureIfChanged = () => {
    const elapsed = now();
    const cur = hashFiles(repoDir, targetFiles);
    if (cur.digest !== lastDigest) {
      lastDigest = cur.digest;
      if (elapsed <= deadlineMs && !timedOut) {
        if (firstCompleteEditMs === null) firstCompleteEditMs = elapsed;
        preDeadlineSnapshots.push({
          index: preDeadlineSnapshots.length,
          elapsedMs: elapsed,
          digest: cur.digest,
          contents: cur.contents,
          isInitial: false,
        });
      } else {
        postDeadlineEditObserved = true;
      }
    }
  };

  let stdout = "";
  let stderr = "";
  let exitCode = null;
  let exitSignal = null;
  let childExitMs = null;

  await new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: repoDir,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const onData = (chunk, isErr) => {
      if (firstProviderResponseMs === null) firstProviderResponseMs = now();
      if (isErr) stderr += chunk.toString("utf8");
      else stdout += chunk.toString("utf8");
    };
    child.stdout.on("data", (d) => onData(d, false));
    child.stderr.on("data", (d) => onData(d, true));

    const poller = setInterval(captureIfChanged, pollIntervalMs);

    const deadlineTimer = setTimeout(() => {
      timedOut = true;
      timeoutTriggeredMs = now();
      captureIfChanged();
      try { child.kill("SIGTERM"); } catch {}
      setTimeout(() => {
        if (childExitMs === null) {
          killEscalated = true;
          try { child.kill("SIGKILL"); } catch {}
        }
      }, killGraceMs);
    }, deadlineMs);

    child.on("close", (code, signal) => {
      clearInterval(poller);
      clearTimeout(deadlineTimer);
      childExitMs = now();
      exitCode = code;
      exitSignal = signal;
      // Final snapshot capture only if exited within deadline
      if (!timedOut && childExitMs <= deadlineMs) {
        captureIfChanged();
      } else {
        const after = hashFiles(repoDir, targetFiles);
        if (after.digest !== lastDigest) postDeadlineEditObserved = true;
      }
      resolve();
    });
  });

  const providerErrorDetected = /HTTP_429|HTTP_401|HTTP_403|HTTP_503|PROVIDER_REJECT|rate limit|429/i.test(`${stdout}\n${stderr}`);

  let exitReason;
  if (timedOut) {
    exitReason = killEscalated || exitSignal === "SIGKILL" ? "timeout_sigkill" : "timeout_sigterm";
  } else if (providerErrorDetected && exitCode !== 0) {
    exitReason = "provider_rejection";
  } else if (exitCode === 0) {
    exitReason = "exited_clean";
  } else {
    exitReason = "exited_nonzero";
  }

  // Offline grading of pre-deadline snapshots (never returns feedback to agent)
  const snapshotGrades = [];
  let timeToFirstPassingSnapshotMs = null;
  for (const snap of preDeadlineSnapshots) {
    const g = offlineGradeFn(snap.contents);
    snapshotGrades.push({
      index: snap.index,
      elapsedMs: snap.elapsedMs,
      digest: snap.digest.slice(0, 12),
      isInitial: snap.isInitial,
      passed: Boolean(g.passed),
    });
    if (!snap.isInitial && g.passed && timeToFirstPassingSnapshotMs === null) {
      timeToFirstPassingSnapshotMs = snap.elapsedMs;
    }
  }

  // Final scored snapshot is the last pre-deadline snapshot (excludes post-deadline edits!)
  const finalPreDeadlineSnap = preDeadlineSnapshots[preDeadlineSnapshots.length - 1];
  const finalGrade = offlineGradeFn(finalPreDeadlineSnap.contents);
  const elapsedToGradeMs = now();

  return {
    timingsMs: {
      launchMs: 0,
      firstProviderResponseMs,
      firstCompleteEditMs,
      timeoutTriggeredMs,
      elapsedToExitMs: childExitMs,
      timeToFirstPassingSnapshotMs,
      elapsedToGradeMs,
    },
    lifecycle: {
      exitReason,
      exitCode,
      exitSignal,
      timedOut,
      providerErrorDetected,
      postDeadlineEditObserved,
      preDeadlineEditCount: preDeadlineSnapshots.length - 1,
    },
    grading: {
      finalPassed: Boolean(finalGrade.passed),
      notesOk: finalGrade.notesOk ?? true,
      snapshotGrades,
    },
  };
}
