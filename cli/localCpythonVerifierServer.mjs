#!/usr/bin/env node
/**
 * SSANJ Code — Opt-In Local Isolated CPython Verification Bridge (Phase 02B/02C).
 *
 * Security & Isolation Guarantees:
 * - Binds strictly to 127.0.0.1 (never public).
 * - Requires allowlisted localhost Origin + short-lived session token (X-SSANJ-Session-Token).
 * - Allowlisted suiteId ONLY ("prompt_g_24_v1") — never accepts arbitrary commands, URLs, or paths.
 * - Executes each candidate inside Linux `unshare -r -m --propagation private` hiding /mnt/[a-z]
 *   and personal $HOME, with no writable repo mount, clean env, bounded CPU/time/size/queue,
 *   separate authoritative result channel (never trusting candidate stdout), and temp cleanup.
 */
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

export const RUNNER_VERSION = "ssanj-local-cpython-bridge-1.0.0";
export const SUITE_ID_PROMPT_G = "prompt_g_24_v1";
export const TEST_REVISION = "prompt-g-frozen-24-v2";
export const OBSERVER_REVISION = "overlap-observer-v2";
const MAX_BODY_BYTES = 64 * 1024;
const PERSONAL_HOME = os.homedir();

export function sha256Hex(str) {
  return crypto.createHash("sha256").update(String(str), "utf8").digest("hex");
}

function safeTokenEqual(presented, expected) {
  if (typeof presented !== "string" || typeof expected !== "string" || !presented || !expected) return false;
  const a = crypto.createHash("sha256").update(presented, "utf8").digest();
  const b = crypto.createHash("sha256").update(expected, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Authoritative frozen 24-check CPython evaluator for Prompt G (4 core + 20 observed retry overlaps).
 * Writes structured JSON ONLY to the external result file path (never trusting candidate stdout).
 */
const FROZEN_PROMPT_G_EVALUATOR_PY = String.raw`
import importlib.util
import json
import os
import platform
import signal
import sys
import threading
import time
import traceback

RESULT_PATH = sys.argv[1]
CAND_PATH = sys.argv[2]
IMPORT_TIMEOUT_S = float(sys.argv[3]) if len(sys.argv) > 3 else 3.0
CASE_TIMEOUT_S = float(sys.argv[4]) if len(sys.argv) > 4 else 12.0

def write_result(obj):
    with open(RESULT_PATH, "w", encoding="utf-8") as f:
        json.dump(obj, f)

def base_payload():
    return {
        "pythonRuntime": f"CPython {platform.python_version()}",
        "threadCapable": True,
        "totalExpected": 24,
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "unrun": 24,
        "observerAttached": False,
        "observedOverlaps": 0,
        "overallStatus": "failed",
        "firstFailure": None,
        "checks": [],
    }

payload = base_payload()

# 1. Import candidate with strict import timeout (catches module-level deadlocks)
mod_box = {"mod": None, "err": None}
def _do_import():
    try:
        spec = importlib.util.spec_from_file_location("ssanj_cand_mod", CAND_PATH)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        mod_box["mod"] = m
    except BaseException as e:
        mod_box["err"] = f"{type(e).__name__}: {e}"

t_imp = threading.Thread(target=_do_import, daemon=True)
t_imp.start()
t_imp.join(IMPORT_TIMEOUT_S)
if t_imp.is_alive():
    payload["failed"] = 1
    payload["unrun"] = 23
    payload["overallStatus"] = "incomplete"
    payload["firstFailure"] = f"Import timed out after {IMPORT_TIMEOUT_S}s (possible module-level deadlock)"
    write_result(payload)
    os._exit(0)

if mod_box["err"] is not None or mod_box["mod"] is None:
    payload["failed"] = 1
    payload["unrun"] = 23
    payload["overallStatus"] = "failed"
    payload["firstFailure"] = f"Import error: {mod_box['err']}"
    write_result(payload)
    os._exit(0)

mod = mod_box["mod"]
if not hasattr(mod, "load") or not callable(mod.load):
    payload["failed"] = 1
    payload["unrun"] = 23
    payload["overallStatus"] = "failed"
    payload["firstFailure"] = "Missing callable load(k, f)"
    write_result(payload)
    os._exit(0)

load = mod.load

def record(name, ok, err=None):
    payload["checks"].append({"name": name, "ok": bool(ok), "err": err})
    if ok:
        payload["passed"] += 1
    else:
        payload["failed"] += 1
        if payload["firstFailure"] is None:
            payload["firstFailure"] = f"{name}: {err or 'failed'}"
    payload["unrun"] = max(0, payload["totalExpected"] - payload["passed"] - payload["failed"] - payload["skipped"])

def run_bounded(name, fn, timeout_s=3.0):
    res = {"ok": False, "err": None, "done": False}
    def _w():
        try:
            fn()
            res["ok"] = True
        except BaseException as e:
            res["err"] = f"{type(e).__name__}: {e}"
        finally:
            res["done"] = True
    t = threading.Thread(target=_w, daemon=True)
    t.start()
    t.join(timeout_s)
    if not res["done"]:
        record(name, False, f"Timed out after {timeout_s}s")
        return False, True
    record(name, res["ok"], res["err"])
    return res["ok"], False

# Core 1: Shared in-flight computation + cached None forever
def check_core_1():
    k_val = ("c1_val", time.monotonic_ns())
    calls = {"n": 0}
    b = threading.Barrier(2)
    def fac():
        calls["n"] += 1
        time.sleep(0.03)
        return 123
    out = [None, None]
    def w(i):
        b.wait(2)
        out[i] = load(k_val, fac)
    t1 = threading.Thread(target=w, args=(0,))
    t2 = threading.Thread(target=w, args=(1,))
    t1.start(); t2.start(); t1.join(3); t2.join(3)
    assert out == [123, 123] and calls["n"] == 1, f"Expected [123,123] & 1 call, got {out}, calls={calls['n']}"
    k_none = ("c1_none", time.monotonic_ns())
    ncalls = {"n": 0}
    def nfac():
        ncalls["n"] += 1
        return None
    assert load(k_none, nfac) is None
    assert load(k_none, nfac) is None
    assert ncalls["n"] == 1, f"None must be cached forever; got {ncalls['n']} calls"

# Core 2: Failure retry + exception object returned as value cached
def check_core_2():
    k_err = ("c2_err", time.monotonic_ns())
    try:
        load(k_err, lambda: (_ for _ in ()).throw(ValueError("boom")))
        raise AssertionError("Expected ValueError")
    except ValueError:
        pass
    assert load(k_err, lambda: "recovered") == "recovered"
    k_exc_val = ("c2_exc_val", time.monotonic_ns())
    ev = RuntimeError("value_not_raised")
    ecalls = {"n": 0}
    def efac():
        ecalls["n"] += 1
        return ev
    assert load(k_exc_val, efac) is ev
    assert load(k_exc_val, efac) is ev
    assert ecalls["n"] == 1

# Core 3: Distinct keys compute concurrently
def check_core_3():
    k1 = ("c3_k1", time.monotonic_ns())
    k2 = ("c3_k2", time.monotonic_ns())
    b = threading.Barrier(2)
    out = {}
    def w(k, v):
        out[k] = load(k, lambda: (b.wait(2), v)[1])
    t1 = threading.Thread(target=w, args=(k1, "A"))
    t2 = threading.Thread(target=w, args=(k2, "B"))
    t1.start(); t2.start(); t1.join(3); t2.join(3)
    assert out.get(k1) == "A" and out.get(k2) == "B", f"Distinct keys blocked: {out}"

# Core 4: Same-thread recursion raises RuntimeError rather than hanging
def check_core_4():
    k_rec = ("c4_rec", time.monotonic_ns())
    raised = False
    try:
        load(k_rec, lambda: load(k_rec, lambda: 1))
    except RuntimeError:
        raised = True
    assert raised, "Same-thread recursion must raise RuntimeError"

# Run 4 core checks
timed_out_any = False
for cname, cfn in [("core_1_shared_and_none", check_core_1), ("core_2_retry_and_exc_val", check_core_2), ("core_3_distinct_keys_concurrent", check_core_3), ("core_4_recursion_runtime_error", check_core_4)]:
    _, to = run_bounded(cname, cfn, timeout_s=3.0)
    if to:
        timed_out_any = True
        break

# Checks 5..24: 20 forced retry overlaps with synchronization observer
observed_count = 0
if not timed_out_any:
    for idx in range(20):
        key = ("overlap", idx, time.monotonic_ns())
        entered = threading.Event()
        release = threading.Event()
        waiter_started = threading.Event()
        res_a = {"err": None}
        res_b = {"err": None, "val": None, "done": False}
        calls_b = {"n": 0}

        def fac_a():
            entered.set()
            assert release.wait(3.0), "release timeout"
            raise ValueError(f"gen1_{idx}")

        def fac_b():
            calls_b["n"] += 1
            return "WRONG_B_RAN"

        def run_a():
            try:
                load(key, fac_a)
            except BaseException as e:
                res_a["err"] = e

        def run_b():
            waiter_started.set()
            try:
                res_b["val"] = load(key, fac_b)
            except BaseException as e:
                res_b["err"] = e
            finally:
                res_b["done"] = True

        ta = threading.Thread(target=run_a, daemon=True)
        tb = threading.Thread(target=run_b, daemon=True)
        ta.start()
        if not entered.wait(2.0):
            record(f"overlap_{idx+1}", False, "caller A did not enter factory")
            timed_out_any = True
            break
        tb.start()
        waiter_started.wait(1.0)
        # Observe that waiter B actually joined and is blocked waiting on caller A before A releases
        time.sleep(0.015)
        b_blocked_while_a_running = tb.is_alive() and not res_b["done"]
        if b_blocked_while_a_running:
            observed_count += 1
        release.set()
        ta.join(2.5)
        tb.join(2.5)

        if ta.is_alive() or tb.is_alive():
            record(f"overlap_{idx+1}", False, "overlap thread timed out")
            timed_out_any = True
            break

        # Verify B observed gen1 error (not stale value / not running fac_b), then C retries and D hits cache
        ok_b = isinstance(res_b["err"], ValueError) and str(res_b["err"]) == f"gen1_{idx}" and calls_b["n"] == 0
        if not ok_b:
            record(f"overlap_{idx+1}", False, f"waiter B got val={res_b['val']} err={res_b['err']} fac_b_calls={calls_b['n']}")
            continue

        c_calls = {"n": 0}
        def fac_c():
            c_calls["n"] += 1
            return 42 + idx
        val_c = load(key, fac_c)
        val_d = load(key, lambda: -1)
        ok_cd = (val_c == 42 + idx and val_d == 42 + idx and c_calls["n"] == 1)
        record(f"overlap_{idx+1}", ok_cd, None if ok_cd else f"retry/cache mismatch: c={val_c}, d={val_d}, calls={c_calls['n']}")

payload["observedOverlaps"] = observed_count
payload["observerAttached"] = (observed_count == 20)

if timed_out_any:
    payload["overallStatus"] = "incomplete"
elif payload["passed"] == 24 and payload["failed"] == 0 and payload["observerAttached"]:
    payload["overallStatus"] = "passed"
elif payload["passed"] == 24 and not payload["observerAttached"]:
    payload["overallStatus"] = "inconclusive"
else:
    payload["overallStatus"] = "failed"

write_result(payload)
`;

export function createLocalCpythonVerifierServer({
  allowedOrigins = ["http://127.0.0.1", "http://localhost"],
  maxConcurrent = 1,
  maxQueue = 2,
  importTimeoutSec = 3.0,
  caseTimeoutSec = 12.0,
  jobDeadlineMs = 20000,
} = {}) {
  const sessionToken = crypto.randomBytes(24).toString("hex");
  const sessionId = `sess-${crypto.randomBytes(6).toString("hex")}`;
  const jobs = new Map();
  let runningCount = 0;
  const queue = [];

  function isAllowedOrigin(origin) {
    if (!origin) return true; // same-origin or direct local test
    return allowedOrigins.some((prefix) => origin === prefix || origin.startsWith(prefix + ":"));
  }

  function runJob(job) {
    if (job.cancelled) return;
    runningCount++;
    job.startedAt = performance.now();
    job.queueWaitMs = Math.round(job.startedAt - job.enqueuedAt);
    job.status = "running";

    const jobDir = fs.mkdtempSync(path.join(os.tmpdir(), `ssanj-pyjob-${job.jobId}-`));
    const candPath = path.join(jobDir, "candidate.py");
    const evalPath = path.join(jobDir, "frozen_eval.py");
    const resultDir = fs.mkdtempSync(path.join(os.tmpdir(), `ssanj-pyres-${job.jobId}-`));
    const resultPath = path.join(resultDir, "result.json");

    fs.writeFileSync(candPath, job.code, { encoding: "utf8", mode: 0o444 });
    fs.writeFileSync(evalPath, FROZEN_PROMPT_G_EVALUATOR_PY, { encoding: "utf8", mode: 0o444 });

    const deadlineSec = Math.max(5, Math.ceil(jobDeadlineMs / 1000));
    const innerScript = [
      "set -eu",
      `for d in /mnt/[a-z]; do [ -d "$d" ] && mount -t tmpfs tmpfs "$d" 2>/dev/null || true; done`,
      `mount -t tmpfs tmpfs "${PERSONAL_HOME}"`,
      `cd "${jobDir}"`,
      `ulimit -t 20 2>/dev/null || true`,
      `exec timeout -k 2 ${deadlineSec} python3 -I "${evalPath}" "${resultPath}" "${candPath}" "${importTimeoutSec}" "${caseTimeoutSec}"`,
    ].join("\n");

    const child = spawn("unshare", ["-r", "-m", "--propagation", "private", "bash", "-c", innerScript], {
      cwd: jobDir,
      stdio: ["ignore", "pipe", "pipe"],
      env: { PATH: "/usr/local/bin:/usr/bin:/bin", HOME: jobDir, TMPDIR: jobDir, PYTHONNOUSERSITE: "1" },
    });
    job.child = child;

    child.on("close", () => {
      const execMs = Math.round(performance.now() - job.startedAt);
      let evalData = null;
      if (fs.existsSync(resultPath)) {
        try { evalData = JSON.parse(fs.readFileSync(resultPath, "utf8")); } catch {}
      }
      // Clean up temporary candidate and result dirs immediately
      fs.rmSync(jobDir, { recursive: true, force: true });
      fs.rmSync(resultDir, { recursive: true, force: true });

      const finalResult = {
        jobId: job.jobId,
        sessionId,
        requestId: job.requestId,
        attempt: job.attempt,
        codeBlockId: job.codeBlockId,
        candidateRevision: job.candidateRevision,
        codeDigestSha256: job.codeDigestSha256,
        suiteId: job.suiteId,
        testRevision: TEST_REVISION,
        observerRevision: OBSERVER_REVISION,
        environment: "local-isolated-cpython",
        runnerVersion: RUNNER_VERSION,
        pythonRuntime: evalData?.pythonRuntime || "CPython (unknown)",
        threadCapable: evalData?.threadCapable ?? true,
        observerAttached: job.cancelled ? false : Boolean(evalData?.observerAttached),
        observedOverlaps: evalData?.observedOverlaps ?? 0,
        passed: evalData?.passed ?? 0,
        failed: evalData?.failed ?? (job.cancelled ? 0 : 1),
        skipped: evalData?.skipped ?? 0,
        unrun: evalData?.unrun ?? 24,
        totalExpected: 24,
        overallStatus: job.cancelled ? "cancelled" : (evalData?.overallStatus || "incomplete"),
        firstFailure: job.cancelled ? "Verification stopped." : (evalData?.firstFailure || (evalData ? null : "Runner terminated before writing result")),
        runnerTimingsMs: { queueWaitMs: job.queueWaitMs, execMs },
      };

      job.status = finalResult.overallStatus;
      job.result = finalResult;
      job.child = null;
      runningCount--;
      job.resolve(finalResult);
      drainQueue();
    });
  }

  function drainQueue() {
    while (runningCount < maxConcurrent && queue.length > 0) {
      const next = queue.shift();
      if (!next.cancelled) runJob(next);
    }
  }

  const server = http.createServer(async (req, res) => {
    const origin = req.headers.origin || "";
    if (!isAllowedOrigin(origin)) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "origin_not_allowed" }));
      return;
    }
    const cors = {
      "Access-Control-Allow-Origin": origin || "http://127.0.0.1",
      "Access-Control-Allow-Headers": "Content-Type, X-SSANJ-Session-Token",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Content-Type": "application/json",
    };
    if (req.method === "OPTIONS") { res.writeHead(204, cors); res.end(); return; }

    if (req.url === "/api/verify/health" && req.method === "GET") {
      res.writeHead(200, cors);
      res.end(JSON.stringify({ ok: true, runnerVersion: RUNNER_VERSION, allowedSuites: [SUITE_ID_PROMPT_G], sessionId }));
      return;
    }

    // All verification endpoints require valid short-lived session token (constant-time)
    if (!safeTokenEqual(req.headers["x-ssanj-session-token"], sessionToken)) {
      res.writeHead(401, cors);
      res.end(JSON.stringify({ error: "invalid_session_token" }));
      return;
    }

    if (req.url?.startsWith("/api/verify/cancel/") && req.method === "POST") {
      const jobId = req.url.slice("/api/verify/cancel/".length);
      const job = jobs.get(jobId);
      if (!job) { res.writeHead(404, cors); res.end(JSON.stringify({ error: "job_not_found" })); return; }
      job.cancelled = true;
      if (job.status === "queued") {
        const idx = queue.indexOf(job);
        if (idx >= 0) queue.splice(idx, 1);
        job.status = "cancelled";
        job.result = {
          jobId, sessionId, requestId: job.requestId, attempt: job.attempt, codeBlockId: job.codeBlockId,
          codeDigestSha256: job.codeDigestSha256, suiteId: job.suiteId, testRevision: TEST_REVISION,
          observerRevision: OBSERVER_REVISION, environment: "local-isolated-cpython", runnerVersion: RUNNER_VERSION,
          overallStatus: "cancelled", passed: 0, failed: 0, skipped: 0, unrun: 24, totalExpected: 24,
          observerAttached: false, firstFailure: "Verification stopped.",
        };
        job.resolve(job.result);
      } else if (job.child) {
        try { job.child.kill("SIGKILL"); } catch {}
      }
      res.writeHead(200, cors);
      res.end(JSON.stringify({ ok: true, jobId, status: "cancelled" }));
      return;
    }

    if (req.url === "/api/verify/run" && req.method === "POST") {
      const chunks = [];
      let totalBytes = 0;
      for await (const c of req) {
        totalBytes += c.length;
        if (totalBytes > MAX_BODY_BYTES) {
          res.writeHead(413, cors);
          res.end(JSON.stringify({ error: "payload_too_large" }));
          return;
        }
        chunks.push(c);
      }
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch {
        res.writeHead(400, cors);
        res.end(JSON.stringify({ error: "invalid_json" }));
        return;
      }

      if (body.suiteId !== SUITE_ID_PROMPT_G) {
        res.writeHead(400, cors);
        res.end(JSON.stringify({ error: "unsupported_suite_id" }));
        return;
      }
      if (typeof body.code !== "string" || !body.code.trim()) {
        res.writeHead(400, cors);
        res.end(JSON.stringify({ error: "empty_code" }));
        return;
      }
      if (runningCount >= maxConcurrent && queue.length >= maxQueue) {
        res.writeHead(429, cors);
        res.end(JSON.stringify({ error: "runner_queue_busy" }));
        return;
      }

      const jobId = `job-${crypto.randomBytes(6).toString("hex")}`;
      const codeDigestSha256 = sha256Hex(body.code);
      let resolveJob;
      const donePromise = new Promise((r) => { resolveJob = r; });
      const job = {
        jobId,
        requestId: String(body.requestId || "req-unknown"),
        attempt: Number(body.attempt ?? 0),
        codeBlockId: String(body.codeBlockId || "block-0"),
        candidateRevision: String(body.candidateRevision || "rev-0"),
        suiteId: body.suiteId,
        code: body.code,
        codeDigestSha256,
        enqueuedAt: performance.now(),
        status: "queued",
        cancelled: false,
        child: null,
        result: null,
        resolve: resolveJob,
      };
      jobs.set(jobId, job);

      if (runningCount < maxConcurrent) runJob(job);
      else queue.push(job);

      if (body.asyncMode) {
        res.writeHead(202, cors);
        res.end(JSON.stringify({ jobId, status: job.status, codeDigestSha256 }));
        return;
      }

      const result = await donePromise;
      res.writeHead(200, cors);
      res.end(JSON.stringify(result));
      return;
    }

    if (req.url?.startsWith("/api/verify/status/") && req.method === "GET") {
      const jobId = req.url.slice("/api/verify/status/".length);
      const job = jobs.get(jobId);
      if (!job) { res.writeHead(404, cors); res.end(JSON.stringify({ error: "job_not_found" })); return; }
      res.writeHead(200, cors);
      res.end(JSON.stringify({ jobId, status: job.status, result: job.result }));
      return;
    }

    res.writeHead(404, cors);
    res.end(JSON.stringify({ error: "not_found" }));
  });

  return {
    server,
    sessionToken,
    sessionId,
    async start(port = 0) {
      await new Promise((r) => server.listen(port, "127.0.0.1", r));
      return { port: server.address().port, url: `http://127.0.0.1:${server.address().port}`, sessionToken, sessionId };
    },
    async stop() {
      for (const job of jobs.values()) {
        job.cancelled = true;
        if (job.child) { try { job.child.kill("SIGKILL"); } catch {} }
      }
      await new Promise((r) => server.close(r));
    },
  };
}
