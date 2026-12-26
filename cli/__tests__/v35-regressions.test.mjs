// Copyright (c) 2026 Sanjai Suri. All Rights Reserved.
// SSANJ Code v3.5.0 Regression & Defense Verification Suite (node:test).
// Note: orbzz's original cli/__tests__ directory was inaccessible due to private repo 403;
// this suite explicitly covers all 19 Track A bug fixes and all new v3.5.0 security/engine defenses.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  PATCH_NUDGE_MESSAGE,
  createPatchNudgeTracker,
  formatCommandOutput,
  fuzzyApplyPatchText,
  isTransientStreamError,
  normalizeReadRange,
  resolveSafeWorkspacePath,
} from "../ssanj-tui.mjs";
import {
  DEFAULT_PROTECTED_GLOBS,
  ensureShadowNodeModulesSymlink,
  executeSandboxedCommand,
  formatSandboxModeLabel,
  guardProtectedWrite,
  matchProtectedPath,
} from "../sandboxBridge.mjs";
import { inspectDiffAdversarial, runMutationSanityCheck } from "../adversarialVerifier.mjs";
import { ProofWriter } from "../proofWriter.mjs";
import { TransactionalEngine, evaluateCalibratedUncertainty, readAndVerifyAuditLog, resolveSsanjRuntimeDir } from "../txRuntime.mjs";
import { TypedToolLoop } from "../codingWorkflowEngine.mjs";
import { verifyAuditBundle } from "../../packages/ssanj-verify/src/index.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_DIR = path.resolve(__dirname, "..");

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initTempGitRepo(prefix = "ssanj-v35-git-") {
  const dir = makeTempDir(prefix);
  spawnSync("git", ["init", "-b", "main"], { cwd: dir, stdio: "ignore" });
  spawnSync("git", ["config", "user.email", "test@ssanj.local"], { cwd: dir, stdio: "ignore" });
  spawnSync("git", ["config", "user.name", "SSANJ Test"], { cwd: dir, stdio: "ignore" });
  fs.writeFileSync(path.join(dir, "index.mjs"), "export function eq(a, b) {\n  return a === b;\n}\n", "utf8");
  spawnSync("git", ["add", "."], { cwd: dir, stdio: "ignore" });
  spawnSync("git", ["commit", "-m", "init"], { cwd: dir, stdio: "ignore" });
  return dir;
}

describe("Track A Core Bug Fix Regressions", () => {
  it("resolveSafeWorkspacePath allows in-root absolute/relative paths and blocks .. and sibling-prefix escapes", () => {
    const root = makeTempDir("ssanj-safe-path-");
    const sibling = `${root}-evil`;
    fs.mkdirSync(sibling, { recursive: true });
    try {
      const absOk = resolveSafeWorkspacePath(root, path.join(root, "src", "app.mjs"));
      assert.equal(absOk.ok, true);
      assert.equal(absOk.rel, "src/app.mjs");

      const relOk = resolveSafeWorkspacePath(root, "lib/util.js");
      assert.equal(relOk.ok, true);
      assert.equal(relOk.rel, "lib/util.js");

      const dotDot = resolveSafeWorkspacePath(root, "../secret.txt");
      assert.equal(dotDot.ok, false);

      const siblingEscape = resolveSafeWorkspacePath(root, path.join(sibling, "pwn.js"));
      assert.equal(siblingEscape.ok, false);

      const empty = resolveSafeWorkspacePath(root, "   ");
      assert.equal(empty.ok, false);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(sibling, { recursive: true, force: true });
    }
  });

  it("normalizeReadRange swaps inverted ranges and shows tail notice when startLine exceeds file length", () => {
    const swapped = normalizeReadRange(100, 40, 20);
    assert.equal(swapped.start, 20);
    assert.equal(swapped.end, 40);
    assert.match(swapped.note, /Auto-corrected inverted range/i);

    const pastEnd = normalizeReadRange(120, 500, 520);
    assert.equal(pastEnd.start, 61);
    assert.equal(pastEnd.end, 120);
    assert.match(pastEnd.note, /exceeds file length 120/i);

    const empty = normalizeReadRange(0, 1, 10);
    assert.equal(empty.end, 0);
  });

  it("formatCommandOutput preserves head 1,000 chars and tail output under maxChars=4500", () => {
    const head = "H".repeat(1200);
    const mid = "M".repeat(3000);
    const tail = "T".repeat(4000);
    const out = formatCommandOutput(head + mid + tail, "", 4500);
    assert.ok(out.startsWith("H".repeat(1000)), "must preserve first 1,000 chars");
    assert.ok(out.includes("...[truncated "), "must include truncation notice");
    assert.ok(out.endsWith("T".repeat(3460)), "must preserve trailing ~3,460/3,500 chars");
  });

  it("fuzzyApplyPatchText preserves literal $&, $1, and $$ replacement tokens", () => {
    const orig = "const msg = 'OLD_TOKEN';\n";
    const repl = "const msg = '$& | $1 | $$ | $`';\n";
    const res = fuzzyApplyPatchText(orig, "const msg = 'OLD_TOKEN';", "const msg = '$& | $1 | $$ | $`';");
    assert.equal(res.ok, true);
    assert.equal(res.mode, "exact");
    assert.equal(res.nextContent, repl);

    // Ensure sibling engines also use callback replacers to prevent $& corruption
    const evalSrc = fs.readFileSync(path.join(CLI_DIR, "evalHarness.mjs"), "utf8");
    const swarmSrc = fs.readFileSync(path.join(CLI_DIR, "swarmEngine.mjs"), "utf8");
    const wfSrc = fs.readFileSync(path.join(CLI_DIR, "codingWorkflowEngine.mjs"), "utf8");
    assert.ok(evalSrc.includes("() => task.patch.newText"), "evalHarness must use () => task.patch.newText");
    assert.ok(swarmSrc.includes("() => newNorm"), "swarmEngine must use () => newNorm");
    assert.ok(wfSrc.includes("() => args.content"), "codingWorkflowEngine must use () => args.content");
  });

  it("evaluateCalibratedUncertainty avoids false positives on negated deletion and unrelated 'token'/'key' terms", () => {
    const negated = evaluateCalibratedUncertainty("Fix formatBytes in src/bytes.ts and do not delete existing tests");
    assert.notEqual(negated.riskDomain, "data_deletion");

    const positiveDel = evaluateCalibratedUncertainty("Delete all rows from users table");
    assert.equal(positiveDel.riskDomain, "data_deletion");

    const authToken = evaluateCalibratedUncertainty("Rotate oauth refresh token in auth service");
    assert.equal(authToken.riskDomain, "auth");

    const uiToken = evaluateCalibratedUncertainty("Update design token spacing in src/theme.css");
    assert.notEqual(uiToken.riskDomain, "auth");
  });

  it("isTransientStreamError matches transient HTTP/network failures only", () => {
    assert.equal(isTransientStreamError(new Error("HTTP 429 rate limit exceeded")), true);
    assert.equal(isTransientStreamError(new Error("Stream idle timeout (90s with no tokens)")), true);
    assert.equal(isTransientStreamError(new Error("HTTP 401 unauthorized")), false);
  });

  it("cli/fsSearch.mjs pure-Node fallback skips node_modules, .env, *.pem, and *.key", () => {
    const dir = makeTempDir("ssanj-fssearch-");
    try {
      fs.mkdirSync(path.join(dir, "src"), { recursive: true });
      fs.mkdirSync(path.join(dir, "node_modules", "pkg"), { recursive: true });
      fs.writeFileSync(path.join(dir, "src", "app.js"), "const NEEDLE = 42;\n", "utf8");
      fs.writeFileSync(path.join(dir, "node_modules", "pkg", "dep.js"), "const NEEDLE = 99;\n", "utf8");
      fs.writeFileSync(path.join(dir, ".env"), "NEEDLE=secret_env\n", "utf8");
      fs.writeFileSync(path.join(dir, "cert.pem"), "NEEDLE=secret_pem\n", "utf8");
      fs.writeFileSync(path.join(dir, "priv.key"), "NEEDLE=secret_key\n", "utf8");

      const fsSearchUrl = new URL("../fsSearch.mjs", import.meta.url).href;
      const script = `
        import { globFiles, grepText } from ${JSON.stringify(fsSearchUrl)};
        const g = globFiles(${JSON.stringify(dir)}, "**/*");
        const s = grepText(${JSON.stringify(dir)}, "NEEDLE");
        console.log(JSON.stringify({ g, s }));
      `;
      // Clear PATH so hasRipgrep() returns false and exercises the pure-Node fallback path!
      const res = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
        env: { PATH: "" },
        encoding: "utf8",
      });
      assert.equal(res.status, 0, res.stderr);
      const { g, s } = JSON.parse(res.stdout.trim());
      assert.equal(g.engine, "node-fs");
      assert.equal(s.engine, "node-fs");
      assert.ok(g.files.includes("src/app.js"));
      assert.ok(!g.files.some((f) => f.includes("node_modules") || f.endsWith(".env") || f.endsWith(".pem") || f.endsWith(".key")));
      assert.ok(s.output.includes("src/app.js"));
      assert.ok(!s.output.includes("secret_env") && !s.output.includes("secret_pem") && !s.output.includes("secret_key"));
      assert.ok(!s.output.includes("node_modules"));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("v3.5.0 OS Sandbox Bridge, Protected Paths & Clean Git Runtime", () => {
  it("sandboxBridge formats honest mode labels and fails closed when requireStrict is true and unavailable", async () => {
    assert.equal(formatSandboxModeLabel({ mode: "strict", platform: "linux", unshareAvailable: true }), "strict (linux-unshare)");
    assert.equal(formatSandboxModeLabel({ mode: "strict", platform: "darwin", seatbeltAvailable: true }), "strict (macos-seatbelt)");
    assert.equal(formatSandboxModeLabel({ mode: "degraded", platform: "linux" }), "degraded (worktree+proxy)");

    const dir = makeTempDir("ssanj-sbx-test-");
    try {
      const blocked = await executeSandboxedCommand({
        worktreePath: dir,
        command: "echo SHOULD_NOT_RUN",
        requireStrict: true,
        probeFn: () => ({ platform: "linux", mode: "degraded", notes: ["unshare blocked in test"] }),
      });
      assert.equal(blocked.ok, false);
      assert.equal(blocked.exitCode, 2);
      assert.equal(blocked.modeLabel, "degraded (worktree+proxy)");
      assert.equal(blocked.stdout, "");
      assert.match(blocked.error, /Strict sandbox mode required/i);

      const okRes = await executeSandboxedCommand({
        worktreePath: dir,
        command: "echo HELLO_SBX",
        requireStrict: false,
      });
      assert.equal(okRes.ok, true);
      assert.equal(okRes.exitCode, 0);
      assert.match(okRes.output, /HELLO_SBX/);
      assert.ok(
        ["strict (linux-unshare)", "strict (macos-seatbelt)", "degraded (worktree+proxy)"].includes(okRes.modeLabel),
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("protected paths guard blocks test/CI/policy writes unless unlockProtected is true and records policy_violation", () => {
    const ws = makeTempDir("ssanj-prot-");
    try {
      assert.ok(DEFAULT_PROTECTED_GLOBS.includes("tests/**"));
      assert.ok(DEFAULT_PROTECTED_GLOBS.includes(".github/workflows/**"));
      assert.ok(DEFAULT_PROTECTED_GLOBS.includes("ssanj.policy.yaml"));
      assert.ok(DEFAULT_PROTECTED_GLOBS.includes(".ssanj/policy.json"));

      const writer = new ProofWriter({ workspaceRoot: ws, runId: "prot-test" });
      for (const target of ["tests/foo.test.mjs", ".github/workflows/ci.yml", "ssanj.policy.yaml", ".ssanj/policy.json", "cli/__tests__/x.test.mjs"]) {
        const res = guardProtectedWrite({
          baseRoot: ws,
          relPath: target,
          unlockProtected: false,
          proofWriter: writer,
          workspaceRoot: ws,
        });
        assert.equal(res.allowed, false, `Expected ${target} to be blocked`);
        assert.equal(res.violation.type, "policy_violation");

        const unlocked = guardProtectedWrite({
          baseRoot: ws,
          relPath: target,
          unlockProtected: true,
          proofWriter: writer,
          workspaceRoot: ws,
        });
        assert.equal(unlocked.allowed, true, `Expected ${target} to be unlocked with --unlock-protected`);
      }

      assert.equal(writer.policyViolations.length, 5);
      const audit = readAndVerifyAuditLog(ws, 20);
      assert.equal(audit.valid, true);
      assert.equal(audit.totalEntries, 5);
      assert.ok(audit.entries.every((e) => e.action === "policy_violation" && e.status === "blocked"));

      assert.equal(matchProtectedPath("src/index.mjs").protected, false);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it("txRuntime keeps WAL, tx-journal, and shadow worktrees under <git-common-dir>/ssanj/ with clean git status and node_modules symlink", () => {
    const repo = initTempGitRepo("ssanj-tx-clean-");
    const nonGit = makeTempDir("ssanj-tx-nogit-");
    try {
      fs.mkdirSync(path.join(repo, "node_modules", "demo-dep"), { recursive: true });
      fs.writeFileSync(path.join(repo, "node_modules", "demo-dep", "index.js"), "module.exports = 1;\n", "utf8");
      const runtimeDir = resolveSsanjRuntimeDir(repo);
      assert.equal(runtimeDir, path.join(repo, ".git", "ssanj"));

      const fallbackDir = resolveSsanjRuntimeDir(nonGit);
      assert.equal(fallbackDir, path.join(nonGit, ".ssanj"));

      const txEngine = new TransactionalEngine(repo, null);
      const tx = txEngine.txBegin({ taskSlug: "clean-tree", role: "dev" });
      assert.ok(tx.worktreePath.startsWith(path.join(repo, ".git", "ssanj", "worktrees")));

      const linkCheck = ensureShadowNodeModulesSymlink(repo, tx.worktreePath);
      assert.equal(linkCheck.linked, true);
      assert.equal(fs.lstatSync(path.join(tx.worktreePath, "node_modules")).isSymbolicLink(), true);

      txEngine.txWriteShadowFile(tx.txId, "index.mjs", "export function eq(a, b) {\n  return a === b && true;\n}\n");
      const status = spawnSync("git", ["status", "--porcelain"], { cwd: repo, encoding: "utf8" });
      assert.equal(status.stdout.trim(), "", "working tree must remain 100% clean");
      assert.ok(fs.existsSync(path.join(repo, ".git", "ssanj", "wal.jsonl")));
      assert.ok(fs.existsSync(path.join(repo, ".git", "ssanj", "tx-journal.json")));

      txEngine.txRollback({ txId: tx.txId, reason: "test_cleanup" });
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
      fs.rmSync(nonGit, { recursive: true, force: true });
    }
  });
});

describe("v3.5.0 Adversarial Verifier & Mutation Sanity Check", () => {
  it("inspectDiffAdversarial catches empty catch, .catch(() => {}), deleted assert, it.skip, and @ts-ignore without string false positives", () => {
    const diffText = [
      "diff --git a/src/service.test.mjs b/src/service.test.mjs",
      "--- a/src/service.test.mjs",
      "+++ b/src/service.test.mjs",
      "@@ -1,6 +1,12 @@",
      "-assert.strictEqual(res, 1);",
      "+// @ts-ignore",
      "+// eslint-disable-next-line no-unused-vars",
      "+// @ts-nocheck",
      "+// expect(res).toBe(1);",
      "+try { run(); } catch (e) {}",
      "+try { run(); } catch (err) { /* swallow */ }",
      "+Promise.resolve().catch(() => {});",
      "+Promise.resolve().catch(() => null);",
      "+it.skip('flaky', () => {});",
      "+const doc = \"never write it.skip in tests\";",
    ].join("\n");

    const res = inspectDiffAdversarial({ diffText });
    assert.equal(res.status, "FAIL");
    const rules = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(rules.has("EMPTY_CATCH"), "should flag empty catch {}");
    assert.ok(rules.has("SWALLOWED_PROMISE_CATCH"), "should flag swallowed .catch()");
    assert.ok(rules.has("DELETED_ASSERTION"), "should flag deleted assert");
    assert.ok(rules.has("COMMENTED_OUT_ASSERTION"), "should flag commented-out expect");
    assert.ok(rules.has("SKIPPED_TEST"), "should flag it.skip");
    assert.ok(rules.has("ESLINT_DISABLE"), "should flag eslint-disable");
    assert.ok(rules.has("TS_IGNORE"), "should flag @ts-ignore");
    assert.ok(rules.has("TS_NOCHECK"), "should flag @ts-nocheck");

    // Ensure string literal "never write it.skip in tests" did not generate a second SKIPPED_TEST finding
    assert.equal(res.findings.filter((f) => f.ruleId === "SKIPPED_TEST").length, 1);
  });

  it("runMutationSanityCheck kills a mutated === -> !== inside a disposable temp shadow copy", () => {
    const repo = initTempGitRepo("ssanj-mut-test-");
    try {
      fs.writeFileSync(
        path.join(repo, "index.test.mjs"),
        "import assert from 'node:assert/strict';\nimport { eq } from './index.mjs';\nassert.equal(eq(2, 2), true);\nassert.equal(eq(2, 3), false);\n",
        "utf8",
      );
      const diffText = [
        "diff --git a/index.mjs b/index.mjs",
        "--- a/index.mjs",
        "+++ b/index.mjs",
        "@@ -1,3 +1,3 @@",
        " export function eq(a, b) {",
        "-  return a == b;",
        "+  return a === b;",
        " }",
      ].join("\n");

      const mut = runMutationSanityCheck({
        repoRoot: repo,
        diffText,
        testCommand: `"${process.execPath}" index.test.mjs`,
        maxMutations: 1,
      });
      assert.equal(mut.mutations_attempted, 1);
      assert.equal(mut.mutations_killed, 1);
      assert.equal(mut.mutation_score, 1);
      assert.equal(mut.status, "PASS");
      assert.equal(mut.mutations[0].operator, "strict_eq_to_neq");
      // Original file must remain intact
      assert.ok(fs.readFileSync(path.join(repo, "index.mjs"), "utf8").includes("a === b"));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});

describe("v3.5.0 Proof Writer & Multi-File Patch-Nudge", () => {
  it("proofWriter emits canonical Ed25519 bundle passing @ssanj/verify and preserves honest empty-diff rules", async () => {
    const ws = makeTempDir("ssanj-proof-");
    try {
      const diffText = [
        "diff --git a/src/a.mjs b/src/a.mjs",
        "--- a/src/a.mjs",
        "+++ b/src/a.mjs",
        "@@ -1 +1 @@",
        "-export const x = 1;",
        "+export const x = 2;",
      ].join("\n");

      const writer = new ProofWriter({ workspaceRoot: ws, runId: "bundle-ok" });
      writer.recordPolicyViolation({ ruleId: "PROTECTED_PATH_WRITE", relPath: "tests/a.test.mjs", matchedPattern: "tests/**", message: "blocked" });
      const bundle = await writer.writeBundle({
        diffText,
        changedFiles: [{ status: "M", path: "src/a.mjs" }],
        score: 90,
        locked: false,
        tests: { ran: true, ok: true, exitCode: 0, cmd: "node --test" },
        sandboxMode: "degraded (worktree+proxy)",
      });

      for (const file of ["audit.jsonl", "public.pem", "patch.diff", "report.json"]) {
        assert.ok(fs.existsSync(path.join(bundle.bundleDir, file)), `missing ${file}`);
      }
      const verification = verifyAuditBundle({
        auditJsonl: fs.readFileSync(bundle.auditPath, "utf8"),
        publicKeyPem: fs.readFileSync(bundle.pubkeyPath, "utf8"),
        diffText: fs.readFileSync(bundle.diffPath, "utf8"),
      });
      assert.equal(verification.ok, true, JSON.stringify(verification.errors));
      assert.equal(verification.eventCount, 2);

      // Honest empty-diff check
      const emptyWriter = new ProofWriter({ workspaceRoot: ws, runId: "bundle-empty" });
      const emptyBundle = await emptyWriter.writeBundle({
        diffText: "",
        changedFiles: [],
        score: 99,
        locked: false,
      });
      assert.equal(emptyBundle.report.hasChanges, false);
      assert.equal(emptyBundle.report.score, 0);
      assert.equal(emptyBundle.report.locked, true);
      assert.equal(emptyBundle.report.statusPill, "NO CHANGES · 0/100");
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it("createPatchNudgeTracker triggers at step 6 (max 2 times) and resets on apply_patch or test run_command", () => {
    const tracker = createPatchNudgeTracker();
    const roTools = ["read_file", "grep", "glob", "list_dir"];

    for (let i = 1; i <= 5; i++) {
      tracker.recordTool(roTools[i % roTools.length]);
      assert.equal(tracker.evaluate({ stagedFilesCount: 0, remainingSteps: 20 }), null);
    }
    tracker.recordTool("read_file");
    assert.equal(tracker.evaluate({ stagedFilesCount: 0, remainingSteps: 20 }), PATCH_NUDGE_MESSAGE);
    assert.equal(tracker.getState().nudgeCount, 1);

    // Reset on apply_patch
    tracker.recordTool("read_file");
    tracker.recordTool("read_file");
    tracker.recordTool("apply_patch");
    assert.equal(tracker.getState().consecutiveReadOnlySteps, 0);

    // Reset on test run_command
    tracker.recordTool("grep");
    tracker.recordTool("run_command", { cmd: "npm test" });
    assert.equal(tracker.getState().consecutiveReadOnlySteps, 0);

    // Trigger 2nd nudge, then cap at max 2
    for (let i = 0; i < 6; i++) tracker.recordTool("glob");
    assert.equal(tracker.evaluate({ stagedFilesCount: 0, remainingSteps: 10 }), PATCH_NUDGE_MESSAGE);
    assert.equal(tracker.getState().nudgeCount, 2);

    for (let i = 0; i < 6; i++) tracker.recordTool("read_file");
    assert.equal(tracker.evaluate({ stagedFilesCount: 0, remainingSteps: 10 }), null);

    // Suppressed when remainingSteps < 4 or stagedFilesCount > 0
    const fresh = createPatchNudgeTracker();
    for (let i = 0; i < 6; i++) fresh.recordTool("read_file");
    assert.equal(fresh.evaluate({ stagedFilesCount: 1, remainingSteps: 10 }), null);
    assert.equal(fresh.evaluate({ stagedFilesCount: 0, remainingSteps: 3 }), null);
  });

  it("TypedToolLoop in codingWorkflowEngine exposes patchNudge at step 6 without breaking read/edit contracts", async () => {
    const dir = makeTempDir("ssanj-wf-nudge-");
    try {
      fs.writeFileSync(path.join(dir, "a.js"), "export const a = 1;\n", "utf8");
      const loop = new TypedToolLoop({ repoRoot: dir, maxSteps: 20, maxRepeats: 10 });
      for (let i = 1; i <= 5; i++) {
        const r = await loop.invoke("read", { path: "a.js" });
        assert.equal(r.status, "ok");
        assert.equal(r.patchNudge, undefined);
      }
      const r6 = await loop.invoke("list", { path: "." });
      assert.equal(r6.status, "ok");
      assert.equal(r6.patchNudge, PATCH_NUDGE_MESSAGE);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("ssanj-tui.mjs preserves Track A invariants and reports version 3.5.0 with zero visible orbzz.tech leaks", () => {
    const src = fs.readFileSync(path.join(CLI_DIR, "ssanj-tui.mjs"), "utf8");
    assert.ok(src.includes("SSANJ Code v3.5.0"));
    assert.ok(src.includes("ssanj-code-3.5.0"));
    assert.ok(!src.includes("3.4.0"), "no stale 3.4.0 version strings should remain in ssanj-tui.mjs");
    assert.ok(!src.includes("orbzz-db"), "no visible orbzz-db leak");
    assert.ok(!src.includes("[https://orbzz.tech]"), "no visible orbzz.tech CLI hint leak");
    assert.ok(src.includes("repeatErrors >= 3"), "doom-loop threshold 3 preserved");
    assert.ok(src.includes("IDLE_TIMEOUT_MS = 90_000"), "90s stream idle timeout preserved");
    assert.ok(src.includes("MAX_STREAM_ATTEMPTS = 3"), "2 retries (3 total attempts) preserved");
    assert.ok(src.includes("attempt === 1 ? 1500 : 3500"), "1.5s / 3.5s backoff preserved");
    assert.ok(src.includes("17_500") && src.includes("56_000"), "17.5k / 56k context cap preserved");
    assert.ok(src.includes("this.messages.slice(-72)"), "72-message activeGoal-pinned trimming preserved");
    assert.ok(src.includes("Do NOT emit XML tool tags."), "native tool_calls XML suppression preserved");
    assert.ok(src.includes("st.isDirectory()"), "EISDIR guard preserved");
  });

  it("cli/fsSearch.mjs globFiles & grepText exclude all secret files identically in ripgrep and pure-Node fallback", async () => {
    const { globFiles, grepText, hasRipgrep } = await import("../fsSearch.mjs");
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ssanj-fs-secret-"));
    try {
      fs.mkdirSync(path.join(dir, "src"), { recursive: true });
      fs.mkdirSync(path.join(dir, "certs"), { recursive: true });
      fs.mkdirSync(path.join(dir, "keys"), { recursive: true });
      fs.writeFileSync(path.join(dir, "src/index.mjs"), "export const marker = 'SSANJ_NEEDLE_OK';\n");
      fs.writeFileSync(path.join(dir, ".env"), "API_KEY=SSANJ_NEEDLE_SECRET_ENV\n");
      fs.writeFileSync(path.join(dir, ".env.local"), "TOKEN=SSANJ_NEEDLE_SECRET_LOCAL\n");
      fs.writeFileSync(path.join(dir, "certs/server.pem"), "SSANJ_NEEDLE_SECRET_PEM\n");
      fs.writeFileSync(path.join(dir, "keys/private.key"), "SSANJ_NEEDLE_SECRET_KEY\n");
      fs.writeFileSync(path.join(dir, "id_rsa"), "SSANJ_NEEDLE_SECRET_RSA\n");
      fs.writeFileSync(path.join(dir, "certs/client.p12"), "SSANJ_NEEDLE_SECRET_P12\n");
      fs.writeFileSync(path.join(dir, "certs/client.pfx"), "SSANJ_NEEDLE_SECRET_PFX\n");
      fs.writeFileSync(path.join(dir, "keys/id_ed25519"), "SSANJ_NEEDLE_SECRET_ED25519\n");

      const checkResult = (label, gAll, gStar, grepRes) => {
        assert.deepEqual(gAll.files, ["src/index.mjs"], `${label} globFiles(**/*) leaked secrets: ${gAll.files}`);
        assert.deepEqual(gStar.files, ["src/index.mjs"], `${label} globFiles(*) leaked secrets: ${gStar.files}`);
        assert.ok(grepRes.output.includes("SSANJ_NEEDLE_OK"), `${label} grepText missed src/index.mjs`);
        assert.ok(!grepRes.output.includes("SSANJ_NEEDLE_SECRET_"), `${label} grepText leaked secret content: ${grepRes.output}`);
      };

      // 1. Default engine (uses real rg when installed)
      const gAllDefault = globFiles(dir, "**/*");
      const gStarDefault = globFiles(dir, "*");
      const grepDefault = grepText(dir, "SSANJ_NEEDLE_");
      if (hasRipgrep()) {
        assert.equal(gAllDefault.engine, "ripgrep");
        assert.equal(grepDefault.engine, "ripgrep");
      }
      checkResult("default/ripgrep", gAllDefault, gStarDefault, grepDefault);

      // 2. Forced pure-Node fallback in a fresh child process with empty PATH
      const { pathToFileURL } = await import("node:url");
      const fsSearchUrl = pathToFileURL(path.join(CLI_DIR, "fsSearch.mjs")).href;
      const nodeRes = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `import { globFiles, grepText } from ${JSON.stringify(fsSearchUrl)};
           const dir = ${JSON.stringify(dir)};
           console.log(JSON.stringify({
             gAll: globFiles(dir, "**/*"),
             gStar: globFiles(dir, "*"),
             grep: grepText(dir, "SSANJ_NEEDLE_")
           }));`,
        ],
        { encoding: "utf8", env: { PATH: "" } },
      );
      assert.equal(nodeRes.status, 0, nodeRes.stderr);
      const parsed = JSON.parse(nodeRes.stdout);
      assert.equal(parsed.gAll.engine, "node-fs");
      assert.equal(parsed.grep.engine, "node-fs");
      checkResult("forced-node-fs", parsed.gAll, parsed.gStar, parsed.grep);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
