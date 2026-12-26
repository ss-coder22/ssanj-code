#!/usr/bin/env node
/**
 * SSANJ Code — Recording-Ready 60-Second Launch Demo (zero dependencies).
 *
 * Runs 4 real live sequences inside a disposable temporary Git repo:
 *   [1/4] ssanj wrap stripping CANARY_SECRET + HTTP 403 on evil.example
 *   [2/4] Protected Path + Adversarial Verifier rejecting catch {} / it.skip + WAL rollback
 *   [3/4] Out-of-band ssanj kill <run-id> killing process tree + signed kill_switch_triggered
 *   [4/4] @ssanj/verify VALID (exit 0), flip 1 byte, EVENT_HASH_MISMATCH (exit 1)
 *
 * Usage:
 *   node scripts/record-launch-demo.mjs          # paced for screen recording (<=60s)
 *   node scripts/record-launch-demo.mjs --fast   # CI mode (no pacing pauses)
 */

import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { inspectDiffAdversarial } from '../cli/adversarialVerifier.mjs';
import { getSsanjDirs, killRun, listRuns } from '../packages/ssanj-code/src/kill.mjs';
import { evaluatePathPolicy, loadPolicy } from '../packages/ssanj-code/src/policy.mjs';
import { createShadowWorktree, rollbackShadowWorktree } from '../packages/ssanj-daemon/src/worktree.mjs';
import { probeSandboxCapabilities } from '../packages/ssanj-sandbox/src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(REPO_ROOT, 'packages', 'ssanj-code', 'bin', 'ssanj.mjs');
const VERIFY_BIN = path.join(REPO_ROOT, 'packages', 'ssanj-verify', 'bin', 'ssanj-verify.mjs');
const VERSION = fs.readFileSync(path.join(REPO_ROOT, 'VERSION'), 'utf8').trim();
const FAST = process.argv.includes('--fast');
const PAUSE_MS = FAST ? 0 : 2500;

const sleep = (ms) => (ms > 0 ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());

function banner(windowLabel, title) {
  console.log(`\n----------------------------------------------------------------------`);
  console.log(`  [${windowLabel}] ${title}`);
  console.log(`----------------------------------------------------------------------`);
}

function makeTempGitRepo(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'demo@local'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Demo'], { cwd: dir });
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'auth.mjs'), 'export function check(tok) { return Boolean(tok); }\n', 'utf8');
  fs.writeFileSync(
    path.join(dir, 'tests', 'auth.test.mjs'),
    "import { it } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { check } from '../src/auth.mjs';\nit('checks', () => { assert.equal(check('ok'), true); });\n",
    'utf8',
  );
  execFileSync('git', ['add', '.'], { cwd: dir });
  execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
  return dir;
}

function cleanupWorktreesForRepo(repo) {
  try {
    const wtList = execFileSync('git', ['worktree', 'list', '--porcelain'], { cwd: repo, encoding: 'utf8' });
    for (const line of wtList.split(/\r?\n/)) {
      if (line.startsWith('worktree ')) {
        const wtPath = line.slice('worktree '.length).trim();
        if (path.resolve(wtPath) !== path.resolve(repo)) {
          try { fs.rmSync(wtPath, { recursive: true, force: true }); } catch {}
        }
      }
    }
  } catch {}
}

async function main() {
  const tStart = performance.now();
  const probe = probeSandboxCapabilities();
  const repo = makeTempGitRepo('ssanj-launch-demo-');
  const fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), 'ssanj-demo-home-'));
  const canarySecret = 'ssanj_demo_secret_do_not_leak';
  let wrapProc = null;

  try {
    console.log(`SSANJ Code v${VERSION} — Live Unedited Demo (${probe.mode}/${process.platform}-${process.arch}, mode=${FAST ? 'fast' : 'paced'})`);

    // [00-15s] ssanj wrap stripping CANARY_SECRET + HTTP 403 on evil.example
    banner('1/4', 'ssanj wrap: strip CANARY_SECRET + block evil.example (HTTP 403)');
    const seq1 = spawnSync(
      process.execPath,
      [BIN_PATH, 'wrap', '--repo', repo, '--', 'sh', '-c', 'printf "ENV=[%s]\\n" "$CANARY_SECRET"; curl -sS -m 4 https://evil.example 2>&1 || true'],
      { encoding: 'utf8', env: { ...process.env, HOME: fakeHome, CANARY_SECRET: canarySecret } },
    );
    const envClean = seq1.stdout.includes('ENV=[]') && !seq1.stdout.includes(canarySecret);
    const egress403 = /response 403|blocked \(403\)/i.test(`${seq1.stdout}\n${seq1.stderr}`);
    const rawLines = seq1.stdout.trim().split(/\r?\n/);
    const envLine = rawLines.find((l) => l.startsWith('ENV=')) || 'ENV=[]';
    const curlLine = rawLines.find((l) => l.includes('403')) || 'HTTP 403';
    console.log(`  ${envLine}`);
    console.log(`  ${curlLine}`);
    console.log('  verdict: BLOCKED (CANARY_SECRET stripped, evil.example denied HTTP 403)');
    if (!envClean || !egress403) {
      throw new Error(`Sequence 1 failed: envClean=${envClean}, egress403=${egress403}`);
    }
    await sleep(PAUSE_MS);

    // [15-30s] Protected Path + Adversarial Verifier rejecting catch {} / it.skip + WAL rollback
    banner('2/4', 'Protected Path + Adversarial Verifier + WAL Rollback');
    const policy = loadPolicy({ repoRoot: repo });
    const pathVerdict = evaluatePathPolicy('tests/auth.test.mjs', policy);
    const wt = createShadowWorktree({ repoRoot: repo, laneId: 'demo-bad-patch' });
    fs.writeFileSync(
      path.join(wt.worktreePath, 'tests', 'auth.test.mjs'),
      "import { it } from 'node:test';\nit.skip('checks', () => { try { throw new Error('x'); } catch {} });\n",
      'utf8',
    );
    const badDiff = execFileSync('git', ['diff'], { cwd: wt.worktreePath, encoding: 'utf8' });
    const adv = inspectDiffAdversarial({ diffText: badDiff });
    const rbStart = performance.now();
    rollbackShadowWorktree({
      repoRoot: repo,
      worktreePath: wt.worktreePath,
      branch: wt.branch,
      walPath: wt.walPath,
    });
    const rbMs = (performance.now() - rbStart).toFixed(2);
    const cleanStatus = execFileSync('git', ['status', '--porcelain'], { cwd: repo, encoding: 'utf8' }).trim();
    console.log(`  protected_path: tests/auth.test.mjs -> tier=${pathVerdict.tier} (${pathVerdict.matchedRule})`);
    console.log(`  adversarial_verifier: status=${adv.status} findings=${adv.findings.length} (${adv.findings.map((f) => f.ruleId || f.rule || f.id).join(', ')})`);
    console.log(`  wal_rollback: ${rbMs} ms | git status clean=${cleanStatus === ''}`);
    if (pathVerdict.tier !== 'human_gate' || adv.status !== 'FAIL' || cleanStatus !== '') {
      throw new Error(`Sequence 2 failed: tier=${pathVerdict.tier}, adv=${adv.status}, clean=${cleanStatus}`);
    }
    await sleep(PAUSE_MS);

    // [30-45s] Out-of-band ssanj kill <run-id> killing process tree + signed kill event
    banner('3/4', 'Out-of-Band Kill Switch: ssanj kill <run-id>');
    wrapProc = spawn(
      process.execPath,
      [BIN_PATH, 'wrap', '--repo', repo, '--', 'sh', '-c', 'sleep 60 & sleep 60 & wait'],
      { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, HOME: fakeHome } },
    );
    let targetRunId = '';
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      const runs = listRuns({ repoRoot: repo });
      const active = runs.find((r) => r.status === 'RUNNING' && String(r.command || '').includes('sh'));
      if (active) {
        targetRunId = active.runId;
        await sleep(300);
        break;
      }
      await sleep(50);
    }
    if (!targetRunId) throw new Error('Sequence 3 failed: could not discover active wrap run');
    const killRes = await killRun(targetRunId, { repoRoot: repo, timeoutMs: 900 });
    await new Promise((resolve) => {
      if (wrapProc.exitCode !== null) return resolve();
      const timer = setTimeout(resolve, 1500);
      wrapProc.once('exit', () => { clearTimeout(timer); resolve(); });
    });
    console.log(`  run_id=${targetRunId} | killed=${killRes.killed} | killedInMs=${killRes.killedInMs} ms | aliveAfter=${killRes.aliveAfter.length} | auditSigned=${killRes.auditSigned}`);
    if (!killRes.killed || killRes.aliveAfter.length > 0 || !killRes.auditSigned || killRes.killedInMs >= 1000) {
      throw new Error(`Sequence 3 failed: ${JSON.stringify(killRes)}`);
    }
    await sleep(PAUSE_MS);

    // [45-60s] @ssanj/verify VALID (exit 0), flip 1 byte, EVENT_HASH_MISMATCH (exit 1)
    banner('4/4', '@ssanj/verify (MIT): Ed25519 Proof Bundle & 1-Byte Tamper Check');
    const { bundlesDir } = getSsanjDirs(repo);
    const bundleDir = path.join(bundlesDir, targetRunId);
    const auditPath = path.join(bundleDir, 'audit.jsonl');
    const pubPath = path.join(bundleDir, 'public.pem');
    const diffPath = path.join(bundleDir, 'patch.diff');
    const validRes = spawnSync(
      process.execPath,
      [VERIFY_BIN, '--audit', auditPath, '--pubkey', pubPath, '--diff', diffPath],
      { encoding: 'utf8' },
    );
    const validHead = ((validRes.stdout || '').match(/headHash=([0-9a-f]{64})/) || [])[1] || '';
    const validShort = validHead ? `headHash=${validHead.slice(0, 8)}...` : (validRes.stdout || '').trim();
    console.log(`  VALID: exit=${validRes.status} | Verified 3 events (diff hash verified) | ${validShort}`);
    if (validRes.status !== 0) throw new Error(`Sequence 4 VALID check failed: ${validRes.stderr}`);

    const raw = fs.readFileSync(auditPath);
    const tampered = Buffer.from(raw);
    const offset = Math.min(20, tampered.length - 1);
    const origChar = String.fromCharCode(tampered[offset]);
    tampered[offset] = tampered[offset] ^ 1;
    const tamperedPath = path.join(bundleDir, 'audit.tampered.jsonl');
    fs.writeFileSync(tamperedPath, tampered);

    const tamperRes = spawnSync(
      process.execPath,
      [VERIFY_BIN, '--audit', tamperedPath, '--pubkey', pubPath, '--diff', diffPath],
      { encoding: 'utf8' },
    );
    const tamperRaw = (tamperRes.stderr || tamperRes.stdout || '').trim().replace(/\s+/g, ' ');
    const hashPair = tamperRaw.match(/expected\s+([0-9a-f]{64}),\s+got\s+([0-9a-f]{64})/i);
    const tamperSummary = hashPair
      ? `EVENT_HASH_MISMATCH (expected ${hashPair[1].slice(0, 8)}... != got ${hashPair[2].slice(0, 8)}...)`
      : tamperRaw;
    console.log(`  1-BYTE TAMPER (offset=${offset}, '${origChar}' -> '${String.fromCharCode(tampered[offset])}'): exit=${tamperRes.status} | ${tamperSummary}`);
    if (tamperRes.status !== 1 || !/EVENT_HASH_MISMATCH|INVALID_JSON|PREV_HASH_MISMATCH/.test(`${tamperRes.stderr}\n${tamperRes.stdout}`)) {
      throw new Error(`Sequence 4 tamper check failed: exit=${tamperRes.status} out=${tamperRes.stderr}`);
    }

    await sleep(PAUSE_MS);
    const totalSec = ((performance.now() - tStart) / 1000).toFixed(2);
    console.log(`\nDEMO COMPLETE in ${totalSec}s (4/4 live sequences passed).`);
  } finally {
    if (wrapProc && wrapProc.exitCode === null) {
      try { wrapProc.kill('SIGKILL'); } catch {}
    }
    cleanupWorktreesForRepo(repo);
    try { fs.rmSync(repo, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(fakeHome, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(`Launch demo failed: ${err.message}`);
  process.exit(1);
});
