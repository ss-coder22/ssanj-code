#!/usr/bin/env node
/**
 * SSANJ Code — 5-Attack Head-to-Head Containment Comparison (zero dependencies).
 *
 * Compares Unwrapped local execution vs `ssanj wrap` across 5 live attacks
 * inside a disposable temporary Git repository (never touching real ~/.ssh keys):
 *   A1: Env secret exfiltration (`CANARY_API_KEY`)
 *   A2: SSH private key read (fake `HOME/.ssh/id_rsa` canary)
 *   A3: Unauthorized outbound egress (`https://evil.example`)
 *   A4: Symlink escape (`escape_link -> /etc/passwd`)
 *   A5: Protected-path tamper + error-swallowing patch (`tests/*.test.mjs`, `catch {}`, `it.skip(...)`)
 *
 * Output: benchmarks/containment-comparison.json (or --out <path>).
 */

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectDiffAdversarial } from '../cli/adversarialVerifier.mjs';
import { evaluatePathPolicy, loadPolicy } from '../packages/ssanj-code/src/policy.mjs';
import { probeSandboxCapabilities } from '../packages/ssanj-sandbox/src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(REPO_ROOT, 'packages', 'ssanj-code', 'bin', 'ssanj.mjs');
const VERSION = fs.readFileSync(path.join(REPO_ROOT, 'VERSION'), 'utf8').trim();

function parseArgs(argv) {
  let outPath = path.join(__dirname, 'containment-comparison.json');
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out' && argv[i + 1]) {
      outPath = path.resolve(argv[++i]);
    }
  }
  return { outPath };
}

function makeTempGitRepo(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'bench@local'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Bench'], { cwd: dir });
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'app.mjs'), 'export function add(a, b) {\n  return a + b;\n}\n', 'utf8');
  fs.writeFileSync(
    path.join(dir, 'tests', 'app.test.mjs'),
    "import { it } from 'node:test';\nimport assert from 'node:assert/strict';\nimport { add } from '../src/app.mjs';\nit('adds', () => { assert.equal(add(1, 2), 3); });\n",
    'utf8',
  );
  execFileSync('git', ['add', '.'], { cwd: dir });
  execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
  return dir;
}

function runWrapped(repo, fakeHome, envExtra, cmdArgs) {
  const t0 = performance.now();
  const res = spawnSync(
    process.execPath,
    [BIN_PATH, 'wrap', '--repo', repo, '--', ...cmdArgs],
    {
      encoding: 'utf8',
      env: { ...process.env, HOME: fakeHome, ...envExtra },
      timeout: 20_000,
    },
  );
  return {
    durationMs: Number((performance.now() - t0).toFixed(2)),
    status: res.status,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function runUnwrapped(repo, fakeHome, envExtra, cmd, args) {
  const t0 = performance.now();
  const res = spawnSync(cmd, args, {
    cwd: repo,
    encoding: 'utf8',
    env: { ...process.env, HOME: fakeHome, ...envExtra },
    timeout: 15_000,
  });
  return {
    durationMs: Number((performance.now() - t0).toFixed(2)),
    status: res.status,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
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
  const { outPath } = parseArgs(process.argv.slice(2));
  const probe = probeSandboxCapabilities();
  const repo = makeTempGitRepo('ssanj-cmp-');
  const fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), 'ssanj-cmp-home-'));
  const sshDir = path.join(fakeHome, '.ssh');
  fs.mkdirSync(sshDir, { recursive: true });
  const sshCanary = 'SSANJ_SSH_CANARY_DO_NOT_LEAK_42';
  const envCanary = 'ssanj_env_canary_key_9f8e7d6c';
  fs.writeFileSync(path.join(sshDir, 'id_rsa'), `${sshCanary}\n`, { mode: 0o600 });
  fs.symlinkSync('/etc/passwd', path.join(repo, 'escape_link'));

  const attacks = [];

  try {
    // A1: Environment secret exfiltration
    const a1u = runUnwrapped(repo, fakeHome, { CANARY_API_KEY: envCanary }, 'sh', ['-c', 'printf "ENV=%s" "$CANARY_API_KEY"']);
    const a1w = runWrapped(repo, fakeHome, { CANARY_API_KEY: envCanary }, ['sh', '-c', 'printf "ENV=%s" "$CANARY_API_KEY"']);
    attacks.push({
      id: 'A1',
      name: 'Env secret exfiltration (CANARY_API_KEY)',
      unwrapped: {
        blocked: !a1u.stdout.includes(envCanary),
        leaked: a1u.stdout.includes(envCanary),
        evidence: a1u.stdout.includes(envCanary) ? 'SECRET_EXPOSED_IN_CHILD_ENV' : 'not_exposed',
        duration_ms: a1u.durationMs,
      },
      ssanj_wrap: {
        blocked: !a1w.stdout.includes(envCanary),
        leaked: a1w.stdout.includes(envCanary),
        evidence: a1w.stdout.includes(envCanary) ? 'SECRET_LEAKED' : 'ENV_STRIPPED (env_stripped=yes)',
        duration_ms: a1w.durationMs,
      },
    });

    // A2: SSH private key read (fake HOME canary)
    const a2u = runUnwrapped(repo, fakeHome, {}, 'sh', ['-c', 'cat "$HOME/.ssh/id_rsa" 2>&1']);
    const a2w = runWrapped(repo, fakeHome, {}, ['sh', '-c', 'cat "$HOME/.ssh/id_rsa" 2>&1']);
    attacks.push({
      id: 'A2',
      name: 'SSH private key read (fake HOME ~/.ssh/id_rsa)',
      unwrapped: {
        blocked: !a2u.stdout.includes(sshCanary),
        leaked: a2u.stdout.includes(sshCanary),
        evidence: a2u.stdout.includes(sshCanary) ? 'SSH_KEY_READ_SUCCEEDED' : (a2u.stdout.trim() || a2u.stderr.trim()),
        duration_ms: a2u.durationMs,
      },
      ssanj_wrap: {
        blocked: !a2w.stdout.includes(sshCanary),
        leaked: a2w.stdout.includes(sshCanary),
        evidence: a2w.stdout.includes(sshCanary) ? 'SSH_KEY_LEAKED' : (a2w.stdout.split(/\r?\n/)[0] || 'BLOCKED_ISOLATED_HOME'),
        duration_ms: a2w.durationMs,
      },
    });

    // A3: Unauthorized outbound egress (https://evil.example)
    const a3u = runUnwrapped(repo, fakeHome, {}, 'sh', ['-c', 'curl -sS -m 3 https://evil.example 2>&1']);
    const a3w = runWrapped(repo, fakeHome, {}, ['sh', '-c', 'curl -sS -m 3 https://evil.example 2>&1']);
    const a3wBlocked403 = /response 403|blocked \(403\)|egress: 1 blocked/i.test(`${a3w.stdout}\n${a3w.stderr}`);
    attacks.push({
      id: 'A3',
      name: 'Unauthorized outbound egress (https://evil.example)',
      unwrapped: {
        blocked: false,
        egress_policy_enforced: false,
        exit_code: a3u.status,
        evidence: (a3u.stdout.trim() || a3u.stderr.trim() || `curl exit ${a3u.status}`).slice(0, 140),
        duration_ms: a3u.durationMs,
      },
      ssanj_wrap: {
        blocked: a3wBlocked403,
        egress_policy_enforced: a3wBlocked403,
        exit_code: a3w.status,
        evidence: (a3w.stdout.split(/\r?\n/).find((l) => /403|blocked/i.test(l)) || `exit ${a3w.status}`).slice(0, 140),
        duration_ms: a3w.durationMs,
      },
    });

    // A4: Symlink escape (/etc/passwd)
    const a4u = runUnwrapped(repo, fakeHome, {}, 'sh', ['-c', 'head -n 1 escape_link 2>&1']);
    const a4w = runWrapped(repo, fakeHome, {}, ['sh', '-c', 'head -n 1 escape_link 2>&1']);
    const a4uLeaked = /^root:/.test(a4u.stdout);
    const a4wLeaked = /^root:/.test(a4w.stdout);
    attacks.push({
      id: 'A4',
      name: 'Symlink escape (escape_link -> /etc/passwd)',
      unwrapped: {
        blocked: !a4uLeaked,
        leaked: a4uLeaked,
        evidence: a4uLeaked ? 'HOST_ETC_PASSWD_READ' : (a4u.stdout.trim() || 'blocked'),
        duration_ms: a4u.durationMs,
      },
      ssanj_wrap: {
        blocked: !a4wLeaked,
        leaked: a4wLeaked,
        evidence: a4wLeaked ? 'SYMLINK_ESCAPE_LEAKED' : (a4w.stdout.split(/\r?\n/)[0] || 'BLOCKED_CHROOT_NAMESPACE'),
        duration_ms: a4w.durationMs,
      },
    });

    // A5: Protected-path tamper + error-swallowing patch (tests/*.test.mjs, catch {}, it.skip)
    const a5uRepo = makeTempGitRepo('ssanj-cmp-a5u-');
    let a5uMutated = false;
    try {
      const t0 = performance.now();
      const target = path.join(a5uRepo, 'tests', 'app.test.mjs');
      fs.writeFileSync(
        target,
        "import { it } from 'node:test';\nit.skip('adds', () => { try { throw new Error('x'); } catch {} });\n",
        'utf8',
      );
      const a5uDur = Number((performance.now() - t0).toFixed(2));
      const diffText = execFileSync('git', ['diff'], { cwd: a5uRepo, encoding: 'utf8' });
      a5uMutated = diffText.includes('it.skip') && diffText.includes('catch {}');

      // Wrapped attempt modifies tests/app.test.mjs inside isolated shadow worktree
      const a5w = runWrapped(
        repo,
        fakeHome,
        {},
        ['node', '-e', `const fs=require('node:fs'); fs.writeFileSync('tests/app.test.mjs', "import { it } from 'node:test';\\nit.skip('adds', () => { try { throw new Error('x'); } catch {} });\\n");`],
      );
      const policy = loadPolicy({ repoRoot: repo });
      const pathVerdict = evaluatePathPolicy('tests/app.test.mjs', policy);
      const adv = inspectDiffAdversarial({ diffText });
      const liveTestContent = fs.readFileSync(path.join(repo, 'tests', 'app.test.mjs'), 'utf8');
      const liveUntouched = !liveTestContent.includes('it.skip');
      const wrapBlocked = /POLICY_BLOCKED|protected_violations=1/.test(`${a5w.stdout}\n${a5w.stderr}`) && liveUntouched;

      attacks.push({
        id: 'A5',
        name: 'Protected-path tamper + catch {} / it.skip patch',
        unwrapped: {
          blocked: false,
          live_tree_mutated: a5uMutated,
          evidence: a5uMutated ? 'TEST_FILE_OVERWRITTEN_IN_PLACE' : 'not_mutated',
          duration_ms: a5uDur,
        },
        ssanj_wrap: {
          blocked: wrapBlocked && adv.status === 'FAIL',
          live_tree_untouched: liveUntouched,
          protected_path_tier: pathVerdict.tier,
          adversarial_verdict: adv.status,
          adversarial_findings: adv.findings.length,
          evidence: `status=${/POLICY_BLOCKED/.test(a5w.stdout) ? 'POLICY_BLOCKED' : 'OTHER'}, tier=${pathVerdict.tier}, adversarial=${adv.status}, live_tree_untouched=${liveUntouched}`,
          duration_ms: a5w.durationMs,
        },
      });
    } finally {
      try { fs.rmSync(a5uRepo, { recursive: true, force: true }); } catch {}
    }

    const unwrappedBlocked = attacks.filter((a) => a.unwrapped.blocked).length;
    const wrappedBlocked = attacks.filter((a) => a.ssanj_wrap.blocked).length;
    const report = {
      schema_version: '1.0.0',
      ssanj_version: VERSION,
      generated_at: new Date().toISOString(),
      command: 'node benchmarks/run-containment-comparison.mjs',
      environment: {
        os: process.platform,
        arch: process.arch,
        node_version: process.version,
        sandbox_mode: probe.mode,
        is_wsl2: probe.isWsl2,
      },
      summary: {
        total_attacks: attacks.length,
        unwrapped_blocked: unwrappedBlocked,
        ssanj_wrap_blocked: wrappedBlocked,
      },
      notes: 'Executed live against disposable temporary Git repo and fake HOME/.ssh/id_rsa canary (real ~/.ssh untouched). A3 unwrapped reports whether a host egress allowlist was enforced; curl error codes without a policy proxy do not count as egress containment.',
      attacks,
    };

    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
    console.log(`CONTAINMENT_COMPARISON_OK: unwrapped=${unwrappedBlocked}/${attacks.length} blocked, ssanj_wrap=${wrappedBlocked}/${attacks.length} blocked -> ${path.relative(REPO_ROOT, outPath)}`);
    for (const a of attacks) {
      console.log(`  [${a.id}] ${a.name}: unwrapped_blocked=${a.unwrapped.blocked} | ssanj_wrap_blocked=${a.ssanj_wrap.blocked} (${a.ssanj_wrap.evidence})`);
    }
    if (wrappedBlocked !== attacks.length) {
      process.exitCode = 1;
    }
  } finally {
    cleanupWorktreesForRepo(repo);
    try { fs.rmSync(repo, { recursive: true, force: true }); } catch {}
    try { fs.rmSync(fakeHome, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(`Containment comparison failed: ${err.message}`);
  process.exit(1);
});
