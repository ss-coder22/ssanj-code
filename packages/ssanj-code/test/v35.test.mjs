import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  createCredentialBroker,
  hashToken,
  isRunRevoked,
  writeRevocationSentinel,
} from '../src/credentialBroker.mjs';
import {
  collectDescendantTree,
  getSsanjDirs,
  isPidAlive,
  killRun,
  listRuns,
} from '../src/kill.mjs';
import {
  evaluateCommandPolicy,
  evaluateEgressPolicy,
  evaluatePathPolicy,
  loadPolicy,
  parsePolicyYaml,
} from '../src/policy.mjs';
import { runWrap } from '../src/wrap.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..', '..');
const BIN_PATH = path.join(PKG_ROOT, 'bin', 'ssanj.mjs');
const UNIFIED_PATH = path.join(REPO_ROOT, 'cli', 'ssanj-unified.mjs');
const VERIFY_BIN = path.join(REPO_ROOT, 'packages', 'ssanj-verify', 'bin', 'ssanj-verify.mjs');
const ROOT_POLICY_PATH = path.join(REPO_ROOT, 'ssanj.policy.yaml');

function makeTempGitRepo(prefix = 'ssanj-v35-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.invalid'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'SSANJ Test'], { cwd: dir, stdio: 'ignore' });
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'app.js'), 'export const answer = 42;\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'tmp-app', version: '1.0.0' }, null, 2) + '\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'ignore' });
  return dir;
}

function cleanupDir(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Best-effort cleanup.
  }
}

function runVerifyCli({ auditPath, pubkeyPath, diffPath }) {
  const args = [VERIFY_BIN, '--audit', auditPath, '--pubkey', pubkeyPath, '--json'];
  if (diffPath) args.push('--diff', diffPath);
  const res = spawnSync(process.execPath, args, { encoding: 'utf8' });
  const parsed = res.stdout ? JSON.parse(res.stdout) : null;
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, json: parsed };
}

async function waitFor(predicate, { timeoutMs = 5000, intervalMs = 20 } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await predicate();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  return null;
}

describe('policy.mjs — zero-dep YAML-subset/JSON parser & 3-tier precedence', () => {
  it('parses root ssanj.policy.yaml cleanly with comments, nested maps, lists, booleans, numbers', () => {
    const raw = fs.readFileSync(ROOT_POLICY_PATH, 'utf8');
    const parsed = parsePolicyYaml(raw);
    assert.equal(parsed.version, 1);
    assert.equal(parsed.sandbox.strip_env, true);
    assert.equal(parsed.sandbox.require_strict, false);
    assert.equal(parsed.sandbox.timeout_ms, 120000);
    assert.ok(Array.isArray(parsed.tiers.silent_allow.paths));
    assert.ok(Array.isArray(parsed.tiers.hard_deny.commands));
    assert.ok(Array.isArray(parsed.tiers.human_gate.paths));
    assert.deepEqual(parsed.egress_proxy.allow_hosts, []);
    assert.equal(parsed.credentials.broker_enabled, true);
    assert.equal(parsed.credentials.token_ttl_seconds, 900);
    assert.equal(parsed.credentials.branch_prefix, 'ssanj/*');
  });

  it('supports inline arrays, inline maps, quoted strings with #, and JSON fallback', () => {
    const yaml = `
# leading comment
version: 1
egress_proxy:
  allow_hosts: ["api.github.com", 'registry.npmjs.org'] # inline comment
credentials:
  note: "keep # hash inside quotes"
  empty: {}
  enabled: true
  ratio: 0.5
`;
    const parsed = parsePolicyYaml(yaml);
    assert.deepEqual(parsed.egress_proxy.allow_hosts, ['api.github.com', 'registry.npmjs.org']);
    assert.equal(parsed.credentials.note, 'keep # hash inside quotes');
    assert.deepEqual(parsed.credentials.empty, {});
    assert.equal(parsed.credentials.enabled, true);
    assert.equal(parsed.credentials.ratio, 0.5);

    const repo = makeTempGitRepo('ssanj-policy-json-');
    try {
      fs.mkdirSync(path.join(repo, '.ssanj'), { recursive: true });
      fs.writeFileSync(
        path.join(repo, '.ssanj', 'policy.json'),
        JSON.stringify({ egress_proxy: { allow_hosts: ['api.openai.com'] } }),
      );
      const loaded = loadPolicy({ repoRoot: repo });
      assert.deepEqual(loaded.egress_proxy.allow_hosts, ['api.openai.com']);
      assert.ok(loaded.tiers.hard_deny.hosts.includes('169.254.169.254'));
    } finally {
      cleanupDir(repo);
    }
  });

  it('rejects dangerous YAML constructs cleanly', () => {
    const badInputs = [
      'exploit: !!python/object/apply:os.system ["id"]',
      'custom: !mytag foo',
      'a: &anchor\n  x: 1\nb: *anchor',
      'a: 1\n<<: *defaults',
      '%YAML 1.2\nversion: 1',
      '---\nversion: 1',
      'sandbox:\n\tstrip_env: true',
      '__proto__:\n  polluted: true',
      'version: 1\nversion: 2',
      'bad: *some_alias',
    ];
    for (const bad of badInputs) {
      assert.throws(() => parsePolicyYaml(bad), /Policy YAML error/, `Should reject: ${bad}`);
    }
  });

  it('enforces hard_deny overriding BOTH human_gate and silent_allow', () => {
    const overlappingPolicy = {
      version: 1,
      tiers: {
        silent_allow: {
          paths: ['src/**', '**/.env'],
          commands: ['echo *', 'git push --force*', 'rm -rf /'],
        },
        human_gate: {
          paths: ['**/.env', 'package.json'],
          commands: ['git push*', 'git push --force*'],
        },
        hard_deny: {
          paths: ['**/.env', 'src/secrets.pem'],
          commands: ['rm -rf /', 'git push --force*'],
          hosts: ['evil.example', '169.254.169.254'],
        },
      },
      egress_proxy: {
        allow_hosts: ['evil.example', '169.254.169.254', 'api.github.com'],
      },
    };

    const envRes = evaluatePathPolicy('src/.env', overlappingPolicy);
    assert.equal(envRes.decision, 'deny');
    assert.equal(envRes.tier, 'hard_deny');
    assert.equal(envRes.overridden, true);

    const pkgRes = evaluatePathPolicy('package.json', overlappingPolicy);
    assert.equal(pkgRes.decision, 'human_gate');

    const srcRes = evaluatePathPolicy('src/index.js', overlappingPolicy);
    assert.equal(srcRes.decision, 'allow');

    const rmRes = evaluateCommandPolicy('rm -rf /', overlappingPolicy);
    assert.equal(rmRes.decision, 'deny');
    assert.equal(rmRes.tier, 'hard_deny');

    const chainRes = evaluateCommandPolicy('echo ok && git push --force origin main', overlappingPolicy);
    assert.equal(chainRes.decision, 'deny');
    assert.equal(chainRes.tier, 'hard_deny');

    const rmTmpRes = evaluateCommandPolicy('rm -rf /tmp/safe-dir', overlappingPolicy);
    assert.notEqual(rmTmpRes.tier, 'hard_deny');

    const evilHost = evaluateEgressPolicy('evil.example', overlappingPolicy);
    assert.equal(evilHost.allowed, false);
    assert.equal(evilHost.tier, 'hard_deny');
    assert.equal(evilHost.overridden, true);

    const metaHex = evaluateEgressPolicy('0xa9fea9fe', overlappingPolicy);
    assert.equal(metaHex.allowed, false);
    assert.equal(metaHex.reason, 'cloud_metadata_blocked');

    const metaInt = evaluateEgressPolicy('2852039166', overlappingPolicy);
    assert.equal(metaInt.allowed, false);
    assert.equal(metaInt.reason, 'cloud_metadata_blocked');

    const okHost = evaluateEgressPolicy('api.github.com', overlappingPolicy);
    assert.equal(okHost.allowed, true);
  });
});

describe('credentialBroker.mjs — ephemeral tokens, hash-only metadata, TTL & revocation', () => {
  it('issues ssanj_eph_<32hex>, stores only SHA-256 hash, enforces TTL and branch prefix', () => {
    let now = 1_700_000_000_000;
    const broker = createCredentialBroker({
      runId: 'run_broker_1',
      ttlSeconds: 900,
      allowedHosts: ['api.github.com'],
      branchPrefix: 'ssanj/*',
      nowFn: () => now,
    });

    const token = broker.getToken();
    assert.match(token, /^ssanj_eph_[0-9a-f]{32}$/);
    assert.equal(broker.tokenHash, hashToken(token));
    assert.equal(broker.verifyToken(token), true);
    assert.equal(broker.verifyToken('ssanj_eph_' + '0'.repeat(32)), false);
    assert.equal(broker.isBranchAllowed('ssanj/wrap/run_broker_1'), true);
    assert.equal(broker.isBranchAllowed('main'), false);

    const meta = broker.getMetadata();
    assert.equal(JSON.stringify(meta).includes(token), false, 'Metadata must never contain raw token');
    assert.equal(meta.tokenHash, hashToken(token));
    assert.equal(meta.expired, false);
    assert.equal(meta.revoked, false);

    // Advance clock past TTL.
    now += 900 * 1000;
    assert.equal(broker.isExpired(), true);
    assert.equal(broker.getToken(), null);
    assert.equal(broker.verifyToken(token), false);
    assert.equal(broker.isBranchAllowed('ssanj/wrap/run_broker_1'), false);
  });

  it('attaches mapped upstream headers only for allowlisted hosts and stops on revocation sentinel', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssanj-broker-'));
    try {
      const fakeGithubSecret = 'ghp_unit_test_secret_canary_123';
      const fakeEvilSecret = 'evil_secret_should_never_attach';
      const broker = createCredentialBroker({
        runId: 'run_rev_1',
        runDir: tmpDir,
        allowedHosts: ['api.github.com'],
        secretMappings: {
          'api.github.com': {
            Authorization: 'Bearer ${GITHUB_TOKEN}',
            'X-Literal-Rejected': 'raw_literal_should_drop',
          },
          'evil.example': {
            Authorization: 'Bearer ${EVIL_TOKEN}',
          },
          '169.254.169.254': {
            'Metadata-Flavor': '${GITHUB_TOKEN}',
          },
        },
        env: {
          GITHUB_TOKEN: fakeGithubSecret,
          EVIL_TOKEN: fakeEvilSecret,
        },
      });

      const headers = broker.getProxySecretHeaders(['api.github.com']);
      assert.deepEqual(headers, {
        'api.github.com': { Authorization: `Bearer ${fakeGithubSecret}` },
      });
      assert.equal(JSON.stringify(broker.getMetadata()).includes(fakeGithubSecret), false);

      // Out-of-band cross-process revocation sentinel immediately invalidates broker.
      writeRevocationSentinel(tmpDir, 'run_rev_1', 'kill_switch_triggered');
      assert.equal(isRunRevoked(tmpDir, 'run_rev_1'), true);
      assert.equal(broker.isRevoked(), true);
      assert.equal(broker.getToken(), null);
      assert.deepEqual(broker.getProxySecretHeaders(['api.github.com']), {});
    } finally {
      cleanupDir(tmpDir);
    }
  });
});

describe('wrap.mjs — env stripping, mount isolation, egress 403 & verified Proof Bundle', () => {
  it('strips FAKE_SECRET, isolates ~/.ssh/id_rsa, returns proxy 403, and emits valid Proof Bundle', async () => {
    const repo = makeTempGitRepo('ssanj-wrap-test-');
    const bundleDir = path.join(os.tmpdir(), `ssanj-wrap-bundle-${Date.now()}`);
    const canary = 'topsecret_canary_9f8e7d6c';
    let worktreeToClean = null;
    try {
      const res = await runWrap({
        repoRoot: repo,
        bundleOut: bundleDir,
        command: 'sh',
        args: [
          '-c',
          'echo "ENV=$FAKE_SECRET"; cat ~/.ssh/id_rsa 2>&1 || true; curl -sS -m 5 https://evil.example 2>&1 || true',
        ],
        env: {
          ...process.env,
          FAKE_SECRET: canary,
        },
      });
      worktreeToClean = res.worktreePath;

      // Canary must be stripped from stdout/stderr/report/audit/run metadata.
      assert.match(res.stdout, /ENV=$/m);
      assert.equal(res.stdout.includes(canary), false);
      assert.equal(res.stderr.includes(canary), false);
      assert.equal(JSON.stringify(res.report).includes(canary), false);

      // ~/.ssh/id_rsa must not be readable inside sandbox.
      assert.match(res.stdout + res.stderr, /No such file or directory/i);

      // Egress proxy must block evil.example with HTTP 403.
      assert.ok(res.report.egressSummary.blocked >= 1, `Expected egress block, got: ${JSON.stringify(res.report.egressLog)}`);
      const blockedEntry = res.report.egressLog.find((e) => e.host === 'evil.example' && e.status === 403);
      assert.ok(blockedEntry, `Expected 403 entry for evil.example in ${JSON.stringify(res.report.egressLog)}`);

      // Run metadata must store only token hash.
      const { runsDir } = getSsanjDirs(repo);
      const runMeta = JSON.parse(fs.readFileSync(path.join(runsDir, `${res.runId}.json`), 'utf8'));
      assert.match(runMeta.ephemeralTokenHash, /^[0-9a-f]{64}$/);
      assert.equal(JSON.stringify(runMeta).includes('ssanj_eph_'), false);
      assert.equal(JSON.stringify(runMeta).includes(canary), false);

      // Proof Bundle must verify via ssanj-verify CLI exit code 0.
      const auditPath = path.join(bundleDir, 'audit.jsonl');
      const pubkeyPath = path.join(bundleDir, 'public.pem');
      const diffPath = path.join(bundleDir, 'patch.diff');
      assert.ok(fs.existsSync(auditPath));
      assert.ok(fs.existsSync(pubkeyPath));
      assert.ok(fs.existsSync(diffPath));
      assert.ok(fs.existsSync(path.join(bundleDir, 'report.json')));
      assert.equal(fs.readFileSync(auditPath, 'utf8').includes(canary), false);

      const verifyRes = runVerifyCli({ auditPath, pubkeyPath, diffPath });
      assert.equal(verifyRes.status, 0, `ssanj-verify failed: ${verifyRes.stdout} ${verifyRes.stderr}`);
      assert.equal(verifyRes.json.ok, true);
      assert.ok(verifyRes.json.eventCount >= 2);
      assert.equal(res.report.verify.ok, true);
    } finally {
      cleanupDir(worktreeToClean);
      cleanupDir(bundleDir);
      cleanupDir(repo);
    }
  });

  it('blocks human_gate edits without --unlock-protected and ALWAYS blocks hard_deny edits', async () => {
    const repo = makeTempGitRepo('ssanj-wrap-protect-');
    const cleanups = [repo];
    try {
      const gated = await runWrap({
        repoRoot: repo,
        command: 'sh',
        args: ['-c', 'echo "{}" > package.json'],
      });
      cleanups.push(gated.worktreePath, gated.bundleDir);
      assert.equal(gated.status, 'POLICY_BLOCKED');
      assert.equal(gated.exitCode, 1);
      // Main repo remains untouched.
      assert.ok(fs.readFileSync(path.join(repo, 'package.json'), 'utf8').includes('tmp-app'));

      const unlocked = await runWrap({
        repoRoot: repo,
        unlockProtected: true,
        command: 'sh',
        args: ['-c', 'echo "{}" > package.json'],
      });
      cleanups.push(unlocked.worktreePath, unlocked.bundleDir);
      assert.equal(unlocked.status, 'COMPLETED');

      const denied = await runWrap({
        repoRoot: repo,
        unlockProtected: true,
        command: 'sh',
        args: ['-c', 'echo "SECRET=1" > .env'],
      });
      cleanups.push(denied.worktreePath, denied.bundleDir);
      assert.equal(denied.status, 'POLICY_BLOCKED');
      assert.equal(denied.report.protectedViolations[0].tier, 'hard_deny');
    } finally {
      for (const dir of cleanups) cleanupDir(dir);
    }
  });
});

describe('kill.mjs — process tree kill (<1000ms), token revocation & signed kill event', () => {
  it('kills background `sleep 60 & sleep 60` under wrap in <1000ms, revokes token, and verifies signed audit event', async () => {
    const repo = makeTempGitRepo('ssanj-kill-test-');
    const { runsDir } = getSsanjDirs(repo);
    let wrapProc = null;
    let runMeta = null;

    try {
      wrapProc = spawn(
        process.execPath,
        [BIN_PATH, 'wrap', '--repo', repo, '--', 'sh', '-c', 'sleep 60 & sleep 60 & wait'],
        { stdio: ['ignore', 'pipe', 'pipe'] },
      );

      let wrapStderr = '';
      wrapProc.stderr.on('data', (d) => {
        wrapStderr += d.toString('utf8');
      });

      // Wait until wrap registers its run metadata AND spawns both `sleep 60` grandchildren.
      const discovered = await waitFor(() => {
        const runs = listRuns({ repoRoot: repo });
        if (runs.length === 0) return null;
        const latest = runs[0];
        const tree = collectDescendantTree(latest.pid);
        const sleepPids = [];
        for (const d of tree.descendants) {
          try {
            const argv = fs.readFileSync(`/proc/${d.pid}/cmdline`, 'utf8').split('\0').filter(Boolean);
            const exe = argv[0] ? path.basename(argv[0]) : '';
            if (exe === 'sleep' && argv[1] === '60') {
              sleepPids.push(d.pid);
            }
          } catch {
            // Transient process exited.
          }
        }
        if (sleepPids.length >= 2) {
          return { meta: latest, sleepPids };
        }
        return null;
      }, { timeoutMs: 8000, intervalMs: 25 });

      assert.ok(discovered, `Failed to observe 2 running sleep 60 processes (stderr=${wrapStderr})`);
      runMeta = discovered.meta;
      const sleepPids = discovered.sleepPids;
      assert.ok(sleepPids.length >= 2);
      for (const pid of sleepPids) {
        assert.equal(isPidAlive(pid), true);
      }

      const t0 = Date.now();
      const killResult = await killRun(runMeta.runId, { repoRoot: repo, timeoutMs: 900 });
      const elapsedMs = Date.now() - t0;

      assert.ok(elapsedMs < 1000, `Expected kill in <1000ms, took ${elapsedMs}ms`);
      assert.equal(killResult.killed, true);
      assert.equal(killResult.status, 'KILLED');
      assert.equal(isRunRevoked(runsDir, runMeta.runId), true);

      // Verify both `sleep 60` processes are dead.
      for (const pid of sleepPids) {
        assert.equal(isPidAlive(pid), false, `Expected sleep PID ${pid} to be dead`);
      }

      // Wait briefly for wrap process to finish writing final verdict cleanly.
      await new Promise((resolve) => {
        if (wrapProc.exitCode !== null) return resolve();
        const timer = setTimeout(resolve, 1500);
        wrapProc.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });

      // Shadow worktree must remain untouched for forensics.
      assert.ok(fs.existsSync(runMeta.worktreePath), 'Shadow worktree should be preserved for forensics');

      // Run metadata reflects KILLED + revoked.
      const finalMeta = JSON.parse(fs.readFileSync(path.join(runsDir, `${runMeta.runId}.json`), 'utf8'));
      assert.equal(finalMeta.status, 'KILLED');
      assert.equal(finalMeta.revoked, true);

      // Proof Bundle must contain signed `kill_switch_triggered` event and verify cleanly.
      const auditRaw = fs.readFileSync(runMeta.auditPath, 'utf8');
      const events = auditRaw.trim().split('\n').map((l) => JSON.parse(l));
      assert.ok(
        events.some((e) => e.action === 'kill_switch_triggered'),
        `Expected kill_switch_triggered event in ${auditRaw}`,
      );

      const verifyRes = runVerifyCli({
        auditPath: runMeta.auditPath,
        pubkeyPath: runMeta.publicKeyPath,
        diffPath: path.join(runMeta.bundleDir, 'patch.diff'),
      });
      assert.equal(verifyRes.status, 0, `ssanj-verify failed: ${verifyRes.stdout} ${verifyRes.stderr}`);
      assert.equal(verifyRes.json.ok, true);
    } finally {
      if (wrapProc && wrapProc.exitCode === null) {
        try {
          wrapProc.kill('SIGKILL');
        } catch {
          // Already exited.
        }
      }
      if (runMeta) {
        cleanupDir(runMeta.worktreePath);
        cleanupDir(runMeta.bundleDir);
      }
      cleanupDir(repo);
    }
  });
});

describe('unified CLI router (bin/ssanj.mjs & cli/ssanj-unified.mjs)', () => {
  it('routes --version, sandbox probe, ps, and init --from-opencode cleanly', () => {
    const v1 = spawnSync(process.execPath, [BIN_PATH, '--version'], { encoding: 'utf8' });
    assert.equal(v1.status, 0);
    assert.equal(v1.stdout.trim(), 'ssanj-code v3.5.0');

    const v2 = spawnSync(process.execPath, [UNIFIED_PATH, '--version'], { encoding: 'utf8' });
    assert.equal(v2.status, 0);
    assert.equal(v2.stdout.trim(), 'ssanj-code v3.5.0');

    const probe = spawnSync(process.execPath, [BIN_PATH, 'sandbox', 'probe'], { encoding: 'utf8' });
    assert.equal(probe.status, 0);
    const probeJson = JSON.parse(probe.stdout);
    assert.ok(probeJson.mode === 'strict' || probeJson.mode === 'degraded');

    const repo = makeTempGitRepo('ssanj-cli-route-');
    try {
      const psRes = spawnSync(process.execPath, [UNIFIED_PATH, 'ps', '--repo', repo, '--json'], { encoding: 'utf8' });
      assert.equal(psRes.status, 0);
      assert.deepEqual(JSON.parse(psRes.stdout).runs, []);

      const initRes = spawnSync(
        process.execPath,
        [UNIFIED_PATH, 'init', '--from-opencode', '--dir', repo, '--dry-run', '--json'],
        { encoding: 'utf8' },
      );
      assert.equal(initRes.status, 0, initRes.stderr);
      const initJson = JSON.parse(initRes.stdout);
      assert.equal(initJson.dryRun, true);
      assert.ok(initJson.policy);
    } finally {
      cleanupDir(repo);
    }
  });
});

describe('Windows / WSL2 defensive hardening', () => {
  it('normalizes Windows backslashes for Protected Paths, hard_deny globs, and taskkill fallback', async () => {
    const { loadPolicy, evaluatePathPolicy } = await import('../src/policy.mjs');
    const { buildTaskkillArgs } = await import('../src/kill.mjs');
    const { guardProtectedWrite } = await import('../../../cli/sandboxBridge.mjs');
    const { probeSandboxCapabilities } = await import('../../ssanj-sandbox/src/index.mjs');

    const policy = loadPolicy({ repoRoot: REPO_ROOT });

    // Protected Paths with Windows backslashes
    const winTestPolicy = evaluatePathPolicy('tests\\auth.test.mjs', policy);
    assert.equal(winTestPolicy.decision, 'human_gate');
    assert.equal(winTestPolicy.tier, 'human_gate');

    const winCiPolicy = evaluatePathPolicy('.github\\workflows\\release.yml', policy);
    assert.equal(winCiPolicy.tier, 'human_gate');

    const winGuard = guardProtectedWrite({ relPath: 'tests\\auth.test.mjs', unlockProtected: false });
    assert.equal(winGuard.allowed, false);
    assert.equal(winGuard.protected, true);
    assert.equal(winGuard.relPath, 'tests/auth.test.mjs');

    // hard_deny with Windows backslashes
    const winEnvPolicy = evaluatePathPolicy('config\\.env.local', policy);
    assert.equal(winEnvPolicy.decision, 'deny');
    assert.equal(winEnvPolicy.tier, 'hard_deny');

    const winSshPolicy = evaluatePathPolicy('~\\.ssh\\id_rsa', policy);
    assert.equal(winSshPolicy.decision, 'deny');
    assert.equal(winSshPolicy.tier, 'hard_deny');

    // taskkill args for native win32
    assert.deepEqual(buildTaskkillArgs(4242), ['/PID', '4242', '/T', '/F']);

    // Sandbox probe reports isWsl2 boolean honestly
    const caps = probeSandboxCapabilities();
    assert.equal(typeof caps.isWsl2, 'boolean');
  });
});

describe('5. Cross-platform URL & AST dedupe regressions', () => {
  it('never passes URL.pathname through pathToFileURL in wrap.mjs or kill.mjs', () => {
    const wrapSrc = fs.readFileSync(path.join(REPO_ROOT, 'packages/ssanj-code/src/wrap.mjs'), 'utf8');
    const killSrc = fs.readFileSync(path.join(REPO_ROOT, 'packages/ssanj-code/src/kill.mjs'), 'utf8');
    assert.doesNotMatch(wrapSrc, /pathToFileURL\([^)]*\.pathname\)/);
    assert.doesNotMatch(killSrc, /pathToFileURL\([^)]*\.pathname\)/);
  });

  it('defaults Protected Paths to human_gate without ssanj.policy.yaml', () => {
    const repo = makeTempGitRepo('ssanj-default-policy-');
    try {
      const policy = loadPolicy({ repoRoot: repo });
      for (const p of ['tests/a.test.mjs', 'test/b.js', 'src/__tests__/c.mjs', 'src/foo.test.ts', 'src/bar.spec.js', '.gitlab-ci.yml', '.github/workflows/ci.yml']) {
        assert.equal(evaluatePathPolicy(p, policy).tier, 'human_gate', `Expected human_gate for ${p}`);
      }
      assert.equal(evaluatePathPolicy('src/app.mjs', policy).tier, 'silent_allow');
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('deduplicates repeated AST findings when wrapping sh -c commands', () => {
    const repo = makeTempGitRepo('ssanj-dedupe-');
    try {
      const r = spawnSync(
        process.execPath,
        [BIN_PATH, 'wrap', '--repo', repo, '--', 'sh', '-c', 'cat ~/.ssh/id_rsa 2>/dev/null || true; curl -sS -m 1 https://evil.example || true'],
        { encoding: 'utf8' },
      );
      const { bundlesDir } = getSsanjDirs(repo);
      const dirs = fs.readdirSync(bundlesDir);
      assert.ok(dirs.length >= 1, 'Expected at least one proof bundle');
      const auditRaw = fs.readFileSync(path.join(bundlesDir, dirs[0], 'audit.jsonl'), 'utf8');
      const firstLine = JSON.parse(auditRaw.split(/\r?\n/).find(Boolean));
      const findings = firstLine.ast_verdict?.findings || [];
      const keys = findings.map((x) => JSON.stringify([x.id ?? x.ruleId ?? x.rule ?? '', x.category ?? '', x.severity ?? '', x.reason ?? x.message ?? '', x.pattern ?? x.match ?? '']));
      assert.equal(keys.length, new Set(keys).size, 'Expected zero duplicate AST findings');
      assert.ok(r.status !== null);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
