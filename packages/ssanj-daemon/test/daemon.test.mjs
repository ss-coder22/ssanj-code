import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  applyDiffToWorktree,
  createDaemonServer,
  createShadowWorktree,
  detectLaneConflicts,
  getWorktreeDiff,
  rollbackShadowWorktree,
  runCiVerify,
} from '../src/index.mjs';
import { SsanjApiError, SsanjClient } from '../../ssanj-sdk-ts/index.mjs';
import * as realVerifier from '../../ssanj-verify/src/index.mjs';

function git(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function createTempRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssanj-daemon-test-'));
  git(dir, ['init', '-b', 'main']);
  git(dir, ['config', 'user.name', 'SSANJ Test']);
  git(dir, ['config', 'user.email', 'test@example.invalid']);
  fs.writeFileSync(path.join(dir, 'index.js'), 'export const value = 1;\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'helper.js'), 'export const help = () => "ok";\n', 'utf8');
  fs.writeFileSync(path.join(dir, '.gitignore'), '.ssanj/\n', 'utf8');
  git(dir, ['add', '.']);
  git(dir, ['commit', '-m', 'initial commit']);
  return dir;
}

function createStubSandbox({ blockPattern = /\beval\s*\(|curl\s+.*evil/i, commandImpl } = {}) {
  return {
    probeSandboxCapabilities: () => ({
      platform: process.platform,
      mode: 'degraded',
      unshareAvailable: false,
      userNamespacesAllowed: false,
      bwrapAvailable: false,
      seatbeltAvailable: false,
      notes: ['unit test stub sandbox'],
    }),
    inspectAstPolicy: ({ code = '', command = '' }) => {
      const target = `${code}\n${command}`;
      if (blockPattern.test(target)) {
        return {
          allowed: false,
          engine: 'ast-tokenizer+shell-parser',
          riskLevel: 'critical',
          findings: [
            {
              ruleId: 'STUB_BLOCK',
              severity: 'critical',
              message: 'Blocked unsafe pattern in unit test stub.',
              snippet: target.trim().slice(0, 80),
            },
          ],
        };
      }
      return {
        allowed: true,
        engine: 'ast-tokenizer+shell-parser',
        riskLevel: 'low',
        findings: [],
      };
    },
    runSandboxedCommand: async (opts) => {
      if (commandImpl) return commandImpl(opts);
      return {
        exitCode: 0,
        stdout: 'tests passed\n',
        stderr: '',
        mode: 'degraded',
        backend: 'stub-sandbox',
        envStripped: true,
        egressLog: [],
        durationMs: 5,
        timedOut: false,
      };
    },
  };
}

function makeSimpleModifyDiff(filePath, oldLine, newLine) {
  return [
    `diff --git a/${filePath} b/${filePath}`,
    'index 1111111..2222222 100644',
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    '@@ -1 +1 @@',
    `-${oldLine}`,
    `+${newLine}`,
    '',
  ].join('\n');
}

function performWsUpgradeAndReadFirstEvent({ host, port, pathName }) {
  return new Promise((resolve, reject) => {
    const wsKey = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto
      .createHash('sha1')
      .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');

    const req = http.request({
      host,
      port,
      path: pathName,
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': wsKey,
        'Sec-WebSocket-Version': '13',
      },
    });

    req.on('upgrade', (res, socket, head) => {
      try {
        assert.equal(res.statusCode, 101);
        assert.equal(res.headers['sec-websocket-accept'], expectedAccept);
      } catch (err) {
        socket.destroy();
        reject(err);
        return;
      }

      let buf = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
      const tryDecode = () => {
        if (buf.length < 2) return false;
        const opcode = buf[0] & 0x0f;
        assert.equal(opcode, 0x1);
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return false;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return false;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        if (buf.length < offset + len) return false;
        const text = buf.subarray(offset, offset + len).toString('utf8');
        // Send masked client close frame cleanly.
        const mask = crypto.randomBytes(4);
        const closePayload = Buffer.from([0x03, 0xe8]);
        const maskedClose = Buffer.from([closePayload[0] ^ mask[0], closePayload[1] ^ mask[1]]);
        socket.write(Buffer.concat([Buffer.from([0x88, 0x82]), mask, maskedClose]));
        socket.destroy();
        resolve(JSON.parse(text));
        return true;
      };

      if (tryDecode()) return;
      socket.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        tryDecode();
      });
      socket.on('error', reject);
    });

    req.on('response', (res) => {
      reject(new Error(`Expected 101 WebSocket upgrade, got HTTP ${res.statusCode}`));
    });
    req.on('error', reject);
    req.end();
  });
}

describe('worktree.mjs', () => {
  let repoDir;

  before(() => {
    repoDir = createTempRepo();
  });

  after(() => {
    fs.rmSync(repoDir, { recursive: true, force: true });
  });

  it('creates shadow worktree, applies diff, rejects path traversal, captures untracked diff, and rolls back cleanly', () => {
    const wt = createShadowWorktree({ repoRoot: repoDir, laneId: 'unit-lane-1' });
    assert.equal(wt.branch, 'ssanj/lane/unit-lane-1');
    assert.ok(fs.existsSync(wt.worktreePath));
    assert.ok(fs.existsSync(wt.walPath));
    assert.match(wt.baseCommit, /^[0-9a-f]{40}$/);

    const walBefore = JSON.parse(fs.readFileSync(wt.walPath, 'utf8'));
    assert.equal(walBefore.status, 'active');

    const diff = makeSimpleModifyDiff('index.js', 'export const value = 1;', 'export const value = 42;');
    const touched = applyDiffToWorktree({ worktreePath: wt.worktreePath, diffText: diff });
    assert.deepEqual(touched, ['index.js']);
    assert.equal(fs.readFileSync(path.join(wt.worktreePath, 'index.js'), 'utf8'), 'export const value = 42;\n');
    // Live repo working tree must remain untouched.
    assert.equal(fs.readFileSync(path.join(repoDir, 'index.js'), 'utf8'), 'export const value = 1;\n');

    // Add untracked file and verify getWorktreeDiff includes it.
    fs.writeFileSync(path.join(wt.worktreePath, 'new-file.js'), 'export const created = true;\n', 'utf8');
    const fullDiff = getWorktreeDiff(wt.worktreePath);
    assert.ok(fullDiff.includes('new-file.js'));
    assert.ok(fullDiff.includes('export const value = 42;'));

    // Reject path traversal outside worktree.
    const evilDiff = [
      'diff --git a/../../escape.txt b/../../escape.txt',
      'new file mode 100644',
      '--- /dev/null',
      '+++ b/../../escape.txt',
      '@@ -0,0 +1 @@',
      '+pwned',
      '',
    ].join('\n');
    assert.throws(() => applyDiffToWorktree({ worktreePath: wt.worktreePath, diffText: evilDiff }), /traversal|escapes/i);

    const rb = rollbackShadowWorktree({
      repoRoot: repoDir,
      worktreePath: wt.worktreePath,
      branch: wt.branch,
      walPath: wt.walPath,
    });
    assert.equal(rb.rolledBack, true);
    assert.equal(typeof rb.durationMs, 'number');
    assert.equal(fs.existsSync(wt.worktreePath), false);

    const walAfter = JSON.parse(fs.readFileSync(wt.walPath, 'utf8'));
    assert.equal(walAfter.status, 'rolled_back');

    const branches = git(repoDir, ['branch', '--list', 'ssanj/lane/unit-lane-1']).trim();
    assert.equal(branches, '');
  });

  it('supports benchmark adapter parameter names (branchName, worktreePath)', () => {
    const customWtDir = path.join(os.tmpdir(), `ssanj-bench-compat-${Date.now()}`);
    const wt = createShadowWorktree({
      repoRoot: repoDir,
      branchName: 'ssanj/bench/test-compat',
      worktreePath: customWtDir,
    });
    assert.equal(wt.branch, 'ssanj/bench/test-compat');
    assert.equal(wt.worktreePath, path.resolve(customWtDir));
    const rb = rollbackShadowWorktree({
      repoRoot: repoDir,
      branchName: 'ssanj/bench/test-compat',
      worktreePath: customWtDir,
    });
    assert.equal(rb.rolledBack, true);
    assert.equal(fs.existsSync(customWtDir), false);
  });

  it('detects file-level overlaps across lanes', () => {
    const clean = detectLaneConflicts([
      { laneId: 'a', files: ['src/a.js'] },
      { laneId: 'b', files: ['src/b.js'] },
    ]);
    assert.equal(clean.hasConflicts, false);
    assert.deepEqual(clean.conflicts, []);

    const overlapping = detectLaneConflicts([
      { laneId: 'lane-2', files: ['src/shared.js', 'src/b.js'] },
      { laneId: 'lane-1', files: ['src/shared.js', 'src/a.js'] },
    ]);
    assert.equal(overlapping.hasConflicts, true);
    assert.deepEqual(overlapping.conflicts, [{ file: 'src/shared.js', lanes: ['lane-1', 'lane-2'] }]);
  });
});

describe('daemon HTTP / SSE / WebSocket API & SDKs', () => {
  let repoDir;
  let daemon;
  let client;

  before(async () => {
    repoDir = createTempRepo();
    daemon = await createDaemonServer({
      repoRoot: repoDir,
      port: 0,
      host: '127.0.0.1',
      sandbox: createStubSandbox(),
      verifier: realVerifier,
    });
    client = new SsanjClient({ baseUrl: daemon.url });
  });

  after(async () => {
    await daemon.close({ cleanupWorktrees: true });
    fs.rmSync(repoDir, { recursive: true, force: true });
  });

  it('serves health, creates sessions, dispatches swarm with conflicts, approves/rejects hunks, and streams events', async () => {
    // 1. Health
    const health = await client.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.version, '3.5.0');
    assert.equal(health.sessions, 0);
    assert.equal(health.sandbox.mode, 'degraded');

    // 2. Session lifecycle
    const session = await client.createSession({ name: 'alpha', metadata: { env: 'test' } });
    assert.match(session.id, /^sess_/);
    const fetched = await client.getSession(session.id);
    assert.equal(fetched.id, session.id);
    assert.equal(fetched.name, 'alpha');

    // 3. Swarm with conflict between lane-a & lane-b + clean lane-c + AST-blocked lane-d
    const swarmResult = await client.dispatchSwarm({
      sessionId: session.id,
      lanes: [
        {
          laneId: 'lane-a',
          diffText: makeSimpleModifyDiff('index.js', 'export const value = 1;', 'export const value = 2;'),
        },
        {
          laneId: 'lane-b',
          diffText: makeSimpleModifyDiff('index.js', 'export const value = 1;', 'export const value = 3;'),
        },
        {
          laneId: 'lane-c',
          diffText: makeSimpleModifyDiff('helper.js', 'export const help = () => "ok";', 'export const help = () => "great";'),
        },
        {
          laneId: 'lane-d',
          edits: [{ path: 'bad.js', content: 'eval("1+1");\n' }],
        },
      ],
    });

    assert.equal(swarmResult.conflicts.hasConflicts, true);
    assert.deepEqual(swarmResult.conflicts.conflicts, [{ file: 'index.js', lanes: ['lane-a', 'lane-b'] }]);

    const byLane = Object.fromEntries(swarmResult.hunks.map((h) => [h.laneId, h]));
    assert.equal(byLane['lane-a'].status, 'conflict');
    assert.equal(byLane['lane-b'].status, 'conflict');
    assert.equal(byLane['lane-a'].rollback.rolledBack, true);
    assert.equal(byLane['lane-c'].status, 'pending');
    assert.equal(byLane['lane-d'].status, 'blocked');

    // Live repo must NOT be modified prior to hunk approval.
    assert.equal(fs.readFileSync(path.join(repoDir, 'helper.js'), 'utf8'), 'export const help = () => "ok";\n');

    // 4. Approve clean hunk & confirm live repo update
    const approved = await client.approveHunk(byLane['lane-c'].id, { approved: true, apply: true });
    assert.equal(approved.status, 'approved');
    assert.equal(approved.applied, true);
    assert.equal(fs.readFileSync(path.join(repoDir, 'helper.js'), 'utf8'), 'export const help = () => "great";\n');

    // Approving already-approved hunk returns 409 Conflict
    await assert.rejects(
      () => client.approveHunk(byLane['lane-c'].id, { approved: false }),
      (err) => err instanceof SsanjApiError && err.status === 409
    );

    // 5. Reject flow on a fresh non-conflicting hunk
    const secondSwarm = await client.dispatchSwarm({
      sessionId: session.id,
      lanes: [{ laneId: 'lane-reject', edits: [{ path: 'scratch.txt', content: 'temp\n' }] }],
    });
    const rejected = await client.approveHunk(secondSwarm.hunks[0].id, { approved: false });
    assert.equal(rejected.status, 'rejected');
    assert.equal(fs.existsSync(path.join(repoDir, 'scratch.txt')), false);

    // 6. Events JSON snapshot
    const snapshot = await client.getSessionEvents(session.id);
    const types = snapshot.events.map((e) => e.type);
    assert.ok(types.includes('session.created'));
    assert.ok(types.includes('lane.started'));
    assert.ok(types.includes('lane.checked'));
    assert.ok(types.includes('lane.conflict'));
    assert.ok(types.includes('lane.completed'));
    assert.ok(types.includes('swarm.completed'));
    assert.ok(types.includes('hunk.approved'));
    assert.ok(types.includes('hunk.rejected'));

    // 7. SSE live stream replay
    const ac = new AbortController();
    const sseEvents = [];
    await new Promise((resolve, reject) => {
      client
        .streamSessionEvents(session.id, {
          signal: ac.signal,
          onEvent: (evt) => {
            sseEvents.push(evt);
            if (sseEvents.length >= 2) {
              ac.abort();
              resolve();
            }
          },
        })
        .catch((err) => {
          if (ac.signal.aborted) resolve();
          else reject(err);
        });
    });
    assert.ok(sseEvents.length >= 2);
    assert.equal(sseEvents[0].type, 'session.created');

    // 8. RFC 6455 WebSocket upgrade handshake & text frame delivery
    const wsEvent = await performWsUpgradeAndReadFirstEvent({
      host: '127.0.0.1',
      port: daemon.port,
      pathName: `/v1/sessions/${session.id}/events`,
    });
    assert.equal(wsEvent.sessionId, session.id);
    assert.equal(wsEvent.type, 'session.created');
  });

  it('enforces 2 MB request body limit', async () => {
    const oversized = JSON.stringify({ name: 'x'.repeat(2 * 1024 * 1024 + 1024) });
    const res = await fetch(`${daemon.url}/v1/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: oversized,
    });
    assert.equal(res.status, 413);
  });

  it('verifies Python SDK syntax cleanly via py_compile', () => {
    const pySdkPath = path.resolve(process.cwd(), 'packages/ssanj-sdk-py/ssanj_sdk.py');
    const resolved = fs.existsSync(pySdkPath)
      ? pySdkPath
      : path.resolve(import.meta.dirname, '../../ssanj-sdk-py/ssanj_sdk.py');
    execFileSync('python3', ['-m', 'py_compile', resolved], { stdio: 'pipe' });
  });
});

describe('ci-verify.mjs (exit codes 0 / 1 / 2 & Proof Bundle verification)', () => {
  let repoDir;
  let outDir;

  before(() => {
    repoDir = createTempRepo();
    outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssanj-ci-out-'));
  });

  after(() => {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  });

  it('returns exitCode 0 (pass) and writes a cryptographically valid Proof Bundle', async () => {
    const bundleDir = path.join(outDir, 'pass');
    const diffText = makeSimpleModifyDiff('index.js', 'export const value = 1;', 'export const value = 99;');
    const res = await runCiVerify({
      repoRoot: repoDir,
      diffText,
      allowHosts: ['registry.npmjs.org'],
      testCommand: 'node -e "console.log(1)"',
      outputDir: bundleDir,
      verifier: realVerifier,
      sandbox: createStubSandbox(),
    });

    assert.equal(res.exitCode, 0);
    assert.equal(res.status, 'pass');
    assert.equal(res.report.rollback.rolledBack, true);

    for (const file of ['audit.jsonl', 'public.pem', 'patch.diff', 'report.json']) {
      assert.ok(fs.existsSync(path.join(bundleDir, file)), `missing ${file}`);
    }

    const verified = realVerifier.verifyAuditBundle({
      auditJsonl: fs.readFileSync(path.join(bundleDir, 'audit.jsonl'), 'utf8'),
      publicKeyPem: fs.readFileSync(path.join(bundleDir, 'public.pem'), 'utf8'),
      diffText: fs.readFileSync(path.join(bundleDir, 'patch.diff'), 'utf8'),
    });
    assert.equal(verified.ok, true);
    assert.deepEqual(verified.errors, []);
  });

  it('returns exitCode 1 (policy_violation) on AST block', async () => {
    const diffText = makeSimpleModifyDiff('index.js', 'export const value = 1;', 'export const value = eval("2");');
    const res = await runCiVerify({
      repoRoot: repoDir,
      diffText,
      testCommand: 'node -e "console.log(1)"',
      verifier: realVerifier,
      sandbox: createStubSandbox(),
    });
    assert.equal(res.exitCode, 1);
    assert.equal(res.status, 'policy_violation');
    assert.equal(res.report.reason, 'ast_policy_violation');
    assert.equal(res.report.test, null);
  });

  it('returns exitCode 1 (policy_violation) on egress 403 block and normalizes audit schema', async () => {
    const res = await runCiVerify({
      repoRoot: repoDir,
      diffText: '',
      testCommand: 'node test.js',
      verifier: realVerifier,
      sandbox: createStubSandbox({
        commandImpl: async () => ({
          exitCode: 0,
          stdout: '',
          stderr: '',
          mode: 'strict',
          backend: 'stub',
          envStripped: true,
          egressLog: [
            {
              host: 'blocked.example',
              port: null,
              method: 'CONNECT',
              allowed: false,
              status: 403,
              reason: 'host_not_allowlisted',
              timestamp: new Date().toISOString(),
            },
          ],
          durationMs: 4,
          timedOut: false,
        }),
      }),
    });
    assert.equal(res.exitCode, 1);
    assert.equal(res.status, 'policy_violation');
    assert.equal(res.report.reason, 'egress_blocked');
    const verified = realVerifier.verifyAuditBundle({
      auditJsonl: res.auditJsonl,
      publicKeyPem: res.publicKeyPem,
      diffText: res.diffText,
    });
    assert.equal(verified.ok, true);
  });

  it('returns exitCode 1 (policy_violation) on test failure', async () => {
    const res = await runCiVerify({
      repoRoot: repoDir,
      diffText: '',
      testCommand: 'node failing.js',
      verifier: realVerifier,
      sandbox: createStubSandbox({
        commandImpl: async () => ({
          exitCode: 1,
          stdout: '',
          stderr: 'assertion failed',
          mode: 'degraded',
          backend: 'stub',
          envStripped: true,
          egressLog: [],
          durationMs: 3,
          timedOut: false,
        }),
      }),
    });
    assert.equal(res.exitCode, 1);
    assert.equal(res.status, 'policy_violation');
    assert.equal(res.report.reason, 'test_failed');
  });

  it('returns exitCode 2 (runtime_error) on invalid repository path and via HTTP /v1/ci/verify', async () => {
    const direct = await runCiVerify({
      repoRoot: path.join(outDir, 'does-not-exist'),
      diffText: '',
      verifier: realVerifier,
      sandbox: createStubSandbox(),
    });
    assert.equal(direct.exitCode, 2);
    assert.equal(direct.status, 'runtime_error');

    const daemon = await createDaemonServer({
      repoRoot: repoDir,
      port: 0,
      sandbox: createStubSandbox(),
      verifier: realVerifier,
    });
    try {
      const sdk = new SsanjClient({ baseUrl: daemon.url });
      const httpRes = await sdk.ciVerify({
        repoRoot: path.join(outDir, 'does-not-exist'),
        diffText: '',
      });
      assert.equal(httpRes.exitCode, 2);
      assert.equal(httpRes.status, 'runtime_error');
    } finally {
      await daemon.close();
    }
  });
});
