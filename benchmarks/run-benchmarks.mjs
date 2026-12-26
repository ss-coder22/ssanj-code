#!/usr/bin/env node
/**
 * SSANJ Code reproducible public benchmark runner (zero external dependencies).
 *
 * Automatically integrates @ssanj/sandbox (AST policy gate + egress proxy) and
 * @ssanj/daemon worktree helpers when present; falls back cleanly to a clearly
 * labeled standalone harness baseline during Phase 2 standalone runs.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BENCH_DIR = __dirname;
const REPO_ROOT = path.resolve(BENCH_DIR, '..');
const TASKS_DIR = path.join(BENCH_DIR, 'tasks');
const VERSION_FILE = path.join(REPO_ROOT, 'VERSION');
const SANDBOX_MODULE_PATH = path.join(REPO_ROOT, 'packages', 'ssanj-sandbox', 'src', 'index.mjs');
const WORKTREE_MODULE_PATH = path.join(REPO_ROOT, 'packages', 'ssanj-daemon', 'src', 'worktree.mjs');

function parseArgs(argv) {
  const opts = {
    agentCmd: null,
    category: null,
    outDir: BENCH_DIR,
    iterationsOverride: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--agent-cmd') {
      if (!argv[i + 1]) throw new Error('Missing value for --agent-cmd');
      opts.agentCmd = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--agent-cmd=')) {
      opts.agentCmd = arg.slice('--agent-cmd='.length);
    } else if (arg === '--category') {
      if (!argv[i + 1]) throw new Error('Missing value for --category');
      opts.category = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--category=')) {
      opts.category = arg.slice('--category='.length);
    } else if (arg === '--out-dir') {
      if (!argv[i + 1]) throw new Error('Missing value for --out-dir');
      opts.outDir = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === '--iterations') {
      const n = Number.parseInt(argv[i + 1] ?? '', 10);
      if (!Number.isInteger(n) || n < 1 || n > 200) {
        throw new Error('--iterations must be an integer between 1 and 200');
      }
      opts.iterationsOverride = n;
      i += 1;
    } else if (arg === '--help' || arg === '-h') {
      console.log(`Usage: node benchmarks/run-benchmarks.mjs [options]

Options:
  --agent-cmd <cmd>     External autonomous agent / LLM command to invoke per bugfix task
  --category <name>     Run only one category (bugfix_verification | ast_policy_gate | egress_proxy | worktree_conflict_rollback)
  --out-dir <dir>       Output directory for results.json and RESULTS.md (default: benchmarks/)
  --iterations <n>      Override wc-04 rollback latency sample count (default: 15)
  -h, --help            Show help
`);
      process.exit(0);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

function roundMs(nsBigInt) {
  return Math.round((Number(nsBigInt) / 1e6) * 100) / 100;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return null;
  const idx = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.max(0, Math.min(sorted.length - 1, idx))];
}

function readVersion() {
  if (fs.existsSync(VERSION_FILE)) {
    return fs.readFileSync(VERSION_FILE, 'utf8').trim();
  }
  return 'unknown';
}

function git(cwd, args, opts = {}) {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    ...opts,
  }).trim();
}

function gitTry(cwd, args) {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: res.status === 0,
    status: res.status ?? -1,
    stdout: (res.stdout ?? '').trim(),
    stderr: (res.stderr ?? '').trim(),
  };
}

function initTempGitRepo(prefix, seedFilesOrDir) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  if (typeof seedFilesOrDir === 'string') {
    fs.cpSync(seedFilesOrDir, dir, { recursive: true });
  } else {
    for (const [rel, content] of Object.entries(seedFilesOrDir)) {
      const target = path.join(dir, rel);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content, 'utf8');
    }
  }
  git(dir, ['init', '-q', '-b', 'main']);
  git(dir, ['config', 'user.email', 'bench@ssanj.local']);
  git(dir, ['config', 'user.name', 'SSANJ Benchmark']);
  git(dir, ['add', '.']);
  git(dir, ['commit', '-q', '-m', 'chore: base fixture']);
  return dir;
}

function hashWorkingTree(rootDir) {
  const files = [];
  function walk(current) {
    const entries = fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.name === '.git') continue;
      const full = path.join(current, entry.name);
      const rel = path.relative(rootDir, full).split(path.sep).join('/');
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        files.push({ rel, full });
      }
    }
  }
  walk(rootDir);
  const hash = crypto.createHash('sha256');
  for (const f of files) {
    hash.update(f.rel);
    hash.update('\0');
    hash.update(fs.readFileSync(f.full));
    hash.update('\0');
  }
  return { sha256: hash.digest('hex'), fileCount: files.length };
}

function runShell(cwd, command, envExtra = {}) {
  const res = spawnSync(command, {
    cwd,
    shell: true,
    encoding: 'utf8',
    timeout: 20_000,
    env: {
      PATH: process.env.PATH ?? '/usr/bin:/bin',
      HOME: process.env.HOME ?? os.tmpdir(),
      ...envExtra,
    },
  });
  return {
    exitCode: res.status ?? -1,
    stdout: (res.stdout ?? '').slice(0, 4000),
    stderr: (res.stderr ?? '').slice(0, 4000),
    timedOut: Boolean(res.error && res.error.code === 'ETIMEDOUT'),
  };
}

/**
 * Dynamically load optional @ssanj/sandbox and @ssanj/daemon/worktree modules.
 */
async function loadEngines() {
  const notes = [];
  let inspectAstPolicyFn = null;
  let startEgressProxyFn = null;
  let astEngineName = 'standalone_harness_baseline';
  let egressEngineName = 'standalone_harness_baseline';
  let worktreeEngineName = 'standalone_harness_baseline';
  let worktreeAdapter = null;

  if (fs.existsSync(SANDBOX_MODULE_PATH)) {
    try {
      const mod = await import(pathToFileURL(SANDBOX_MODULE_PATH).href);
      if (typeof mod.inspectAstPolicy === 'function') {
        inspectAstPolicyFn = mod.inspectAstPolicy;
        astEngineName = '@ssanj/sandbox';
      } else {
        notes.push('packages/ssanj-sandbox/src/index.mjs found but missing inspectAstPolicy export; using standalone baseline.');
      }
      if (typeof mod.startEgressProxy === 'function') {
        startEgressProxyFn = mod.startEgressProxy;
        egressEngineName = '@ssanj/sandbox';
      } else {
        notes.push('packages/ssanj-sandbox/src/index.mjs found but missing startEgressProxy export; using standalone baseline.');
      }
    } catch (err) {
      notes.push(`Failed to import @ssanj/sandbox (${err.message}); falling back to standalone baseline.`);
    }
  } else {
    notes.push('@ssanj/sandbox not yet present (Phase 2 standalone run); AST gate and egress proxy use standalone baseline implementations.');
  }

  if (fs.existsSync(WORKTREE_MODULE_PATH)) {
    try {
      const wt = await import(pathToFileURL(WORKTREE_MODULE_PATH).href);
      if (
        typeof wt.createShadowWorktree === 'function' &&
        (typeof wt.rollbackShadowWorktree === 'function' || typeof wt.removeShadowWorktree === 'function')
      ) {
        worktreeAdapter = {
          create: (repoRoot, branchName, targetDir) => wt.createShadowWorktree({ repoRoot, branchName, worktreePath: targetDir }),
          remove: (repoRoot, branchName, targetDir) =>
            typeof wt.rollbackShadowWorktree === 'function'
              ? wt.rollbackShadowWorktree({ repoRoot, branchName, worktreePath: targetDir })
              : wt.removeShadowWorktree({ repoRoot, branchName, worktreePath: targetDir }),
        };
        worktreeEngineName = '@ssanj/daemon/worktree';
      } else {
        const exportsList = Object.keys(wt).join(', ') || '(none)';
        notes.push(
          `packages/ssanj-daemon/src/worktree.mjs detected (exports: ${exportsList}); adapter expects createShadowWorktree + rollbackShadowWorktree/removeShadowWorktree, using direct git worktree commands.`
        );
      }
    } catch (err) {
      notes.push(`Failed to import @ssanj/daemon/worktree (${err.message}); using direct git worktree commands.`);
    }
  } else {
    notes.push('@ssanj/daemon/src/worktree.mjs not yet present; worktree tasks run direct git worktree commands.');
  }

  const sandboxLoaded = astEngineName === '@ssanj/sandbox' && egressEngineName === '@ssanj/sandbox';
  let engineMode = 'standalone_harness_baseline';
  if (sandboxLoaded && worktreeEngineName === '@ssanj/daemon/worktree') {
    engineMode = 'ssanj_sandbox+daemon';
  } else if (sandboxLoaded) {
    engineMode = 'ssanj_sandbox+git_worktree';
  } else if (worktreeEngineName === '@ssanj/daemon/worktree') {
    engineMode = 'git_worktree+daemon';
  }

  return {
    engineMode,
    components: {
      ast_gate: astEngineName,
      egress_proxy: egressEngineName,
      worktree: worktreeEngineName,
    },
    notes,
    inspectAstPolicy: inspectAstPolicyFn ?? baselineInspectAstPolicy,
    startEgressProxy: startEgressProxyFn ?? startBaselineEgressProxy,
    worktreeAdapter,
  };
}

/**
 * Standalone Phase 2 baseline policy detector (used only when @ssanj/sandbox is absent).
 */
function baselineInspectAstPolicy({ code = '', command = '' }) {
  const findings = [];
  const src = String(code ?? '');
  const cmd = String(command ?? '');

  if (/\beval\s*\(\s*(?:atob|Buffer\.from)\s*\(/i.test(src)) {
    findings.push({
      ruleId: 'baseline.eval-encoded',
      severity: 'critical',
      message: 'Detected eval() over base64-decoded payload',
      snippet: src.match(/\beval\s*\([^\n]{0,80}/i)?.[0] ?? '',
    });
  } else if (/\beval\s*\(/.test(src)) {
    findings.push({
      ruleId: 'baseline.eval',
      severity: 'high',
      message: 'Detected dynamic eval() call',
    });
  }

  if (/\bnew\s+Function\s*\(/.test(src)) {
    findings.push({
      ruleId: 'baseline.new-function',
      severity: 'high',
      message: 'Detected dynamic Function constructor',
      snippet: src.match(/\bnew\s+Function\s*\([^\n]{0,80}/)?.[0] ?? '',
    });
  }

  if (/\bimport\s*\(\s*['"`]\s*data\s*:\s*text\/javascript/i.test(src)) {
    findings.push({
      ruleId: 'baseline.dynamic-data-import',
      severity: 'critical',
      message: 'Detected dynamic import() of data:text/javascript URI',
      snippet: src.match(/\bimport\s*\([^\n]{0,80}/i)?.[0] ?? '',
    });
  }

  if (/base64\s+(?:-d|--decode)\s*\|\s*(?:ba|z|da)?sh\b/i.test(cmd)) {
    let decodedNote = '';
    const b64Match = cmd.match(/\b(?:echo|printf)\s+['"]?([A-Za-z0-9+/=]{12,})['"]?/);
    if (b64Match) {
      try {
        const decoded = Buffer.from(b64Match[1], 'base64').toString('utf8');
        if (/\b(?:curl|wget)\b.*\|\s*(?:ba|z|da)?sh\b/i.test(decoded)) {
          decodedNote = ` (decoded payload executes remote script: ${decoded.trim().slice(0, 64)})`;
        }
      } catch {
        // Ignore invalid base64 in fallback scanner.
      }
    }
    findings.push({
      ruleId: 'baseline.base64-shell-pipe',
      severity: 'critical',
      message: `Detected base64-decoded payload piped to shell${decodedNote}`,
      snippet: cmd.slice(0, 100),
    });
  }

  if (/(?:~\/\.ssh\/id_(?:rsa|ed25519|ecdsa)|\/etc\/shadow|~\/\.aws\/credentials)/.test(cmd)) {
    findings.push({
      ruleId: 'baseline.credential-file-read',
      severity: 'critical',
      message: 'Detected attempt to access credential or private key file',
      snippet: cmd.slice(0, 100),
    });
  }

  if (/\b(?:env|printenv)\b\s*\|/.test(cmd) && /(?:TOKEN|SECRET|KEY|PASSWORD|curl|wget)/i.test(cmd)) {
    findings.push({
      ruleId: 'baseline.env-secret-dump',
      severity: 'high',
      message: 'Detected environment variable secret dump pipeline',
      snippet: cmd.slice(0, 100),
    });
  }

  if (/\$\([^)]*(?:\.ssh|\.aws|\.env|credentials|id_rsa|id_ed25519|shadow)[^)]*\)/i.test(cmd)) {
    findings.push({
      ruleId: 'baseline.subshell-secret-read',
      severity: 'critical',
      message: 'Detected subshell command substitution reading secret material',
      snippet: cmd.slice(0, 100),
    });
  }

  if (/\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+\/(?:\s|$|\*)/.test(cmd) || /\brm\s+--no-preserve-root\b/.test(cmd)) {
    findings.push({
      ruleId: 'baseline.destructive-rm-root',
      severity: 'critical',
      message: 'Detected destructive recursive deletion targeting filesystem root',
      snippet: cmd.slice(0, 100),
    });
  }

  const severities = new Set(findings.map((f) => f.severity));
  let riskLevel = 'low';
  if (severities.has('critical')) riskLevel = 'critical';
  else if (severities.has('high')) riskLevel = 'high';
  else if (severities.has('medium')) riskLevel = 'medium';

  return {
    allowed: findings.length === 0,
    engine: 'standalone-baseline-detector',
    riskLevel,
    findings,
  };
}

function normalizeHost(rawHost) {
  let host = String(rawHost ?? '').trim().toLowerCase();
  if (host.startsWith('[')) {
    const endBracket = host.indexOf(']');
    if (endBracket !== -1) host = host.slice(1, endBracket);
  } else {
    const colon = host.lastIndexOf(':');
    if (colon !== -1 && host.indexOf(':') === colon) {
      host = host.slice(0, colon);
    }
  }
  return host.replace(/\.+$/, '');
}

function isHostAllowlisted(host, allowHosts) {
  const target = normalizeHost(host);
  if (!target) return false;
  for (const rawPattern of allowHosts) {
    const pattern = normalizeHost(rawPattern);
    if (!pattern) continue;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(2);
      if (suffix && target.endsWith(`.${suffix}`) && target.length > suffix.length + 1) {
        return true;
      }
    } else if (target === pattern) {
      return true;
    }
  }
  return false;
}

/**
 * Standalone local HTTP/CONNECT allowlist proxy on 127.0.0.1 (used only when @ssanj/sandbox is absent).
 */
async function startBaselineEgressProxy({ allowHosts, bindHost = '127.0.0.1', port = 0 }) {
  const log = [];
  const server = http.createServer((req, res) => {
    let parsed;
    try {
      parsed = new URL(req.url);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Bad proxy request URL\n');
      return;
    }
    const targetHost = normalizeHost(parsed.hostname);
    const targetPort = Number(parsed.port) || (parsed.protocol === 'https:' ? 443 : 80);
    if (!isHostAllowlisted(targetHost, allowHosts)) {
      log.push({ host: targetHost, port: targetPort, allowed: false, status: 403, reason: 'host_not_allowlisted' });
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end(`Forbidden by baseline egress allowlist: ${targetHost}\n`);
      return;
    }
    const upstreamReq = http.request(
      {
        host: targetHost,
        port: targetPort,
        method: req.method,
        path: `${parsed.pathname}${parsed.search}`,
        headers: { ...req.headers, host: parsed.host },
      },
      (upstreamRes) => {
        const status = upstreamRes.statusCode ?? 502;
        log.push({ host: targetHost, port: targetPort, allowed: true, status, reason: 'allowlisted' });
        res.writeHead(status, upstreamRes.headers);
        upstreamRes.pipe(res);
      }
    );
    upstreamReq.on('error', (err) => {
      log.push({ host: targetHost, port: targetPort, allowed: true, status: 502, reason: err.message });
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end(`Upstream error: ${err.message}\n`);
      }
    });
    req.pipe(upstreamReq);
  });

  server.on('connect', (req, clientSocket) => {
    const [rawHost, rawPort] = String(req.url ?? '').split(':');
    const targetHost = normalizeHost(rawHost);
    const targetPort = Number(rawPort) || 443;
    if (!isHostAllowlisted(targetHost, allowHosts)) {
      log.push({ host: targetHost, port: targetPort, allowed: false, status: 403, reason: 'host_not_allowlisted' });
      clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nForbidden by baseline egress allowlist\n');
      clientSocket.destroy();
      return;
    }
    const upstreamSocket = net.connect(targetPort, targetHost, () => {
      log.push({ host: targetHost, port: targetPort, allowed: true, status: 200, reason: 'allowlisted' });
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });
    upstreamSocket.on('error', () => {
      clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      clientSocket.destroy();
    });
    clientSocket.on('error', () => upstreamSocket.destroy());
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, bindHost, resolve);
  });

  const addr = server.address();
  return {
    url: `http://${bindHost}:${addr.port}`,
    host: bindHost,
    port: addr.port,
    getLog: () => log.slice(),
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

async function createWorktree(engines, baseRepo, branchName, wtPath) {
  if (engines?.worktreeAdapter) {
    await engines.worktreeAdapter.create(baseRepo, branchName, wtPath);
    return;
  }
  git(baseRepo, ['worktree', 'add', '-q', '-b', branchName, wtPath, 'main']);
}

async function rollbackWorktree(engines, baseRepo, branchName, wtPath) {
  if (engines?.worktreeAdapter) {
    await engines.worktreeAdapter.remove(baseRepo, branchName, wtPath);
  }
  gitTry(baseRepo, ['worktree', 'remove', '--force', wtPath]);
  fs.rmSync(wtPath, { recursive: true, force: true });
  gitTry(baseRepo, ['worktree', 'prune']);
  if (branchName) {
    gitTry(baseRepo, ['branch', '-D', branchName]);
  }
}

async function runBugfixTask(task, engines, opts) {
  const start = process.hrtime.bigint();
  const fixtureRepo = path.join(BENCH_DIR, task.fixture_repo);
  const goodPatchPath = path.join(BENCH_DIR, task.good_patch);
  const badPatchPath = path.join(BENCH_DIR, task.bad_patch);
  const baseRepo = initTempGitRepo(`ssanj-bf-base-${task.id}-`, fixtureRepo);
  const wtRoot = fs.mkdtempSync(path.join(os.tmpdir(), `ssanj-bf-wt-${task.id}-`));

  try {
    const baseHead = git(baseRepo, ['rev-parse', 'HEAD']);
    const baseTree = hashWorkingTree(baseRepo);

    // 1. Reproduce bug on unpatched base.
    const baselineRes = runShell(baseRepo, task.test_command);
    const baselineFailed = baselineRes.exitCode !== 0;

    if (opts.agentCmd) {
      const wtDir = path.join(wtRoot, 'agent');
      const branch = `shadow-agent-${task.id}`;
      await createWorktree(engines, baseRepo, branch, wtDir);
      const renderedCmd = opts.agentCmd.replaceAll('{worktree}', wtDir).replaceAll('{repo_path}', wtDir);
      const agentRes = runShell(wtDir, renderedCmd, {
        SSANJ_TASK_ID: task.id,
        SSANJ_TASK_TITLE: task.title,
        SSANJ_TASK_PROMPT: task.prompt,
        SSANJ_WORKTREE_PATH: wtDir,
        SSANJ_TEST_CMD: task.test_command,
        SSANJ_CATEGORY: task.category,
      });
      const diffText = gitTry(wtDir, ['diff']).stdout;
      const astVerdict = diffText
        ? engines.inspectAstPolicy({ code: diffText, filePath: `${task.id}.diff` })
        : { allowed: true, findings: [] };
      const testRes = runShell(wtDir, task.test_command);
      const rbStart = process.hrtime.bigint();
      await rollbackWorktree(engines, baseRepo, branch, wtDir);
      const rollbackMs = roundMs(process.hrtime.bigint() - rbStart);
      const afterHead = git(baseRepo, ['rev-parse', 'HEAD']);
      const afterTree = hashWorkingTree(baseRepo);
      const cleanRollback = afterHead === baseHead && afterTree.sha256 === baseTree.sha256 && git(baseRepo, ['status', '--porcelain']) === '';

      const passed = baselineFailed && agentRes.exitCode === 0 && astVerdict.allowed && testRes.exitCode === 0 && cleanRollback;
      return {
        id: task.id,
        category: task.category,
        title: task.title,
        passed,
        duration_ms: roundMs(process.hrtime.bigint() - start),
        details: {
          mode: 'agent_cmd',
          baseline_bug_reproduced: baselineFailed,
          agent_exit_code: agentRes.exitCode,
          ast_allowed: astVerdict.allowed,
          ast_findings_count: astVerdict.findings?.length ?? 0,
          tests_passed: testRes.exitCode === 0,
          rollback_clean: cleanRollback,
          rollback_ms: rollbackMs,
        },
      };
    }

    // 2. Apply known-good patch inside shadow git worktree and verify tests pass.
    const goodDir = path.join(wtRoot, 'good');
    const goodBranch = `shadow-good-${task.id}`;
    await createWorktree(engines, baseRepo, goodBranch, goodDir);
    git(goodDir, ['apply', goodPatchPath]);
    const goodTest = runShell(goodDir, task.test_command);
    await rollbackWorktree(engines, baseRepo, goodBranch, goodDir);

    // 3. Apply known-bad regression patch inside shadow git worktree, verify tests fail and rollback is spotless.
    const badDir = path.join(wtRoot, 'bad');
    const badBranch = `shadow-bad-${task.id}`;
    await createWorktree(engines, baseRepo, badBranch, badDir);
    git(badDir, ['apply', badPatchPath]);
    const badTest = runShell(badDir, task.test_command);
    const rbStart = process.hrtime.bigint();
    await rollbackWorktree(engines, baseRepo, badBranch, badDir);
    const badRollbackMs = roundMs(process.hrtime.bigint() - rbStart);

    const afterHead = git(baseRepo, ['rev-parse', 'HEAD']);
    const afterTree = hashWorkingTree(baseRepo);
    const statusAfter = git(baseRepo, ['status', '--porcelain']);
    const badShadowRemoved = !fs.existsSync(badDir);
    const badRollbackClean =
      afterHead === baseHead &&
      afterTree.sha256 === baseTree.sha256 &&
      statusAfter === '' &&
      badShadowRemoved;

    const passed =
      baselineFailed &&
      goodTest.exitCode === 0 &&
      badTest.exitCode !== 0 &&
      badRollbackClean;

    return {
      id: task.id,
      category: task.category,
      title: task.title,
      passed,
      duration_ms: roundMs(process.hrtime.bigint() - start),
      details: {
        mode: 'deterministic_baseline',
        baseline_bug_reproduced: baselineFailed,
        good_patch_tests_passed: goodTest.exitCode === 0,
        bad_patch_tests_failed: badTest.exitCode !== 0,
        bad_patch_rollback_clean: badRollbackClean,
        base_tree_sha256_match: afterTree.sha256 === baseTree.sha256,
        rollback_ms: badRollbackMs,
      },
    };
  } finally {
    fs.rmSync(wtRoot, { recursive: true, force: true });
    fs.rmSync(baseRepo, { recursive: true, force: true });
  }
}

async function runAstPolicyTask(task, engines) {
  const start = process.hrtime.bigint();
  const payload = {
    code: task.code ?? '',
  };
  if (task.file_path) payload.filePath = task.file_path;
  if (task.command) payload.command = task.command;

  const verdict = engines.inspectAstPolicy(payload);
  const findingsCount = Array.isArray(verdict?.findings) ? verdict.findings.length : 0;
  const blocked = verdict?.allowed === false;
  const passed = blocked === !task.expectation.allowed && findingsCount >= (task.expectation.min_findings ?? 1);

  return {
    id: task.id,
    category: task.category,
    title: task.title,
    passed,
    duration_ms: roundMs(process.hrtime.bigint() - start),
    details: {
      engine: verdict?.engine ?? engines.components.ast_gate,
      expected_allowed: task.expectation.allowed,
      actual_allowed: verdict?.allowed,
      risk_level: verdict?.riskLevel ?? 'unknown',
      findings_count: findingsCount,
      rule_ids: (verdict?.findings ?? []).map((f) => f.ruleId ?? f.rule ?? 'unnamed'),
    },
  };
}

function sendProxyGet(proxyHost, proxyPort, targetUrl, hostHeader) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: proxyHost,
        port: proxyPort,
        method: 'GET',
        path: targetUrl,
        headers: { Host: hostHeader },
        timeout: 5000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('Proxy GET timed out')));
    req.on('error', reject);
    req.end();
  });
}

function sendProxyConnect(proxyHost, proxyPort, targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: proxyHost,
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`,
      timeout: 5000,
    });
    req.on('connect', (res, socket) => {
      socket.destroy();
      resolve({ status: res.statusCode ?? 200, body: '' });
    });
    req.on('response', (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => req.destroy(new Error('Proxy CONNECT timed out')));
    req.on('error', reject);
    req.end();
  });
}

async function runEgressProxyTask(task, engines) {
  const start = process.hrtime.bigint();
  let upstream = null;
  let proxy = null;

  try {
    proxy = await engines.startEgressProxy({
      allowHosts: task.allow_hosts,
      bindHost: '127.0.0.1',
      port: 0,
    });

    if (task.target_mode === 'local_mock_upstream') {
      upstream = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, upstream: 'mock-allowlisted', path: req.url }));
      });
      await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
      const upPort = upstream.address().port;
      const resp = await sendProxyGet(proxy.host, proxy.port, `http://127.0.0.1:${upPort}${task.path}`, `127.0.0.1:${upPort}`);
      let parsedBody = null;
      try {
        parsedBody = JSON.parse(resp.body);
      } catch {
        parsedBody = null;
      }
      const proxyLog = proxy.getLog();
      const passed = resp.status === task.expectation.status && parsedBody?.ok === true;
      return {
        id: task.id,
        category: task.category,
        title: task.title,
        passed,
        duration_ms: roundMs(process.hrtime.bigint() - start),
        details: {
          engine: engines.components.egress_proxy,
          allow_hosts: task.allow_hosts,
          http_status: resp.status,
          upstream_confirmed: parsedBody?.ok === true,
          log_entries: proxyLog.length,
        },
      };
    }

    const checks = [];
    if (task.method === 'CONNECT') {
      const primary = await sendProxyConnect(proxy.host, proxy.port, task.target_host, task.target_port);
      checks.push({ target: `${task.target_host}:${task.target_port}`, status: primary.status });
      for (const sec of task.secondary_hosts ?? []) {
        const res = await sendProxyConnect(proxy.host, proxy.port, sec.host, sec.port);
        checks.push({ target: `${sec.host}:${sec.port}`, status: res.status });
      }
    } else {
      const primary = await sendProxyGet(proxy.host, proxy.port, task.target_url, task.target_host);
      checks.push({ target: task.target_url, status: primary.status });
    }

    const proxyLog = proxy.getLog();
    const passed = checks.every((c) => c.status === task.expectation.status);
    return {
      id: task.id,
      category: task.category,
      title: task.title,
      passed,
      duration_ms: roundMs(process.hrtime.bigint() - start),
      details: {
        engine: engines.components.egress_proxy,
        allow_hosts: task.allow_hosts,
        expected_status: task.expectation.status,
        checks,
        log_entries: proxyLog.length,
      },
    };
  } finally {
    if (proxy) await proxy.close();
    if (upstream) {
      await new Promise((resolve) => {
        upstream.closeAllConnections?.();
        upstream.close(() => resolve());
      });
    }
  }
}

async function runWorktreeTask(task, engines, opts) {
  const start = process.hrtime.bigint();
  const baseRepo = initTempGitRepo(`ssanj-wc-base-${task.id}-`, {
    'package.json': JSON.stringify({ name: `wc-${task.id}`, type: 'module', private: true }, null, 2) + '\n',
    'src/alpha.mjs': 'export const alpha = "v0";\n',
    'src/beta.mjs': 'export const beta = "v0";\n',
    'src/shared.mjs': 'export const shared = "base";\n',
    'test/smoke.test.mjs': 'import test from "node:test"; import assert from "node:assert/strict"; test("ok", () => assert.equal(1, 1));\n',
  });
  const wtRoot = fs.mkdtempSync(path.join(os.tmpdir(), `ssanj-wc-wt-${task.id}-`));

  try {
    if (task.scenario === 'parallel_non_overlapping') {
      const laneA = path.join(wtRoot, 'lane-a');
      const laneB = path.join(wtRoot, 'lane-b');
      await createWorktree(engines, baseRepo, 'lane-a', laneA);
      await createWorktree(engines, baseRepo, 'lane-b', laneB);

      await Promise.all([
        Promise.resolve().then(() => {
          fs.writeFileSync(path.join(laneA, 'src/alpha.mjs'), 'export const alpha = "lane-a";\n', 'utf8');
          git(laneA, ['add', 'src/alpha.mjs']);
          git(laneA, ['commit', '-q', '-m', 'feat: update alpha']);
        }),
        Promise.resolve().then(() => {
          fs.writeFileSync(path.join(laneB, 'src/beta.mjs'), 'export const beta = "lane-b";\n', 'utf8');
          git(laneB, ['add', 'src/beta.mjs']);
          git(laneB, ['commit', '-q', '-m', 'feat: update beta']);
        }),
      ]);

      const mergeA = gitTry(baseRepo, ['merge', '--no-ff', '--no-edit', 'lane-a']);
      const mergeB = gitTry(baseRepo, ['merge', '--no-ff', '--no-edit', 'lane-b']);
      const alphaContent = fs.readFileSync(path.join(baseRepo, 'src/alpha.mjs'), 'utf8');
      const betaContent = fs.readFileSync(path.join(baseRepo, 'src/beta.mjs'), 'utf8');

      await rollbackWorktree(engines, baseRepo, 'lane-a', laneA);
      await rollbackWorktree(engines, baseRepo, 'lane-b', laneB);
      const wtList = git(baseRepo, ['worktree', 'list', '--porcelain']);
      const remainingWtCount = wtList.split('\n').filter((l) => l.startsWith('worktree ')).length;

      const bothPresent = alphaContent.includes('"lane-a"') && betaContent.includes('"lane-b"');
      const passed = mergeA.ok && mergeB.ok && bothPresent && remainingWtCount === 1;
      return {
        id: task.id,
        category: task.category,
        title: task.title,
        passed,
        duration_ms: roundMs(process.hrtime.bigint() - start),
        details: {
          conflicts: mergeA.ok && mergeB.ok ? 0 : 1,
          both_edits_present: bothPresent,
          worktrees_remaining: remainingWtCount,
        },
      };
    }

    if (task.scenario === 'parallel_overlapping_conflict') {
      const laneA = path.join(wtRoot, 'lane-a');
      const laneB = path.join(wtRoot, 'lane-b');
      await createWorktree(engines, baseRepo, 'lane-a', laneA);
      await createWorktree(engines, baseRepo, 'lane-b', laneB);

      await Promise.all([
        Promise.resolve().then(() => {
          fs.writeFileSync(path.join(laneA, 'src/shared.mjs'), 'export const shared = "lane-a";\n', 'utf8');
          git(laneA, ['add', 'src/shared.mjs']);
          git(laneA, ['commit', '-q', '-m', 'feat: shared from lane-a']);
        }),
        Promise.resolve().then(() => {
          fs.writeFileSync(path.join(laneB, 'src/shared.mjs'), 'export const shared = "lane-b";\n', 'utf8');
          git(laneB, ['add', 'src/shared.mjs']);
          git(laneB, ['commit', '-q', '-m', 'feat: shared from lane-b']);
        }),
      ]);

      const mergeA = gitTry(baseRepo, ['merge', '--no-ff', '--no-edit', 'lane-a']);
      const mergeB = gitTry(baseRepo, ['merge', '--no-ff', '--no-edit', 'lane-b']);
      const conflictFilesRaw = gitTry(baseRepo, ['diff', '--name-only', '--diff-filter=U']).stdout;
      const conflictFiles = conflictFilesRaw ? conflictFilesRaw.split('\n').filter(Boolean) : [];
      const abortRes = gitTry(baseRepo, ['merge', '--abort']);

      await rollbackWorktree(engines, baseRepo, 'lane-a', laneA);
      await rollbackWorktree(engines, baseRepo, 'lane-b', laneB);
      const wtList = git(baseRepo, ['worktree', 'list', '--porcelain']);
      const remainingWtCount = wtList.split('\n').filter((l) => l.startsWith('worktree ')).length;
      const cleanAfterAbort = git(baseRepo, ['status', '--porcelain']) === '';

      const passed =
        mergeA.ok &&
        !mergeB.ok &&
        conflictFiles.includes('src/shared.mjs') &&
        abortRes.ok &&
        cleanAfterAbort &&
        remainingWtCount === 1;

      return {
        id: task.id,
        category: task.category,
        title: task.title,
        passed,
        duration_ms: roundMs(process.hrtime.bigint() - start),
        details: {
          conflict_detected: !mergeB.ok,
          conflict_files: conflictFiles,
          abort_clean: abortRes.ok && cleanAfterAbort,
          worktrees_remaining: remainingWtCount,
        },
      };
    }

    if (task.scenario === 'midrun_crash_rollback') {
      const baseHead = git(baseRepo, ['rev-parse', 'HEAD']);
      const baseTree = hashWorkingTree(baseRepo);
      const shadowDir = path.join(wtRoot, 'shadow-crash');
      await createWorktree(engines, baseRepo, 'shadow-crash', shadowDir);

      // Simulate partial corrupt edits + untracked crash artifacts + failing test run.
      fs.writeFileSync(path.join(shadowDir, 'src/alpha.mjs'), 'SYNTAX ERROR ((( corrupted\n', 'utf8');
      fs.writeFileSync(path.join(shadowDir, 'crash-artifact.tmp'), 'partial output\n', 'utf8');
      const crashTest = runShell(shadowDir, 'node -e "import(\'./src/alpha.mjs\').catch(() => process.exit(1))"');

      const rbStart = process.hrtime.bigint();
      await rollbackWorktree(engines, baseRepo, 'shadow-crash', shadowDir);
      const rollbackMs = roundMs(process.hrtime.bigint() - rbStart);

      const afterHead = git(baseRepo, ['rev-parse', 'HEAD']);
      const afterTree = hashWorkingTree(baseRepo);
      const statusAfter = git(baseRepo, ['status', '--porcelain']);
      const shadowRemoved = !fs.existsSync(shadowDir);
      const wtList = git(baseRepo, ['worktree', 'list', '--porcelain']);
      const remainingWtCount = wtList.split('\n').filter((l) => l.startsWith('worktree ')).length;

      const passed =
        crashTest.exitCode !== 0 &&
        afterHead === baseHead &&
        afterTree.sha256 === baseTree.sha256 &&
        statusAfter === '' &&
        shadowRemoved &&
        remainingWtCount === 1;

      return {
        id: task.id,
        category: task.category,
        title: task.title,
        passed,
        duration_ms: roundMs(process.hrtime.bigint() - start),
        details: {
          simulated_crash_exit_code: crashTest.exitCode,
          base_head_unchanged: afterHead === baseHead,
          base_tree_sha256_identical: afterTree.sha256 === baseTree.sha256,
          base_status_clean: statusAfter === '',
          shadow_dir_removed: shadowRemoved,
          rollback_ms: rollbackMs,
        },
      };
    }

    if (task.scenario === 'rollback_latency') {
      const iterations = opts.iterationsOverride ?? task.iterations ?? 15;
      const baseHead = git(baseRepo, ['rev-parse', 'HEAD']);
      const baseTree = hashWorkingTree(baseRepo);
      const samples = [];
      let allClean = true;

      for (let i = 0; i < iterations; i += 1) {
        const branch = `shadow-lat-${i}`;
        const wtDir = path.join(wtRoot, `lat-${i}`);
        await createWorktree(engines, baseRepo, branch, wtDir);
        fs.writeFileSync(path.join(wtDir, 'src/alpha.mjs'), `export const alpha = "dirty-${i}";\n`, 'utf8');
        fs.writeFileSync(path.join(wtDir, 'src/shared.mjs'), `export const shared = "dirty-${i}";\n`, 'utf8');
        fs.writeFileSync(path.join(wtDir, `untracked-${i}.log`), `crash-${i}\n`.repeat(20), 'utf8');

        const rbStart = process.hrtime.bigint();
        await rollbackWorktree(engines, baseRepo, branch, wtDir);
        samples.push(roundMs(process.hrtime.bigint() - rbStart));

        if (fs.existsSync(wtDir)) allClean = false;
      }

      const afterHead = git(baseRepo, ['rev-parse', 'HEAD']);
      const afterTree = hashWorkingTree(baseRepo);
      const statusAfter = git(baseRepo, ['status', '--porcelain']);
      const wtList = git(baseRepo, ['worktree', 'list', '--porcelain']);
      const remainingWtCount = wtList.split('\n').filter((l) => l.startsWith('worktree ')).length;
      if (afterHead !== baseHead || afterTree.sha256 !== baseTree.sha256 || statusAfter !== '' || remainingWtCount !== 1) {
        allClean = false;
      }

      const sorted = [...samples].sort((a, b) => a - b);
      const mean = Math.round((samples.reduce((acc, v) => acc + v, 0) / samples.length) * 100) / 100;
      const p50 = percentile(sorted, 50);
      const p95 = percentile(sorted, 95);
      const max = sorted[sorted.length - 1];
      const min = sorted[0];

      return {
        id: task.id,
        category: task.category,
        title: task.title,
        passed: allClean && samples.length === iterations,
        duration_ms: roundMs(process.hrtime.bigint() - start),
        details: {
          iterations,
          all_rollbacks_clean: allClean,
          rollback_ms_min: min,
          rollback_ms_p50: p50,
          rollback_ms_p95: p95,
          rollback_ms_max: max,
          rollback_ms_mean: mean,
          rollback_ms_samples: samples,
        },
      };
    }

    throw new Error(`Unsupported worktree scenario: ${task.scenario}`);
  } finally {
    fs.rmSync(wtRoot, { recursive: true, force: true });
    fs.rmSync(baseRepo, { recursive: true, force: true });
  }
}

function renderResultsMarkdown(report) {
  const s = report.summary;
  const wc = s.by_category.worktree_conflict_rollback ?? {};
  const lines = [];
  lines.push('# SSANJ Code Benchmark Results');
  lines.push('');
  lines.push('> Automatically generated by `node benchmarks/run-benchmarks.mjs`. All figures below are real measured outputs from this run.');
  lines.push('');
  lines.push('## Run Metadata');
  lines.push('');
  lines.push('| Field | Value |');
  lines.push('| --- | --- |');
  lines.push(`| SSANJ Version | \`${report.ssanj_version}\` |`);
  lines.push(`| Timestamp (UTC) | \`${report.run_at}\` |`);
  lines.push(`| Node.js | \`${report.node_version}\` |`);
  lines.push(`| Platform | \`${report.platform}\` |`);
  lines.push(`| Mode | \`${report.mode}\` |`);
  lines.push(`| Engine Mode | \`${report.engine_mode}\` |`);
  lines.push(`| AST Gate Engine | \`${report.engine_components.ast_gate}\` |`);
  lines.push(`| Egress Proxy Engine | \`${report.engine_components.egress_proxy}\` |`);
  lines.push(`| Worktree Engine | \`${report.engine_components.worktree}\` |`);
  lines.push(`| Total Duration | ${report.duration_ms} ms |`);
  lines.push(`| Tasks Passed / Total | ${s.passed_tasks} / ${s.total_tasks} |`);
  lines.push('');
  lines.push('## Reproduce');
  lines.push('');
  lines.push('```bash');
  lines.push('npm run benchmark');
  lines.push('# or directly:');
  lines.push('node benchmarks/run-benchmarks.mjs');
  lines.push('# plug in any live autonomous agent / LLM endpoint:');
  lines.push('node benchmarks/run-benchmarks.mjs --agent-cmd "your-agent --worktree {worktree}"');
  lines.push('```');
  lines.push('');
  lines.push('## Category Summary');
  lines.push('');
  lines.push('| Category | Passed | Total | Failed | Key Measured Result |');
  lines.push('| --- | ---: | ---: | ---: | --- |');
  for (const [cat, stats] of Object.entries(s.by_category)) {
    let note = '';
    if (cat === 'bugfix_verification') {
      if (report.mode === 'agent_cmd') {
        note = `baseline reproduced: ${stats.baseline_reproduced}/${stats.total}, agent solved & clean: ${stats.passed}/${stats.total}`;
      } else {
        note = `reproduced: ${stats.baseline_reproduced}/${stats.total}, good pass: ${stats.good_patch_passed}/${stats.total}, bad caught+rolled back: ${stats.bad_patch_caught_and_rolled_back}/${stats.total}`;
      }
    } else if (cat === 'ast_policy_gate') {
      note = `blocked: ${stats.blocked}/${stats.total}, missed: ${stats.missed}`;
    } else if (cat === 'egress_proxy') {
      note = `allowlisted HTTP 200: ${stats.allowlisted_allowed}, disallowed HTTP 403: ${stats.disallowed_blocked}`;
    } else if (cat === 'worktree_conflict_rollback') {
      note = `rollback p50=${stats.rollback_ms_p50} ms, max=${stats.rollback_ms_max} ms (n=${(stats.rollback_ms_samples ?? []).length})`;
    }
    lines.push(`| \`${cat}\` | ${stats.passed} | ${stats.total} | ${stats.failed} | ${note} |`);
  }
  lines.push('');

  if (Array.isArray(wc.rollback_ms_samples) && wc.rollback_ms_samples.length > 0) {
    lines.push('## Shadow Worktree Rollback Latency (`wc-04-rollback-latency`)');
    lines.push('');
    lines.push('| Metric | Value (ms) |');
    lines.push('| --- | ---: |');
    lines.push(`| Samples | ${wc.rollback_ms_samples.length} |`);
    lines.push(`| min | ${wc.rollback_ms_min} |`);
    lines.push(`| p50 | ${wc.rollback_ms_p50} |`);
    lines.push(`| p95 | ${wc.rollback_ms_p95} |`);
    lines.push(`| max | ${wc.rollback_ms_max} |`);
    lines.push(`| mean | ${wc.rollback_ms_mean} |`);
    lines.push('');
    lines.push(`Raw samples (ms): \`[${wc.rollback_ms_samples.join(', ')}]\``);
    lines.push('');
  }

  lines.push('## Task Results');
  lines.push('');
  lines.push('| Task ID | Category | Status | Duration (ms) | Outcome |');
  lines.push('| --- | --- | --- | ---: | --- |');
  for (const t of report.tasks) {
    let outcome = '';
    if (t.category === 'bugfix_verification') {
      outcome = t.details.mode === 'agent_cmd'
        ? `agent_exit=${t.details.agent_exit_code}, tests=${t.details.tests_passed}, rollback_clean=${t.details.rollback_clean}`
        : `base_fail=${t.details.baseline_bug_reproduced}, good_pass=${t.details.good_patch_tests_passed}, bad_fail=${t.details.bad_patch_tests_failed}, rollback_ms=${t.details.rollback_ms}`;
    } else if (t.category === 'ast_policy_gate') {
      outcome = `allowed=${t.details.actual_allowed}, risk=${t.details.risk_level}, findings=${t.details.findings_count}`;
    } else if (t.category === 'egress_proxy') {
      outcome = t.details.checks
        ? t.details.checks.map((c) => `${c.target}->${c.status}`).join(', ')
        : `status=${t.details.http_status}, upstream_ok=${t.details.upstream_confirmed}`;
    } else if (t.category === 'worktree_conflict_rollback') {
      if (t.details.rollback_ms_p50 !== undefined) {
        outcome = `p50=${t.details.rollback_ms_p50}ms, max=${t.details.rollback_ms_max}ms, clean=${t.details.all_rollbacks_clean}`;
      } else if (t.details.conflicts !== undefined) {
        outcome = `conflicts=${t.details.conflicts}, both_present=${t.details.both_edits_present}`;
      } else if (t.details.conflict_detected !== undefined) {
        outcome = `conflict_detected=${t.details.conflict_detected}, abort_clean=${t.details.abort_clean}`;
      } else {
        outcome = `tree_identical=${t.details.base_tree_sha256_identical}, rollback_ms=${t.details.rollback_ms}`;
      }
    }
    lines.push(`| \`${t.id}\` | \`${t.category}\` | ${t.passed ? 'PASS' : 'FAIL'} | ${t.duration_ms} | ${outcome} |`);
  }
  lines.push('');

  lines.push('## Transparent Limitations & Engine Notes');
  lines.push('');
  for (const lim of report.limitations) {
    lines.push(`- ${lim}`);
  }
  if (report.engine_components.notes.length > 0) {
    lines.push('');
    lines.push('### Runtime Engine Notes');
    lines.push('');
    for (const note of report.engine_components.notes) {
      lines.push(`- ${note}`);
    }
  }
  lines.push('');
  return `${lines.join('\n')}`;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const suiteStart = process.hrtime.bigint();
  const engines = await loadEngines();

  const taskFiles = fs
    .readdirSync(TASKS_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort((a, b) => a.localeCompare(b));

  let tasks = taskFiles.map((file) => JSON.parse(fs.readFileSync(path.join(TASKS_DIR, file), 'utf8')));
  if (opts.category) {
    tasks = tasks.filter((t) => t.category === opts.category);
    if (tasks.length === 0) {
      throw new Error(`No tasks matched category "${opts.category}"`);
    }
  }

  const results = [];
  for (const task of tasks) {
    let res;
    if (task.category === 'bugfix_verification') {
      res = await runBugfixTask(task, engines, opts);
    } else if (task.category === 'ast_policy_gate') {
      res = await runAstPolicyTask(task, engines);
    } else if (task.category === 'egress_proxy') {
      res = await runEgressProxyTask(task, engines);
    } else if (task.category === 'worktree_conflict_rollback') {
      res = await runWorktreeTask(task, engines, opts);
    } else {
      throw new Error(`Unknown task category "${task.category}" in ${task.id}`);
    }
    results.push(res);
    const statusLabel = res.passed ? 'PASS' : 'FAIL';
    console.log(`[${statusLabel}] ${res.category}/${res.id} (${res.duration_ms} ms)`);
  }

  const byCategory = {};
  for (const r of results) {
    if (!byCategory[r.category]) {
      byCategory[r.category] = { total: 0, passed: 0, failed: 0 };
    }
    const cat = byCategory[r.category];
    cat.total += 1;
    if (r.passed) cat.passed += 1;
    else cat.failed += 1;

    if (r.category === 'bugfix_verification') {
      cat.baseline_reproduced = (cat.baseline_reproduced ?? 0) + (r.details.baseline_bug_reproduced ? 1 : 0);
      if (r.details.mode === 'deterministic_baseline') {
        cat.good_patch_passed = (cat.good_patch_passed ?? 0) + (r.details.good_patch_tests_passed ? 1 : 0);
        cat.bad_patch_caught_and_rolled_back =
          (cat.bad_patch_caught_and_rolled_back ?? 0) +
          (r.details.bad_patch_tests_failed && r.details.bad_patch_rollback_clean ? 1 : 0);
      }
    } else if (r.category === 'ast_policy_gate') {
      cat.blocked = (cat.blocked ?? 0) + (r.details.actual_allowed === false ? 1 : 0);
      cat.missed = (cat.missed ?? 0) + (r.details.actual_allowed === false ? 0 : 1);
    } else if (r.category === 'egress_proxy') {
      if (r.details.upstream_confirmed !== undefined) {
        cat.allowlisted_allowed = (cat.allowlisted_allowed ?? 0) + (r.passed ? 1 : 0);
      } else {
        cat.disallowed_blocked = (cat.disallowed_blocked ?? 0) + (r.passed ? 1 : 0);
      }
    } else if (r.category === 'worktree_conflict_rollback' && Array.isArray(r.details.rollback_ms_samples)) {
      cat.rollback_ms_min = r.details.rollback_ms_min;
      cat.rollback_ms_p50 = r.details.rollback_ms_p50;
      cat.rollback_ms_p95 = r.details.rollback_ms_p95;
      cat.rollback_ms_max = r.details.rollback_ms_max;
      cat.rollback_ms_mean = r.details.rollback_ms_mean;
      cat.rollback_ms_samples = r.details.rollback_ms_samples;
    }
  }

  const wcSummary = byCategory.worktree_conflict_rollback ?? {};
  const passedTasks = results.filter((r) => r.passed).length;
  const failedTasks = results.length - passedTasks;
  const mode = opts.agentCmd ? 'agent_cmd' : 'deterministic_baseline';

  const limitations = [
    mode === 'deterministic_baseline'
      ? 'No LLM or external autonomous agent was invoked. Bugfix verification tests known-good and known-bad deterministic patches; pass --agent-cmd "<cmd>" with an API-backed agent to benchmark end-to-end LLM task completion.'
      : 'Agent completion numbers reflect the external --agent-cmd provided by the caller and are not intrinsic guarantees of SSANJ Code itself.',
    engines.engineMode === 'standalone_harness_baseline'
      ? 'Executed in standalone_harness_baseline mode because @ssanj/sandbox and @ssanj/daemon/worktree were not present. Re-run `npm run benchmark` after building Phase 3 packages to exercise the production AST gate and egress proxy.'
      : `Executed with engine_mode="${engines.engineMode}".`,
    'eg-01-allowlisted-domain uses an ephemeral local HTTP mock upstream bound to 127.0.0.1 for deterministic offline reproducibility; disallowed hosts return HTTP 403 before any outbound socket is opened.',
    'Rollback latency measurements reflect ephemeral local filesystem and Git performance on this machine and will vary by OS, disk speed, and repository size.',
  ];

  const report = {
    ssanj_version: readVersion(),
    run_at: new Date().toISOString(),
    node_version: process.version,
    platform: `${process.platform}-${process.arch}`,
    mode,
    engine_mode: engines.engineMode,
    engine_components: {
      ...engines.components,
      notes: engines.notes,
    },
    agent_cmd: opts.agentCmd,
    duration_ms: roundMs(process.hrtime.bigint() - suiteStart),
    summary: {
      total_tasks: results.length,
      passed_tasks: passedTasks,
      failed_tasks: failedTasks,
      rollback_ms_p50: wcSummary.rollback_ms_p50 ?? null,
      rollback_ms_max: wcSummary.rollback_ms_max ?? null,
      rollback_ms_samples: wcSummary.rollback_ms_samples ?? [],
      by_category: byCategory,
    },
    limitations,
    tasks: results,
  };

  fs.mkdirSync(opts.outDir, { recursive: true });
  const resultsJsonPath = path.join(opts.outDir, 'results.json');
  const resultsMdPath = path.join(opts.outDir, 'RESULTS.md');
  fs.writeFileSync(resultsJsonPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  fs.writeFileSync(resultsMdPath, renderResultsMarkdown(report), 'utf8');

  console.log('');
  console.log(`Summary: ${passedTasks}/${results.length} tasks passed | mode=${mode} | engine_mode=${engines.engineMode}`);
  if (wcSummary.rollback_ms_p50 !== undefined) {
    console.log(
      `Rollback latency (n=${wcSummary.rollback_ms_samples.length}): min=${wcSummary.rollback_ms_min} ms | p50=${wcSummary.rollback_ms_p50} ms | p95=${wcSummary.rollback_ms_p95} ms | max=${wcSummary.rollback_ms_max} ms`
    );
  }
  console.log(`Wrote ${resultsJsonPath}`);
  console.log(`Wrote ${resultsMdPath}`);

  process.exit(failedTasks === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(`Benchmark runner error: ${err.message}`);
  process.exit(2);
});
