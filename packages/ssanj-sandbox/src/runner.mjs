import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { inspectAstPolicy } from './ast-gate.mjs';
import { startEgressProxy } from './egress-proxy.mjs';
import { buildBwrapArgs, buildEnvPrefixArgs, buildSafeEnv, buildUnshareArgs } from './linux.mjs';
import { buildSeatbeltArgs, generateSeatbeltProfile } from './macos.mjs';
import { findExecutable, probeLinuxDetails, probeSandboxCapabilities } from './probe.mjs';

const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;

// Inline zero-dependency TCP-to-AF_UNIX relay executed INSIDE the isolated network namespace.
// It binds 127.0.0.1:0, forwards bytes over the bind-mounted AF_UNIX socket to the parent's
// allowlist egress proxy, sets HTTP_PROXY/HTTPS_PROXY/ALL_PROXY to itself, and spawns the child.
const NETNS_PROXY_RELAY_SCRIPT = `
'use strict';
const net = require('node:net');
const { spawn } = require('node:child_process');
const sockPath = process.argv[1];
const cmd = process.argv[2];
const args = process.argv.slice(3);

const server = net.createServer((client) => {
  const upstream = net.connect(sockPath);
  client.pipe(upstream);
  upstream.pipe(client);
  client.on('error', () => upstream.destroy());
  upstream.on('error', () => client.destroy());
});

server.on('error', (err) => {
  process.stderr.write('ssanj-relay error: ' + err.message + '\\n');
  process.exit(126);
});

server.listen(0, '127.0.0.1', () => {
  const port = server.address().port;
  const proxyUrl = 'http://127.0.0.1:' + port;
  const env = Object.assign({}, process.env, {
    HTTP_PROXY: proxyUrl,
    HTTPS_PROXY: proxyUrl,
    http_proxy: proxyUrl,
    https_proxy: proxyUrl,
    ALL_PROXY: proxyUrl,
    all_proxy: proxyUrl,
    NO_PROXY: '',
    no_proxy: '',
  });
  const child = spawn(cmd, args, { env, stdio: 'inherit' });
  const forwardSignal = (sig) => {
    try { child.kill(sig); } catch {}
  };
  process.on('SIGTERM', () => forwardSignal('SIGTERM'));
  process.on('SIGINT', () => forwardSignal('SIGINT'));
  child.on('error', (err) => {
    process.stderr.write(err.message + '\\n');
    server.close(() => process.exit(127));
  });
  child.on('exit', (code, signal) => {
    server.close(() => {
      if (signal) process.exit(128);
      process.exit(code == null ? 1 : code);
    });
  });
});
`;

/**
 * Starts a host-side AF_UNIX socket server forwarding raw bytes to the TCP egress proxy.
 * Allows processes inside a `-n` isolated network namespace to reach ONLY the strict proxy.
 */
async function startUnixProxyBridge({ socketPath, targetHost, targetPort }) {
  const sockets = new Set();
  const server = net.createServer((client) => {
    sockets.add(client);
    client.on('close', () => sockets.delete(client));
    const upstream = net.connect(targetPort, targetHost);
    sockets.add(upstream);
    upstream.on('close', () => sockets.delete(upstream));
    client.pipe(upstream);
    upstream.pipe(client);
    client.on('error', () => upstream.destroy());
    upstream.on('error', () => client.destroy());
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });
  try {
    fs.chmodSync(socketPath, 0o600);
  } catch {
    // Best-effort chmod.
  }

  return {
    async close() {
      for (const s of sockets) {
        try {
          s.destroy();
        } catch {
          // Ignore.
        }
      }
      sockets.clear();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * Inspects both the joined command line and any inline `-c` / `-e` script arguments
 * so quoting boundaries do not hide malicious payloads from the AST gate.
 */
function inspectCommandInvocation(command, args = []) {
  const joined = [command, ...args].join(' ');
  const combined = inspectAstPolicy({ command: joined });
  if (!combined.allowed) return combined;

  const base = path.basename(command);
  const isShell = ['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash'].includes(base);
  const isNode = ['node', 'nodejs'].includes(base);

  if (isShell) {
    const cIdx = args.findIndex((a) => a === '-c' || a === '-lc' || a === '-ec');
    if (cIdx >= 0 && args[cIdx + 1]) {
      const inner = inspectAstPolicy({ command: args[cIdx + 1] });
      if (!inner.allowed) return inner;
    }
  } else if (isNode) {
    const eIdx = args.findIndex((a) => a === '-e' || a === '--eval' || a === '-p' || a === '--print');
    if (eIdx >= 0 && args[eIdx + 1]) {
      const inner = inspectAstPolicy({ code: args[eIdx + 1] });
      if (!inner.allowed) return inner;
    }
  }

  return combined;
}

/**
 * Runs a command inside the strongest honest sandbox available on this host.
 * Always strips host environment variables (`env -i` semantics) and routes HTTP(S)
 * proxy env vars through an ephemeral local allowlist proxy on `127.0.0.1`.
 */
export async function runSandboxedCommand({
  worktreePath,
  command,
  args = [],
  allowHosts = [],
  timeoutMs = 15000,
  envAllow = {},
  requireStrict = false,
  blockByAstGate = true,
  secretHeaders = {},
} = {}) {
  const startTime = Date.now();
  const caps = probeSandboxCapabilities();

  if (requireStrict && caps.mode !== 'strict') {
    return {
      exitCode: 126,
      stdout: '',
      stderr: `Strict sandbox mode required, but host mode is "${caps.mode}": ${caps.notes.join(' ')}`,
      mode: caps.mode,
      backend: 'rejected-non-strict',
      envStripped: true,
      egressLog: [],
      durationMs: Date.now() - startTime,
      timedOut: false,
    };
  }

  if (blockByAstGate !== false) {
    const verdict = inspectCommandInvocation(command, args);
    if (!verdict.allowed) {
      const summary = verdict.findings.map((f) => `[${f.severity}:${f.ruleId}] ${f.message}`).join('; ');
      return {
        exitCode: 126,
        stdout: '',
        stderr: `Blocked by AST/shell policy gate (${verdict.engine}, risk=${verdict.riskLevel}): ${summary}`,
        mode: caps.mode,
        backend: 'ast-gate',
        envStripped: true,
        egressLog: [],
        durationMs: Date.now() - startTime,
        timedOut: false,
      };
    }
  }

  let resolvedWorktree;
  try {
    resolvedWorktree = fs.realpathSync(path.resolve(worktreePath || process.cwd()));
  } catch (err) {
    return {
      exitCode: 126,
      stdout: '',
      stderr: `Invalid worktreePath "${worktreePath}": ${err.message}`,
      mode: caps.mode,
      backend: 'invalid-worktree',
      envStripped: true,
      egressLog: [],
      durationMs: Date.now() - startTime,
      timedOut: false,
    };
  }

  const sandboxBase = fs.mkdtempSync(path.join(os.tmpdir(), 'ssanj-sbx-'));
  const homeDir = path.join(sandboxBase, 'home');
  const tmpDir = path.join(sandboxBase, 'tmp');
  const sandboxRoot = path.join(sandboxBase, 'root');
  const sockDir = path.join(sandboxBase, 'sock');

  for (const dir of [homeDir, tmpDir, sandboxRoot, sockDir]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  try {
    fs.chmodSync(sandboxBase, 0o700);
  } catch {
    // Best-effort chmod.
  }

  const proxy = await startEgressProxy({
    allowHosts,
    bindHost: '127.0.0.1',
    port: 0,
    secretHeaders,
  });

  let bridge = null;
  const nodeBinDir = path.dirname(process.execPath);
  const baseSafeEnv = buildSafeEnv({
    homeDir,
    tmpDir,
    proxyUrl: proxy.url,
    envAllow,
    extraPathDirs: [nodeBinDir],
  });

  try {
    let execBin;
    let execArgs;
    let mode = caps.mode;
    let backend = 'env-i+egress-proxy';
    let spawnEnv = baseSafeEnv;

    if (process.platform === 'linux' && caps.mode === 'strict') {
      const details = probeLinuxDetails();
      const socketPath = path.join(sockDir, 'proxy.sock');
      const useNetnsRelay = details.bwrapUsable || details.fullNamespacesAllowed;

      if (useNetnsRelay) {
        bridge = await startUnixProxyBridge({
          socketPath,
          targetHost: proxy.host,
          targetPort: proxy.port,
        });
      }

      const wrappedCmd = useNetnsRelay ? process.execPath : command;
      const wrappedArgs = useNetnsRelay
        ? ['-e', NETNS_PROXY_RELAY_SCRIPT, socketPath, command, ...args]
        : args;

      if (details.bwrapUsable && details.bwrapPath) {
        mode = 'strict';
        backend = 'bwrap';
        execBin = details.bwrapPath;
        execArgs = buildBwrapArgs({
          worktreePath: resolvedWorktree,
          homeDir,
          tmpDir,
          proxySocketDir: useNetnsRelay ? sockDir : '',
          command: wrappedCmd,
          args: wrappedArgs,
          safeEnv: baseSafeEnv,
          isolateNet: useNetnsRelay,
        });
      } else if (details.unsharePath && details.fullNamespacesAllowed) {
        mode = 'strict';
        backend = 'unshare-user-mnt-pid-net';
        execBin = details.unsharePath;
        execArgs = buildUnshareArgs({
          worktreePath: resolvedWorktree,
          sandboxRoot,
          homeDir,
          tmpDir,
          proxySocketDir: useNetnsRelay ? sockDir : '',
          command: wrappedCmd,
          args: wrappedArgs,
          isolateNet: useNetnsRelay,
        });
      } else {
        mode = 'degraded';
        backend = 'env-i+egress-proxy';
        const envBin = findExecutable('env') || '/usr/bin/env';
        execBin = envBin;
        execArgs = [...buildEnvPrefixArgs(baseSafeEnv), command, ...args];
      }
    } else if (process.platform === 'darwin' && caps.mode === 'strict' && caps.seatbeltAvailable) {
      const seatbeltPath = findExecutable('sandbox-exec');
      if (seatbeltPath) {
        mode = 'strict';
        backend = 'seatbelt';
        const profilePath = path.join(sandboxBase, 'profile.sb');
        const profile = generateSeatbeltProfile({
          worktreePath: resolvedWorktree,
          allowHosts,
          proxyHost: proxy.host,
          proxyPort: proxy.port,
          tempDir: sandboxBase,
        });
        fs.writeFileSync(profilePath, profile, { encoding: 'utf8', mode: 0o600 });
        const envBin = findExecutable('env') || '/usr/bin/env';
        execBin = seatbeltPath;
        execArgs = buildSeatbeltArgs({
          profilePath,
          command: envBin,
          args: [...buildEnvPrefixArgs(baseSafeEnv), command, ...args],
        });
      } else {
        mode = 'degraded';
        backend = 'env-i+egress-proxy';
        execBin = findExecutable('env') || '/usr/bin/env';
        execArgs = [...buildEnvPrefixArgs(baseSafeEnv), command, ...args];
      }
    } else {
      mode = 'degraded';
      backend = 'env-i+egress-proxy';
      if (process.platform === 'win32') {
        execBin = command;
        execArgs = args;
      } else {
        execBin = findExecutable('env') || '/usr/bin/env';
        execArgs = [...buildEnvPrefixArgs(baseSafeEnv), command, ...args];
      }
    }

    const result = await new Promise((resolve) => {
      let stdout = '';
      let stderr = '';
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let timedOut = false;
      let settled = false;

      const child = spawn(execBin, execArgs, {
        cwd: resolvedWorktree,
        env: spawnEnv,
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: process.platform !== 'win32',
      });

      const timer = setTimeout(() => {
        timedOut = true;
        try {
          if (process.platform !== 'win32' && child.pid) {
            process.kill(-child.pid, 'SIGKILL');
          } else {
            child.kill('SIGKILL');
          }
        } catch {
          try {
            child.kill('SIGKILL');
          } catch {
            // Already exited.
          }
        }
      }, timeoutMs);

      child.stdout.on('data', (chunk) => {
        if (stdoutBytes >= MAX_OUTPUT_BYTES) return;
        const slice = chunk.subarray(0, MAX_OUTPUT_BYTES - stdoutBytes);
        stdoutBytes += slice.length;
        stdout += slice.toString('utf8');
      });

      child.stderr.on('data', (chunk) => {
        if (stderrBytes >= MAX_OUTPUT_BYTES) return;
        const slice = chunk.subarray(0, MAX_OUTPUT_BYTES - stderrBytes);
        stderrBytes += slice.length;
        stderr += slice.toString('utf8');
      });

      const finish = (exitCode) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({ exitCode, stdout, stderr, timedOut });
      };

      child.on('error', (err) => {
        stderr += `${err.message}\n`;
        finish(127);
      });

      child.on('close', (code, signal) => {
        if (timedOut) {
          finish(124);
          return;
        }
        if (signal) {
          finish(128);
          return;
        }
        finish(code == null ? 1 : code);
      });
    });

    return {
      exitCode: result.exitCode,
      stdout: result.stdout,
      stderr: result.stderr,
      mode,
      backend,
      envStripped: true,
      egressLog: proxy.getLog(),
      durationMs: Date.now() - startTime,
      timedOut: result.timedOut,
    };
  } finally {
    if (bridge) {
      await bridge.close().catch(() => {});
    }
    await proxy.close().catch(() => {});
    try {
      fs.rmSync(sandboxBase, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup.
    }
  }
}
