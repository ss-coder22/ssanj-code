#!/usr/bin/env node
// Copyright (c) 2026 SSANJ.AI. All Rights Reserved.
// SSANJ Code v3.5.0 — Unified CLI Dispatcher

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const VERSION = '3.5.0';
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..', '..');

// Prefer bundled cli/ (when installed via npm) and fall back to monorepo cli/.
const CLI_DIR = fs.existsSync(path.join(PKG_ROOT, 'cli', 'ssanj-tui.mjs'))
  ? path.join(PKG_ROOT, 'cli')
  : path.join(REPO_ROOT, 'cli');

const STUDIO_PATH = path.join(REPO_ROOT, 'apps', 'marketing', 'public', 'ssanj.mjs');
const TUI_PATH = path.join(CLI_DIR, 'ssanj-tui.mjs');
const DAEMON_PATH = path.join(CLI_DIR, 'ssanj-daemon.mjs');
const BENCH_PATH = path.join(CLI_DIR, 'stressBenchmark.mjs');
const EVAL_PATH = path.join(CLI_DIR, 'evalHarness.mjs');
const DOTS_DAEMON_PATH = path.join(CLI_DIR, 'dotDaemon.mjs');
const LOCAL_SERVER_PATH = path.join(CLI_DIR, 'localServer.mjs');
const WORKFLOW_ENGINE_PATH = path.join(CLI_DIR, 'codingWorkflowEngine.mjs');

const WRAP_MOD_PATH = path.join(PKG_ROOT, 'src', 'wrap.mjs');
const KILL_MOD_PATH = path.join(PKG_ROOT, 'src', 'kill.mjs');
const SANDBOX_MOD_PATH = path.join(PKG_ROOT, '..', 'ssanj-sandbox', 'src', 'index.mjs');
const DAEMON_MOD_PATH = path.join(PKG_ROOT, '..', 'ssanj-daemon', 'src', 'index.mjs');
const MIGRATE_MOD_PATH = path.join(PKG_ROOT, '..', 'ssanj-migrate', 'src', 'index.mjs');
const VERIFY_BIN_PATH = path.join(PKG_ROOT, '..', 'ssanj-verify', 'bin', 'ssanj-verify.mjs');

const TRACK_A_SCRIPTABLE = new Set([
  'doctor',
  'init',
  'run',
  'sessions',
  'export',
  'resume',
  'models',
  'providers',
  'plugins',
  'stats',
  'install',
  'update',
  'uninstall',
]);

function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (!token.startsWith('--')) {
      positionals.push(token);
      continue;
    }
    const eq = token.indexOf('=');
    if (eq !== -1) {
      flags[token.slice(2, eq)] = token.slice(eq + 1);
      continue;
    }
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('--')) {
      flags[key] = next;
      i += 1;
    } else {
      flags[key] = true;
    }
  }
  return { positionals, flags };
}

function parseAllowHosts(value) {
  if (value === undefined || value === true || value === '') return [];
  return String(value)
    .split(',')
    .map((h) => h.trim())
    .filter(Boolean);
}

function printHelp() {
  process.stdout.write(
    [
      `SSANJ Code v${VERSION} — Verifiable, Egress-Safe AI Coding Runtime`,
      '',
      'Runtime & Containment Commands:',
      '  ssanj wrap [flags] -- <cmd> [args...]   Wrap any agent/command in shadow worktree + sandbox + signed bundle',
      '  ssanj kill <run-id> | --all             Kill process tree, revoke ephemeral token, sign kill event',
      '  ssanj ps [--active] [--json]            List SSANJ wrapped runs and live status',
      '  ssanj serve [--repo <p>] [--host 127.0.0.1] [--port 4317] [--allow-hosts a,b]',
      '  ssanj attach [--url http://127.0.0.1:4317] [--session <id>]',
      '  ssanj init --from-opencode [--dir <cwd>] [--out <path>] [--dry-run] [--json]',
      '  ssanj ci verify [--repo <p>] [--diff-file <p>] [--allow-hosts a,b] [--test-cmd <cmd>] [--out-dir <dir>]',
      '  ssanj verify --audit <path> --pubkey <path> [--diff <path>] [--json]',
      '  ssanj sandbox probe',
      '  ssanj ollama detect [--url http://127.0.0.1:11434]',
      '',
      'Interactive Studio, REPL & Track A Commands:',
      '  ssanj                                   Launch SSANJ Studio (or lean 6-Plane REPL)',
      '  ssanj --code                            Launch lightweight inline 6-Plane REPL',
      '  ssanj -p "<prompt>"                     Headless one-shot print / CI mode',
      '  ssanj --demo-run                        Run live Shadow Worktree + AST/LSP + Proof Bundle demo',
      '  ssanj --doctor                          Run zero-config repository & audit diagnostics',
      '  ssanj --dots | --dots-daemon            Proactive background agents ("SSANJ Dots")',
      '  ssanj --companion                       Desktop Companion selector',
      '  ssanj --benchmark                       Systems stress benchmark',
      '  ssanj --eval                            Automated eval harness',
      '  ssanj daemon | --daemon [flags]         Start hardened localhost ACP/CDP Daemon',
      '  ssanj local | --local [flags]           Start local GGUF runtime & OpenAI /v1 bridge',
      '  ssanj --version | -v                    Print version',
      '',
    ].join('\n'),
  );
}

async function cmdInitFromOpenCode(rest) {
  const { flags } = parseFlags(rest);
  const { migrateFromOpenCode, detectOllama } = await import(pathToFileURL(MIGRATE_MOD_PATH).href);
  const cwd = path.resolve(typeof flags.dir === 'string' ? flags.dir : process.cwd());
  const dryRun = Boolean(flags['dry-run']);
  const outPath = typeof flags.out === 'string' ? path.resolve(flags.out) : undefined;
  const result = migrateFromOpenCode({ cwd, write: !dryRun, outPath });
  const ollama = await detectOllama();
  const payload = { ...result, dryRun, ollama };

  if (flags.json) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else {
    process.stdout.write(
      `SSANJ Code v${VERSION} — OpenCode migration ${dryRun ? '(dry-run)' : 'complete'}\n`,
    );
    process.stdout.write(`  Policy:       ${result.policyPath}\n`);
    process.stdout.write(
      `  Instructions: ${result.summary.agentsMdCount} AGENTS.md, ${result.summary.skillMdCount} SKILL.md\n`,
    );
    process.stdout.write(`  MCP servers:  ${result.summary.mcpServerCount}\n`);
    process.stdout.write(`  Egress hosts: ${result.summary.egressHostCount ?? 0}\n`);
    process.stdout.write(
      `  Ollama:       ${ollama.available ? `detected (${ollama.models.length} model(s))` : 'not running'}\n`,
    );
    for (const warning of result.warnings) {
      const msg = typeof warning === 'string' ? warning : warning.message || JSON.stringify(warning);
      process.stdout.write(`  [warn] ${msg}\n`);
    }
  }
  return 0;
}

async function cmdServe(rest) {
  const { flags } = parseFlags(rest);
  const { createDaemonServer } = await import(pathToFileURL(DAEMON_MOD_PATH).href);
  const repoRoot = path.resolve(typeof flags.repo === 'string' ? flags.repo : process.cwd());
  const host = typeof flags.host === 'string' ? flags.host : '127.0.0.1';
  const port = flags.port !== undefined ? Number(flags.port) : 4317;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    process.stderr.write(`Error: invalid --port value: ${flags.port}\n`);
    return 2;
  }
  const allowHosts = parseAllowHosts(flags['allow-hosts']);
  const daemon = await createDaemonServer({ repoRoot, host, port, allowHosts });
  process.stdout.write(
    `${JSON.stringify({ status: 'listening', version: VERSION, url: daemon.url, repoRoot })}\n`,
  );
  await new Promise((resolve) => {
    const shutdown = async () => {
      await daemon.close();
      resolve();
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

async function cmdAttach(rest) {
  const { flags } = parseFlags(rest);
  const baseUrl = String(
    typeof flags.url === 'string' ? flags.url : 'http://127.0.0.1:4317',
  ).replace(/\/+$/, '');
  const sessionId = typeof flags.session === 'string' ? flags.session : null;
  try {
    if (!sessionId) {
      const res = await fetch(`${baseUrl}/v1/health`);
      const text = await res.text();
      process.stdout.write(`${text}\n`);
      return res.ok ? 0 : 1;
    }
    const res = await fetch(
      `${baseUrl}/v1/sessions/${encodeURIComponent(sessionId)}/events?format=json`,
    );
    const text = await res.text();
    process.stdout.write(`${text}\n`);
    return res.ok ? 0 : 1;
  } catch (err) {
    process.stderr.write(
      `Error connecting to ${baseUrl}: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    return 2;
  }
}

async function cmdCi(rest) {
  const [sub, ...subRest] = rest;
  if (sub !== 'verify') {
    process.stderr.write('Error: expected `ssanj ci verify`\n');
    return 2;
  }
  const { flags } = parseFlags(subRest);
  const { runCiVerify } = await import(pathToFileURL(DAEMON_MOD_PATH).href);
  const repoRoot = path.resolve(typeof flags.repo === 'string' ? flags.repo : process.cwd());
  const diffFile =
    typeof flags['diff-file'] === 'string' ? path.resolve(flags['diff-file']) : undefined;
  const baseRef = typeof flags.base === 'string' ? flags.base : undefined;
  const allowHosts = parseAllowHosts(flags['allow-hosts']);
  const testCommand = typeof flags['test-cmd'] === 'string' ? flags['test-cmd'] : undefined;
  const rawOutDir =
    typeof flags['bundle-out'] === 'string'
      ? flags['bundle-out']
      : typeof flags['out-dir'] === 'string'
        ? flags['out-dir']
        : undefined;
  const outputDir = rawOutDir ? path.resolve(rawOutDir) : undefined;
  const requireStrict = Boolean(flags['require-strict']);

  const result = await runCiVerify({
    repoRoot,
    diffFile,
    baseRef,
    allowHosts,
    testCommand,
    outputDir,
    requireStrict,
  });
  process.stdout.write(`${JSON.stringify(result.report, null, 2)}\n`);
  return result.exitCode;
}

function cmdVerify(rest) {
  if (!fs.existsSync(VERIFY_BIN_PATH)) {
    process.stderr.write(`Error: verifier CLI not found at ${VERIFY_BIN_PATH}\n`);
    return 2;
  }
  const child = spawnSync(process.execPath, [VERIFY_BIN_PATH, ...rest], { stdio: 'inherit' });
  return typeof child.status === 'number' ? child.status : 2;
}

async function routeToTrackA(args) {
  if (args.length > 0 && TRACK_A_SCRIPTABLE.has(args[0]) && fs.existsSync(WORKFLOW_ENGINE_PATH)) {
    const { runScriptableCliCommand } = await import(pathToFileURL(WORKFLOW_ENGINE_PATH).href);
    let stdinText = '';
    if (!process.stdin.isTTY) {
      try {
        stdinText = fs.readFileSync(0, 'utf8');
      } catch {
        stdinText = '';
      }
    }
    const res = runScriptableCliCommand(args, {
      repoRoot: process.cwd(),
      stdinText,
      isTTY: Boolean(process.stdin.isTTY),
    });
    if (res.stdout) process.stdout.write(`${res.stdout}\n`);
    return res.exitCode;
  }

  const wantsDaemon = args[0] === 'daemon' || args.includes('--daemon');
  const wantsLocal = args[0] === 'local' || args.includes('--local');
  const wantsDotsDaemon = args[0] === 'dots-daemon' || args.includes('--dots-daemon');
  const wantsBenchmark = args[0] === 'benchmark' || args.includes('--benchmark');
  const wantsEval = args[0] === 'eval' || args.includes('--eval');
  const wantsInlineCode =
    args.includes('--code') ||
    args.includes('--5plane') ||
    args.includes('--demo-run') ||
    args.includes('--doctor') ||
    args.includes('--dots') ||
    args.includes('--companion') ||
    args.includes('--inline') ||
    args.includes('--role') ||
    args.includes('--gear') ||
    args.includes('-p') ||
    args.includes('--print');

  let target = fs.existsSync(STUDIO_PATH) ? STUDIO_PATH : TUI_PATH;
  if (wantsDaemon) {
    target = DAEMON_PATH;
    process.argv = [
      process.argv[0],
      target,
      ...args.filter((a) => a !== 'daemon' && a !== '--daemon'),
    ];
  } else if (wantsLocal) {
    target = LOCAL_SERVER_PATH;
    process.argv = [
      process.argv[0],
      target,
      ...args.filter((a) => a !== 'local' && a !== '--local'),
    ];
  } else if (wantsDotsDaemon) {
    target = DOTS_DAEMON_PATH;
    process.argv = [
      process.argv[0],
      target,
      ...args.filter((a) => a !== 'dots-daemon' && a !== '--dots-daemon'),
    ];
  } else if (wantsBenchmark) {
    target = BENCH_PATH;
    process.argv = [
      process.argv[0],
      target,
      ...args.filter((a) => a !== 'benchmark' && a !== '--benchmark'),
    ];
  } else if (wantsEval) {
    target = EVAL_PATH;
    process.argv = [
      process.argv[0],
      target,
      ...args.filter((a) => a !== 'eval' && a !== '--eval'),
    ];
  } else if (wantsInlineCode) {
    target = TUI_PATH;
    process.argv = [
      process.argv[0],
      target,
      ...args.filter((a) => a !== '--code' && a !== '--5plane' && a !== '--inline'),
    ];
  } else {
    process.argv = [process.argv[0], target, ...args];
  }

  await import(pathToFileURL(target).href);
  return null;
}

async function main() {
  const args = process.argv.slice(2);

  if (args.length === 1 && (args[0] === '--version' || args[0] === '-v' || args[0] === 'version')) {
    process.stdout.write(`ssanj-code v${VERSION}\n`);
    return 0;
  }

  const [cmd, ...rest] = args;

  if (cmd === '--help' || cmd === '-h') {
    printHelp();
    return 0;
  }

  if (cmd === 'wrap') {
    const { runWrapCli } = await import(pathToFileURL(WRAP_MOD_PATH).href);
    return runWrapCli(rest);
  }
  if (cmd === 'kill') {
    const { runKillCli } = await import(pathToFileURL(KILL_MOD_PATH).href);
    return runKillCli(rest);
  }
  if (cmd === 'ps') {
    const { runPsCli } = await import(pathToFileURL(KILL_MOD_PATH).href);
    return runPsCli(rest);
  }
  if (cmd === 'serve') {
    return cmdServe(rest);
  }
  if (cmd === 'attach') {
    return cmdAttach(rest);
  }
  if (cmd === 'ci') {
    return cmdCi(rest);
  }
  if (cmd === 'verify') {
    return cmdVerify(rest);
  }
  if (cmd === 'init' && rest.includes('--from-opencode')) {
    return cmdInitFromOpenCode(rest);
  }
  if (cmd === 'sandbox') {
    if (rest[0] === 'probe') {
      const { probeSandboxCapabilities } = await import(pathToFileURL(SANDBOX_MOD_PATH).href);
      process.stdout.write(`${JSON.stringify(probeSandboxCapabilities(), null, 2)}\n`);
      return 0;
    }
    process.stderr.write('Error: expected `ssanj sandbox probe`\n');
    return 2;
  }
  if (cmd === 'ollama') {
    if (rest[0] === 'detect') {
      const { flags } = parseFlags(rest.slice(1));
      const { detectOllama } = await import(pathToFileURL(MIGRATE_MOD_PATH).href);
      const baseUrl = typeof flags.url === 'string' ? flags.url : undefined;
      const result = await detectOllama(baseUrl ? { baseUrl } : undefined);
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      return 0;
    }
    process.stderr.write('Error: expected `ssanj ollama detect`\n');
    return 2;
  }

  return routeToTrackA(args);
}

main()
  .then((code) => {
    if (typeof code === 'number') {
      process.exitCode = code;
    }
  })
  .catch((err) => {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 2;
  });
