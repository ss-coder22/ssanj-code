#!/usr/bin/env node
// Copyright (c) 2026 SSANJ.AI. All Rights Reserved.
// SSANJ Code v3.5.0 — Unified Launcher
// Delegates v3.5 runtime/policy/verification commands to packages/ssanj-code/bin/ssanj.mjs
// and preserves Track A Studio / TUI / Daemon / Local / Dots / Benchmark / Eval routing.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const UNIFIED_BIN_PATH = path.join(REPO_ROOT, "packages", "ssanj-code", "bin", "ssanj.mjs");
const STUDIO_PATH = path.join(REPO_ROOT, "apps/marketing/public/ssanj.mjs");
const TUI_PATH = path.join(__dirname, "ssanj-tui.mjs");
const DAEMON_PATH = path.join(__dirname, "ssanj-daemon.mjs");
const BENCH_PATH = path.join(__dirname, "stressBenchmark.mjs");
const EVAL_PATH = path.join(__dirname, "evalHarness.mjs");
const DOTS_DAEMON_PATH = path.join(__dirname, "dotDaemon.mjs");
const LOCAL_SERVER_PATH = path.join(__dirname, "localServer.mjs");
const WORKFLOW_ENGINE_PATH = path.join(__dirname, "codingWorkflowEngine.mjs");

const args = process.argv.slice(2);

const V35_SUBCOMMANDS = new Set([
  "wrap",
  "kill",
  "ps",
  "serve",
  "attach",
  "ci",
  "verify",
  "sandbox",
  "ollama",
]);

const isVersionFlag =
  args.length === 1 && (args[0] === "--version" || args[0] === "-v" || args[0] === "version");
const isInitFromOpenCode = args[0] === "init" && args.includes("--from-opencode");

if (
  fs.existsSync(UNIFIED_BIN_PATH) &&
  (isVersionFlag || isInitFromOpenCode || (args.length > 0 && V35_SUBCOMMANDS.has(args[0])))
) {
  process.argv = [process.argv[0], UNIFIED_BIN_PATH, ...args];
  await import(pathToFileURL(UNIFIED_BIN_PATH).href);
} else {
  const SCRIPTABLE_SUBCOMMANDS = new Set([
    "doctor",
    "init",
    "run",
    "sessions",
    "export",
    "resume",
    "models",
    "providers",
    "plugins",
    "stats",
    "install",
    "update",
    "uninstall",
  ]);

  if (args.length > 0 && SCRIPTABLE_SUBCOMMANDS.has(args[0]) && fs.existsSync(WORKFLOW_ENGINE_PATH)) {
    const { runScriptableCliCommand } = await import(pathToFileURL(WORKFLOW_ENGINE_PATH).href);
    let stdinText = "";
    if (!process.stdin.isTTY) {
      try {
        stdinText = fs.readFileSync(0, "utf8");
      } catch {}
    }
    const res = runScriptableCliCommand(args, {
      repoRoot: process.cwd(),
      stdinText,
      isTTY: Boolean(process.stdin.isTTY),
    });
    if (res.stdout) process.stdout.write(res.stdout + "\n");
    process.exit(res.exitCode);
  }

  if (args.includes("--help") || args.includes("-h")) {
    console.log(`
SSANJ Code v3.5.0 — Verifiable, Egress-Safe AI Coding Runtime & 6-Plane Agent

Usage:
  ssanj wrap [flags] -- <cmd> [args...]   Wrap any agent/command in shadow worktree + sandbox + signed bundle
  ssanj kill <run-id> | --all             Kill process tree, revoke ephemeral token, sign kill event
  ssanj ps [--active] [--json]            List SSANJ wrapped runs
  ssanj init --from-opencode              Migrate OpenCode/AGENTS/MCP config into .ssanj/policy.json
  ssanj serve [flags]                     Start v3.5 HTTP daemon server
  ssanj attach [--url ...] [--session id] Attach to daemon health or session events
  ssanj ci verify [flags]                 Run shadow worktree CI verification & signed Proof Bundle
  ssanj verify --audit <p> --pubkey <p>   Verify Proof Bundle offline
  ssanj sandbox probe                     Probe OS sandbox capabilities
  ssanj ollama detect                     Detect local Ollama runtime

  ssanj                     Launch SSANJ Studio (full-screen Croc UI locally; lean 6-Plane REPL in npm package)
  ssanj --code              Launch lightweight inline 6-Plane REPL directly
  ssanj -p "<prompt>"       Headless one-shot print / CI mode
  ssanj --demo-run          Run live 5-Plane Shadow Worktree + AST/LSP + Proof Bundle demo
  ssanj --dots-daemon       Start Always-On Proactive Background Agents ("SSANJ Dots") runner
  ssanj --companion         Open the 15 Zero-Conflict Desktop Companion selector
  ssanj --benchmark         Run heavy-load systems stress benchmark
  ssanj --eval              Run automated SWE-bench-lite / private repo eval harness
  ssanj --daemon [flags]    Start hardened localhost ACP/CDP Daemon (ws://127.0.0.1:4199)
  ssanj local [flags]       Start SSANJ Local GGUF runtime & OpenAI /v1 bridge (127.0.0.1:48771)
  ssanj --doctor            Run zero-config repository & hash-chained audit diagnostics
  ssanj --version           Print version (ssanj-code v3.5.0)
`);
    process.exit(0);
  }

  const wantsDaemon = args[0] === "daemon" || args.includes("--daemon");
  const wantsLocal = args[0] === "local" || args.includes("--local");
  const wantsDotsDaemon = args[0] === "dots-daemon" || args.includes("--dots-daemon");
  const wantsBenchmark = args[0] === "benchmark" || args.includes("--benchmark");
  const wantsEval = args[0] === "eval" || args.includes("--eval");
  const wantsInlineCode =
    args.includes("--code") ||
    args.includes("--5plane") ||
    args.includes("--demo-run") ||
    args.includes("--doctor") ||
    args.includes("--dots") ||
    args.includes("--companion") ||
    args.includes("--inline") ||
    args.includes("--role") ||
    args.includes("--gear") ||
    args.includes("-p") ||
    args.includes("--print");

  let target = fs.existsSync(STUDIO_PATH) ? STUDIO_PATH : TUI_PATH;
  if (wantsDaemon) {
    target = DAEMON_PATH;
    process.argv = [process.argv[0], target, ...args.filter((a) => a !== "daemon" && a !== "--daemon")];
  } else if (wantsLocal) {
    target = LOCAL_SERVER_PATH;
    process.argv = [process.argv[0], target, ...args.filter((a) => a !== "local" && a !== "--local")];
  } else if (wantsDotsDaemon) {
    target = DOTS_DAEMON_PATH;
    process.argv = [process.argv[0], target, ...args.filter((a) => a !== "dots-daemon" && a !== "--dots-daemon")];
  } else if (wantsBenchmark) {
    target = BENCH_PATH;
    process.argv = [process.argv[0], target, ...args.filter((a) => a !== "benchmark" && a !== "--benchmark")];
  } else if (wantsEval) {
    target = EVAL_PATH;
    process.argv = [process.argv[0], target, ...args.filter((a) => a !== "eval" && a !== "--eval")];
  } else if (wantsInlineCode) {
    target = TUI_PATH;
    process.argv = [process.argv[0], target, ...args.filter((a) => a !== "--code" && a !== "--5plane" && a !== "--inline")];
  } else {
    process.argv = [process.argv[0], target, ...args];
  }

  await import(pathToFileURL(target).href);
}
