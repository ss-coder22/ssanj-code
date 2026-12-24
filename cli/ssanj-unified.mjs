#!/usr/bin/env node
// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Code v3.4.0 — Unified Launcher
// Launches Full-Screen Animated Croc Studio UI when present locally (unless --code/--demo-run/--eval/--benchmark/-p is passed),
// and falls back cleanly to the lean modular 5-Plane engine (cli/ssanj-tui.mjs) in standalone npm installs.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const STUDIO_PATH = path.join(REPO_ROOT, "apps/marketing/public/ssanj.mjs");
const TUI_PATH = path.join(__dirname, "ssanj-tui.mjs");
const DAEMON_PATH = path.join(__dirname, "ssanj-daemon.mjs");
const BENCH_PATH = path.join(__dirname, "stressBenchmark.mjs");
const EVAL_PATH = path.join(__dirname, "evalHarness.mjs");
const DOTS_DAEMON_PATH = path.join(__dirname, "dotDaemon.mjs");
const LOCAL_SERVER_PATH = path.join(__dirname, "localServer.mjs");
const WORKFLOW_ENGINE_PATH = path.join(__dirname, "codingWorkflowEngine.mjs");

const args = process.argv.slice(2);

const SCRIPTABLE_SUBCOMMANDS = new Set([
  "doctor",
  "init",
  "run",
  "attach",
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
SSANJ Code v3.4.0 — Verifiable, Egress-Safe 6-Plane AI Coding Agent

Usage:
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
