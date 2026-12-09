#!/usr/bin/env node
// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Code v3.1.1 — Single Canonical Lean Enterprise CLI Launcher
// Routes directly to the modular 5-Plane engine (cli/ssanj-tui.mjs & cli/ssanj-daemon.mjs).
// Zero legacy consumer bloat (17,046-line studio monolith stripped from public distribution).

import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TUI_PATH = path.join(__dirname, "ssanj-tui.mjs");
const DAEMON_PATH = path.join(__dirname, "ssanj-daemon.mjs");
const BENCH_PATH = path.join(__dirname, "stressBenchmark.mjs");
const EVAL_PATH = path.join(__dirname, "evalHarness.mjs");

const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.log(`
SSANJ Code v3.2.0 — Verifiable, Egress-Safe 5-Plane AI Coding Agent

Usage:
  ssanj                     Launch SSANJ Code v3.2 interactive 5-Plane REPL
  ssanj-code                Alias for ssanj
  ssanj -p "<prompt>"       Headless one-shot print / CI mode
  ssanj --demo-run          Run live 5-Plane Shadow Worktree + AST/LSP + Proof Bundle demo
  ssanj --benchmark         Run heavy-load systems stress benchmark (10 worktrees, 1,000 audit entries, 100-req egress storm)
  ssanj --eval              Run automated SWE-bench-lite / private repo eval harness (pass@1, latency, cost)
  ssanj --daemon [flags]    Start hardened localhost ACP/CDP Daemon (ws://127.0.0.1:4199)
  ssanj --doctor            Run zero-config repository & hash-chained audit diagnostics

Core Commands Inside REPL:
  /agent <task>   /swarm <goal>   /tx   /proof   /pr   /fix-ci   /design <img.png> [url]
  /eval           /mcp            /index   /hooks   /compact   /audit   /browser   /models
`);
  process.exit(0);
}

const wantsDaemon = args[0] === "daemon" || args.includes("--daemon");
const wantsBenchmark = args[0] === "benchmark" || args.includes("--benchmark");
const wantsEval = args[0] === "eval" || args.includes("--eval");

let target = TUI_PATH;
if (wantsDaemon) {
  target = DAEMON_PATH;
  process.argv = [process.argv[0], target, ...args.filter((a) => a !== "daemon" && a !== "--daemon")];
} else if (wantsBenchmark) {
  target = BENCH_PATH;
  process.argv = [process.argv[0], target, ...args.filter((a) => a !== "benchmark" && a !== "--benchmark")];
} else if (wantsEval) {
  target = EVAL_PATH;
  process.argv = [process.argv[0], target, ...args.filter((a) => a !== "eval" && a !== "--eval")];
} else {
  process.argv = [process.argv[0], target, ...args.filter((a) => a !== "--code" && a !== "--5plane" && a !== "--inline")];
}

await import(pathToFileURL(target).href);
