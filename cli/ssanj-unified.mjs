#!/usr/bin/env node
// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ v3.0 Unified Launcher — Merges Full-Screen Studio TUI (openssanj.ai) + 5-Plane Autonomous Code Engine.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const STUDIO_CANDIDATES = [
  path.join(REPO_ROOT, "apps/marketing/public/ssanj.mjs"),
  path.join(REPO_ROOT, "studio/ssanj.mjs"),
];
const STUDIO_PATH = STUDIO_CANDIDATES.find((p) => fs.existsSync(p)) || STUDIO_CANDIDATES[0];
const TUI_PATH = path.join(__dirname, "ssanj-tui.mjs");
const DAEMON_PATH = path.join(__dirname, "ssanj-daemon.mjs");

const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.log(`
SSANJ v3.1 — Unified Studio & 5-Plane Autonomous Coding Agent (SSANJ.AI)

Usage:
  ssanj                     Launch Full-Screen SSANJ Studio v3.1 (Orbzz Olive + 5-Plane Engine)
  ssanj-code                Alias for ssanj (same unified Studio + 5-Plane Engine)
  ssanj --code              Launch lightweight inline 5-Plane Agent REPL (/agent, /swarm, /mcp, /index, /hooks)
  ssanj --demo-run          Run live 5-Plane Shadow Worktree + Fuzzy Patch + LSP + Proof Bundle demo
  ssanj --daemon [flags]    Start hardened 5-Plane Local ACP/CDP Daemon (ws://127.0.0.1:4199)
  ssanj --doctor            Run zero-config repository & audit chain diagnostics
  ssanj -p "<prompt>"       Headless one-shot print mode

Inside Studio v3.1:
  /5plane  /swarm  /mcp  /index  /hooks  /compact  /demo  /tx  /proof  /lsp  /ast  /browser  Ctrl+K
`);
  process.exit(0);
}

const wantsDaemon = args[0] === "daemon" || args.includes("--daemon");
const wantsInlineCode =
  args.includes("--code") ||
  args.includes("--5plane") ||
  args.includes("--demo-run") ||
  args.includes("--role") ||
  args.includes("--gear") ||
  args.includes("--doctor") ||
  args.includes("--inline");

let target = STUDIO_PATH;
if (wantsDaemon) {
  target = DAEMON_PATH;
  process.argv = [process.argv[0], target, ...args.filter((a) => a !== "daemon" && a !== "--daemon")];
} else if (wantsInlineCode || !fs.existsSync(STUDIO_PATH)) {
  target = TUI_PATH;
  process.argv = [process.argv[0], target, ...args.filter((a) => a !== "--code" && a !== "--5plane" && a !== "--inline")];
} else {
  process.argv = [process.argv[0], target, ...args];
}

await import(pathToFileURL(target).href);
