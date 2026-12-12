#!/usr/bin/env node
// Copyright (c) 2026 Sanjai Suri (Orbzz.tech). All Rights Reserved.
// SSANJ Dots Background Runner Daemon (`ssanj --dots-daemon`)
// Continuously checks & runs due Always-On SSANJ Dots even when your terminal UI is closed,
// updating ~/.ssanj/dots.json and buddy-status.json for Desktop Croc Buddy check-ins.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DotEngine } from "./dotEngine.mjs";

const args = process.argv.slice(2);
const pollSecIdx = args.indexOf("--poll");
const pollMs = Math.max(5000, (pollSecIdx >= 0 && Number(args[pollSecIdx + 1]) ? Number(args[pollSecIdx + 1]) : 30) * 1000);
const once = args.includes("--once");
const workspaceRoot = process.cwd();

async function headlessModelFn(systemPrompt, messages) {
  let creds = {};
  try {
    const p = path.join(os.homedir(), ".ssanj", "credentials.json");
    if (fs.existsSync(p)) creds = JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {}
  let byok = null;
  try {
    const bp = path.join(os.homedir(), ".ssanj", "byok.json");
    if (fs.existsSync(bp)) byok = JSON.parse(fs.readFileSync(bp, "utf8"));
  } catch {}

  let endpoint = "https://orbzz.tech/v1/chat/completions";
  let model = "ssanj/stealth-free";
  const headers = { "Content-Type": "application/json" };
  if (byok?.baseUrl && byok?.apiKey) {
    endpoint = `${byok.baseUrl.replace(/\/+$/, "")}/chat/completions`;
    headers["Authorization"] = `Bearer ${byok.apiKey}`;
    model = byok.model || "qwen/qwen-2.5-coder-32b-instruct";
  } else if (creds?.apiKey) {
    headers["Authorization"] = `Bearer ${creds.apiKey}`;
  }

  const res = await fetch(endpoint, {
    method: "POST",
    headers,
    body: JSON.stringify({ model, stream: false, messages: [{ role: "system", content: systemPrompt }, ...messages] }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = await res.json();
  return String(data?.choices?.[0]?.message?.content || data?.content || "");
}

const engine = new DotEngine(workspaceRoot, { headlessModelFn });

async function cycle() {
  try {
    const cloudCfg = engine.loadCloudConfig();
    if (cloudCfg.enabled) {
      try {
        const preSync = await engine.syncWithCloud();
        if (preSync.remoteDecisionsApplied > 0 || preSync.newCloudAlerts > 0) {
          console.log(`[SSANJ Cloud Dots] Synced ${preSync.newCloudAlerts} cloud alert(s), applied ${preSync.remoteDecisionsApplied} remote approval(s).`);
        }
      } catch (syncErr) {
        console.warn(`[SSANJ Cloud Dots] Pre-sync warning: ${syncErr instanceof Error ? syncErr.message : String(syncErr)}`);
      }
    }

    const res = await engine.tickDueDots();
    if (res.dueCount > 0) {
      for (const item of res.ran) {
        console.log(`[SSANJ Dot] ${item.dot.name} (${item.dot.preset}) -> ${item.inboxItem?.title || item.dot.lastStatus}`);
      }
    }

    if (cloudCfg.enabled && res.dueCount > 0) {
      try {
        await engine.syncWithCloud();
      } catch {}
    }
  } catch (err) {
    console.error(`[SSANJ Dots Daemon] Tick error: ${err instanceof Error ? err.message : String(err)}`);
  }
}

console.log(`SSANJ Dots Always-On Runner active (repo=${workspaceRoot}, poll=${Math.round(pollMs / 1000)}s)`);
await cycle();
if (once) process.exit(0);

const timer = setInterval(() => { void cycle(); }, pollMs);
const shutdown = () => {
  clearInterval(timer);
  console.log("SSANJ Dots Runner stopped cleanly.");
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
