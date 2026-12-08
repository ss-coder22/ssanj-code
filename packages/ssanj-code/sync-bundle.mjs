#!/usr/bin/env node
// Copies core zero-dependency CLI & Studio files into packages/ssanj-code for standalone npm publishing.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pkgDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(pkgDir, "../..");
const srcCli = path.join(repoRoot, "cli");
const dstCli = path.join(pkgDir, "cli");
const srcStudio = path.join(repoRoot, "apps/marketing/public/ssanj.mjs");
const dstStudioDir = path.join(pkgDir, "studio");

fs.mkdirSync(dstCli, { recursive: true });
fs.mkdirSync(dstStudioDir, { recursive: true });

let copied = 0;
for (const f of fs.readdirSync(srcCli)) {
  if (!f.endsWith(".mjs")) continue;
  fs.copyFileSync(path.join(srcCli, f), path.join(dstCli, f));
  copied++;
}
fs.copyFileSync(srcStudio, path.join(dstStudioDir, "ssanj.mjs"));
fs.copyFileSync(path.join(repoRoot, "extensions/ssanj-vscode/LICENSE"), path.join(pkgDir, "LICENSE"));
for (const doc of ["COPYRIGHT", "LEGAL_NOTICE.md", "TRADEMARKS.md", "SECURITY.md"]) {
  const p = path.join(repoRoot, doc);
  if (fs.existsSync(p)) fs.copyFileSync(p, path.join(pkgDir, doc));
}
fs.chmodSync(path.join(dstCli, "ssanj-unified.mjs"), 0o755);
fs.chmodSync(path.join(dstCli, "ssanj-tui.mjs"), 0o755);
fs.chmodSync(path.join(dstCli, "ssanj-daemon.mjs"), 0o755);
console.log(`SYNC_OK: bundled ${copied} CLI modules + studio/ssanj.mjs into packages/ssanj-code`);
