#!/usr/bin/env node
// Copies ONLY the clean, modular zero-dependency cli/ engines & legal shield into packages/ssanj-code.
// Legacy 17,046-line studio monolith is intentionally excluded for a lean, enterprise-grade distribution.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pkgDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(pkgDir, "../..");
const srcCli = path.join(repoRoot, "cli");
const dstCli = path.join(pkgDir, "cli");

fs.mkdirSync(dstCli, { recursive: true });
// Clean any legacy studio/ folder if present
const legacyStudio = path.join(pkgDir, "studio");
if (fs.existsSync(legacyStudio)) {
  fs.rmSync(legacyStudio, { recursive: true, force: true });
}

let copied = 0;
for (const f of fs.readdirSync(srcCli)) {
  if (!f.endsWith(".mjs")) continue;
  fs.copyFileSync(path.join(srcCli, f), path.join(dstCli, f));
  copied++;
}
for (const doc of ["COPYRIGHT", "LEGAL_NOTICE.md", "TRADEMARKS.md", "SECURITY.md"]) {
  const src = path.join(repoRoot, doc);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(pkgDir, doc));
}
fs.copyFileSync(path.join(repoRoot, "extensions/ssanj-vscode/LICENSE"), path.join(pkgDir, "LICENSE"));
fs.chmodSync(path.join(dstCli, "ssanj-unified.mjs"), 0o755);
fs.chmodSync(path.join(dstCli, "ssanj-tui.mjs"), 0o755);
fs.chmodSync(path.join(dstCli, "ssanj-daemon.mjs"), 0o755);
fs.chmodSync(path.join(dstCli, "stressBenchmark.mjs"), 0o755);
console.log(`LEAN_SYNC_OK: bundled ${copied} modular CLI engines (0 legacy bloat) into packages/ssanj-code`);
