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
for (const doc of ["COPYRIGHT", "LEGAL_NOTICE.md", "TRADEMARKS.md", "SECURITY.md", "PROPRIETARY-EULA.md"]) {
  const src = path.join(repoRoot, doc);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(pkgDir, doc));
}
const vscodeLicense = path.join(repoRoot, "extensions/ssanj-vscode/LICENSE");
const rootLicense = path.join(repoRoot, "LICENSE");
if (fs.existsSync(vscodeLicense)) {
  fs.copyFileSync(vscodeLicense, path.join(pkgDir, "LICENSE"));
} else if (fs.existsSync(rootLicense)) {
  fs.copyFileSync(rootLicense, path.join(pkgDir, "LICENSE"));
}

const binEntry = path.join(pkgDir, "bin", "ssanj.mjs");
if (fs.existsSync(binEntry)) fs.chmodSync(binEntry, 0o755);
for (const execFile of ["ssanj-unified.mjs", "ssanj-tui.mjs", "ssanj-daemon.mjs", "stressBenchmark.mjs"]) {
  const full = path.join(dstCli, execFile);
  if (fs.existsSync(full)) fs.chmodSync(full, 0o755);
}
console.log(`LEAN_SYNC_OK: bundled ${copied} modular CLI engines (0 legacy bloat) into packages/ssanj-code`);
