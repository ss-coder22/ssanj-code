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
const checkOnly = process.argv.includes("--check") || process.argv.includes("--dry-run");

function verifyRelativeImports(filePath, searchRoot) {
  const src = fs.readFileSync(filePath, "utf8");
  const missing = [];
  const lines = src.split(/\r?\n/);
  let inBacktick = false;
  for (const line of lines) {
    // Track simple unescaped backticks so embedded test-file template strings are skipped.
    const unescapedTicks = (line.match(/(?<!\\)`/g) || []).length;
    if (inBacktick) {
      if (unescapedTicks % 2 === 1) inBacktick = false;
      continue;
    }
    if (unescapedTicks % 2 === 1) {
      inBacktick = true;
      continue;
    }
    const m = line.match(/^(?:import|export)\s+(?:[^;"']*\s+from\s+)?["'](\.\.?\/[^"']+)["']/);
    if (!m) continue;
    const spec = m[1];
    const resolved = path.resolve(path.dirname(filePath), spec);
    if (!fs.existsSync(resolved) && !fs.existsSync(`${resolved}.mjs`)) {
      const alt = path.resolve(searchRoot, spec.replace(/^\.\.\//, ""));
      if (!fs.existsSync(alt)) {
        missing.push(`${path.relative(pkgDir, filePath)} -> ${spec}`);
      }
    }
  }
  return missing;
}

if (checkOnly) {
  const cliFiles = fs.existsSync(srcCli) ? fs.readdirSync(srcCli).filter((f) => f.endsWith(".mjs")) : [];
  const binFiles = fs.existsSync(path.join(pkgDir, "bin"))
    ? fs.readdirSync(path.join(pkgDir, "bin")).filter((f) => f.endsWith(".mjs"))
    : [];
  const srcFiles = fs.existsSync(path.join(pkgDir, "src"))
    ? fs.readdirSync(path.join(pkgDir, "src")).filter((f) => f.endsWith(".mjs"))
    : [];

  if (!binFiles.includes("ssanj.mjs")) {
    console.error("BUNDLE_CHECK_FAIL: missing packages/ssanj-code/bin/ssanj.mjs");
    process.exit(1);
  }
  if (cliFiles.length === 0) {
    console.error("BUNDLE_CHECK_FAIL: no cli/*.mjs engines found");
    process.exit(1);
  }
  const missing = [];
  for (const f of binFiles) missing.push(...verifyRelativeImports(path.join(pkgDir, "bin", f), repoRoot));
  for (const f of srcFiles) missing.push(...verifyRelativeImports(path.join(pkgDir, "src", f), repoRoot));
  for (const f of cliFiles) missing.push(...verifyRelativeImports(path.join(srcCli, f), repoRoot));
  if (missing.length > 0) {
    console.error("BUNDLE_CHECK_FAIL: unresolved relative imports:\n  " + missing.join("\n  "));
    process.exit(1);
  }
  console.log(`BUNDLE_CHECK_OK: ${binFiles.length} bin, ${srcFiles.length} src, ${cliFiles.length} cli/*.mjs verified (0 broken relative imports)`);
  process.exit(0);
}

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
