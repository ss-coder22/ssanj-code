#!/usr/bin/env node
/**
 * Zero-dependency repository hygiene audit for SSANJ Code (No-Domain Override aware).
 * Exits 0 when clean, 1 when any hygiene violation is found.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const RULE_NAMES = [
  'root-mit-license',
  'stray-mit-claim',
  'legacy-branding',
  'legacy-domain',
  'decoupled-non-core',
  'bloat-claim',
  'vanity-test-claim',
  'version-drift',
  'dead-placeholder-email',
];

const PUBLIC_DOCS_FILES = new Set([
  'README.md',
  'BENCHMARKS.md',
  'LICENSE',
  'PROPRIETARY-EULA.md',
  'LEGAL_NOTICE.md',
  'PRIVACY.md',
  'SECURITY.md',
]);

const VERSION_DRIFT_EXCLUDED = new Set([
  'CHANGELOG.md',
  'BENCHMARKS.md',
  'docs/guides/COMPETITIVE-BENCHMARK.md',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.pdf', '.zip', '.tar', '.gz', '.tgz', '.vsix',
  '.wasm', '.node', '.bin', '.exe', '.dmg', '.dylib', '.so',
]);

// Construct patterns cleanly so checks remain precise and fast.
const ORBZZ_RE = new RegExp(['orbzz', 'tech'].join('\\.'), 'i');
const OPENSSANJ_RE = new RegExp(['openssanj', 'ai'].join('\\.'), 'i');
const GH_PAGES_RE = new RegExp(['ss-coder22', 'github', 'io'].join('\\.'), 'i');
const PILOT_API_URL = 'https://orbzz.tech/v1/pilot/request';
const DECOUPLED_NON_CORE_RE = /\b(?:Croc\s+Buddy|Apex\s+Crocodile)\b/i;
const BLOAT_EXT_RE = /\.(?:pptx|docx|xlsx)\b/i;
const VANITY_TEST_RE = /\b(?:42\s*\/\s*42|48\s*\/\s*48)\b/;
const MIT_GRANT_RE = /Permission is hereby granted,\s*free of charge/i;
const MIT_LICENSE_RE = /\bMIT\s+License\b/i;
const CORE_CLAIM_MIT_RE = /\b(?:core(?:\s+runtime|\s+repo|\s+product)?|ssanj\s+code|ssanj-code|ssanj-cli|ssanj-daemon)\b/i;
const NEGATED_MIT_RE = /\b(?:not|never|no\s+longer|revoked?|superseded?)\b[^.!?\n]{0,40}\bMIT\b/i;
const THIRD_PARTY_MIT_RE = /\b(?:lucide|ssanj-verify)\b/i;
const LEGACY_VERSION_RE = /(?<![\d.])v?(?:3\.0(?:\.\d+|\.x)?|3\.1(?:\.\d+|\.x)?|3\.4(?:\.\d+|\.x)?)(?![\d.])/i;
const LEGACY_SEMVER_RE = /^(?:3\.0|3\.1|3\.4)(?:\.|$)/;
const DEAD_EMAIL_RE = new RegExp(['@ssanj', 'ai'].join('\\.'), 'i');

function toRelPosix(absPath) {
  return path.relative(ROOT, absPath).split(path.sep).join('/');
}

function readSiteConfig() {
  const cfgPath = path.join(ROOT, 'site.config.json');
  if (!fs.existsSync(cfgPath)) {
    return { customDomainConfigured: false };
  }
  try {
    return JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  } catch {
    return { customDomainConfigured: false };
  }
}

function readTextIfNotBinary(absPath) {
  const ext = path.extname(absPath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return null;
  const buf = fs.readFileSync(absPath);
  if (buf.includes(0)) return null;
  return buf.toString('utf8');
}

function addFinding(findings, rule, relPath, line, message, snippet) {
  findings.push({
    rule,
    file: relPath,
    line,
    message,
    snippet: snippet ? snippet.trim().slice(0, 140) : '',
  });
}

function walkDir(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'dist' || entry.name === 'build') {
      continue;
    }
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkDir(abs, out);
    } else if (entry.isFile()) {
      out.push({ abs, rel: toRelPosix(abs) });
    }
  }
  return out;
}

function isAllowedMitSentence(sentence) {
  if (NEGATED_MIT_RE.test(sentence)) return true;
  if (THIRD_PARTY_MIT_RE.test(sentence) && !CORE_CLAIM_MIT_RE.test(sentence.replace(/packages\/ssanj-verify/gi, ''))) {
    return true;
  }
  return false;
}

function checkStrayMitInProse(findings, relPath, text) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (MIT_GRANT_RE.test(line)) {
      addFinding(findings, 'stray-mit-claim', relPath, i + 1, 'Found MIT License grant text', line);
      continue;
    }
    if (!MIT_LICENSE_RE.test(line)) continue;
    const prevLine = i > 0 ? lines[i - 1] : '';
    const sentences = line.split(/[.!?](?:\s+|$)/);
    for (let sIdx = 0; sIdx < sentences.length; sIdx += 1) {
      const sentence = sentences[sIdx];
      if (!MIT_LICENSE_RE.test(sentence)) continue;
      // Include trailing wrapped context from previous line when sentence starts mid-wrap.
      const context = sIdx === 0 && prevLine && !/[.!?]\s*$/.test(prevLine) ? `${prevLine} ${sentence}` : sentence;
      if (isAllowedMitSentence(context)) continue;
      if (
        /\b(?:lucide|ssanj-verify)\b/i.test(context) &&
        /\b(?:separately|solely|open-source\s+verifier|icons?\s+only|third-party)\b/i.test(context)
      ) {
        continue;
      }
      if (
        /\b(?:packages\/ssanj-verify|ssanj-verify|lucide)\b/i.test(context) &&
        /\b(?:MIT\s+License|under\s+the\s+MIT)\b/i.test(context) &&
        !/ssanj\s+code(?:\s+is|\s+uses|\s*—|\s*:)?\s*(?:released\s+)?(?:under\s+)?(?:the\s+)?MIT\b/i.test(context)
      ) {
        continue;
      }
      addFinding(
        findings,
        'stray-mit-claim',
        relPath,
        i + 1,
        'Found stray MIT License claim outside ssanj-verify/third-party attribution scope',
        sentence
      );
    }
  }
}

function checkManifestMit(findings, relPath, text) {
  const lines = text.split(/\r?\n/);
  try {
    const parsed = JSON.parse(text);
    if (typeof parsed.license === 'string' && /\bMIT\b/i.test(parsed.license)) {
      const idx = lines.findIndex((l) => /"license"\s*:/.test(l));
      addFinding(
        findings,
        'stray-mit-claim',
        relPath,
        idx >= 0 ? idx + 1 : 1,
        `Core manifest declares MIT license ("${parsed.license}")`,
        idx >= 0 ? lines[idx] : parsed.license
      );
    }
  } catch {
    // Raw line scan below still catches stray MIT claims.
  }
  for (let i = 0; i < lines.length; i += 1) {
    if (MIT_GRANT_RE.test(lines[i]) || MIT_LICENSE_RE.test(lines[i])) {
      addFinding(findings, 'stray-mit-claim', relPath, i + 1, 'Found stray MIT License text in core manifest', lines[i]);
    }
  }
}

function checkOrbzzBranding(findings, relPath, text) {
  if (relPath === 'docs/guides/ORBZZ-GATE8-CUTOVER.md') return;
  const allowPilotUrl = relPath === 'site.config.json' || relPath === 'docs/app.js';
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!ORBZZ_RE.test(line)) continue;
    const scrubbed = allowPilotUrl ? line.replaceAll(PILOT_API_URL, '') : line;
    if (ORBZZ_RE.test(scrubbed)) {
      addFinding(
        findings,
        'legacy-branding',
        relPath,
        i + 1,
        allowPilotUrl
          ? 'Found legacy orbzz.tech branding outside allowed pilotApiUrl config'
          : 'Found legacy orbzz.tech branding in public surface or manifest',
        line
      );
    }
  }
}

function checkRegexPerLine(findings, rule, relPath, text, regex, message) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (regex.test(lines[i])) {
      addFinding(findings, rule, relPath, i + 1, message, lines[i]);
    }
  }
}

function checkOpenApiVersion(findings, relPath, text, canonicalVersion) {
  const lines = text.split(/\r?\n/);
  let inInfo = false;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^info:\s*(?:#.*)?$/.test(line)) {
      inInfo = true;
      continue;
    }
    if (inInfo) {
      if (line.trim() !== '' && !line.trimStart().startsWith('#') && !/^[ \t]/.test(line)) break;
      const m = line.match(/^[ \t]+version:\s*["']?([^"'\s#]+)["']?/);
      if (m) {
        if (LEGACY_SEMVER_RE.test(m[1])) {
          addFinding(
            findings,
            'version-drift',
            relPath,
            i + 1,
            `OpenAPI info.version "${m[1]}" drifts from canonical VERSION "${canonicalVersion}"`,
            line
          );
        }
        break;
      }
    }
  }
}

const OPENAPI_SPEC_VER_RE = /\bOpenAPI\s+3\.1(?:\.0)?\b|\bopenapi\s*[:=]\s*["']?3\.1(?:\.0)?["']?/gi;

function checkVersionDrift(findings, relPath, text, canonicalVersion) {
  if (VERSION_DRIFT_EXCLUDED.has(relPath)) return;
  if (relPath === 'schemas/openapi.yaml') {
    checkOpenApiVersion(findings, relPath, text, canonicalVersion);
    return;
  }

  const isJsonManifest =
    relPath === 'package.json' ||
    relPath === 'extensions/ssanj-vscode/package.json' ||
    /^packages\/[^/]+\/package\.json$/.test(relPath);

  if (isJsonManifest) {
    const lines = text.split(/\r?\n/);
    try {
      const parsed = JSON.parse(text);
      if (typeof parsed.version === 'string' && LEGACY_SEMVER_RE.test(parsed.version)) {
        const idx = lines.findIndex((l) => /"version"\s*:/.test(l));
        addFinding(
          findings,
          'version-drift',
          relPath,
          idx >= 0 ? idx + 1 : 1,
          `Manifest version "${parsed.version}" drifts from canonical VERSION "${canonicalVersion}"`,
          idx >= 0 ? lines[idx] : parsed.version
        );
      }
    } catch {
      // Fall through to line scan.
    }
    checkRegexPerLine(
      findings,
      'version-drift',
      relPath,
      text,
      LEGACY_VERSION_RE,
      `Found legacy version drift (expected ${canonicalVersion})`
    );
    return;
  }

  if (relPath === 'packages/ssanj-sdk-py/pyproject.toml') {
    const lines = text.split(/\r?\n/);
    let inProject = false;
    for (let i = 0; i < lines.length; i += 1) {
      if (/^\s*\[project\]\s*/.test(lines[i])) {
        inProject = true;
        continue;
      }
      if (inProject && /^\s*\[/.test(lines[i])) break;
      const m = inProject && lines[i].match(/^\s*version\s*=\s*["']([^"']+)["']/);
      if (m && LEGACY_SEMVER_RE.test(m[1])) {
        addFinding(
          findings,
          'version-drift',
          relPath,
          i + 1,
          `pyproject.toml version "${m[1]}" drifts from canonical VERSION "${canonicalVersion}"`,
          lines[i]
        );
      }
    }
    return;
  }

  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const scrubbed = lines[i].replace(OPENAPI_SPEC_VER_RE, '');
    if (LEGACY_VERSION_RE.test(scrubbed)) {
      addFinding(
        findings,
        'version-drift',
        relPath,
        i + 1,
        `Found legacy version drift (expected ${canonicalVersion})`,
        lines[i]
      );
    }
  }
}

function collectTargetFiles() {
  const candidates = new Map();
  const addFile = (absPath) => {
    if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) return;
    const rel = toRelPosix(absPath);
    candidates.set(rel, { abs: absPath, rel });
  };

  for (const name of [
    'VERSION',
    'package.json',
    'site.config.json',
    'README.md',
    'BENCHMARKS.md',
    'LICENSE',
    'PROPRIETARY-EULA.md',
    'LEGAL_NOTICE.md',
    'PRIVACY.md',
    'SECURITY.md',
    'extensions/ssanj-vscode/package.json',
    'packages/ssanj-sdk-py/pyproject.toml',
  ]) {
    addFile(path.join(ROOT, name));
  }

  const pkgsDir = path.join(ROOT, 'packages');
  if (fs.existsSync(pkgsDir)) {
    for (const entry of fs.readdirSync(pkgsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      addFile(path.join(pkgsDir, entry.name, 'package.json'));
      addFile(path.join(pkgsDir, entry.name, 'README.md'));
    }
  }

  for (const dirName of ['docs', 'schemas', 'specs']) {
    for (const f of walkDir(path.join(ROOT, dirName))) {
      candidates.set(f.rel, f);
    }
  }

  return [...candidates.values()].sort((a, b) => a.rel.localeCompare(b.rel));
}

function main() {
  const findings = [];
  const versionPath = path.join(ROOT, 'VERSION');
  const canonicalVersion = fs.existsSync(versionPath) ? fs.readFileSync(versionPath, 'utf8').trim() : '3.5.0';
  const siteConfig = readSiteConfig();
  const customDomainConfigured = Boolean(siteConfig.customDomainConfigured);

  // 1. Root LICENSE must not be MIT
  for (const name of ['LICENSE', 'LICENSE.md', 'LICENSE.txt']) {
    const candidate = path.join(ROOT, name);
    if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) continue;
    const text = readTextIfNotBinary(candidate);
    if (!text) continue;
    const firstNonEmpty = text.split(/\r?\n/).find((l) => l.trim().length > 0) ?? '';
    const isMitHeader = /^\s*(?:the\s+)?mit\s+license\s*$/i.test(firstNonEmpty);
    if (MIT_GRANT_RE.test(text) || isMitHeader) {
      addFinding(
        findings,
        'root-mit-license',
        name,
        1,
        `Root ${name} contains MIT License grant/header (core is proprietary; only packages/ssanj-verify/LICENSE is MIT)`,
        firstNonEmpty
      );
    }
  }

  const files = collectTargetFiles();
  let scannedCount = 0;

  for (const { abs, rel } of files) {
    // Exclude self, third-party OFL font license, and standalone MIT verifier license
    if (rel === 'scripts/audit-hygiene.mjs' || rel === 'packages/ssanj-verify/LICENSE' || rel === 'docs/inter-license.txt') {
      continue;
    }

    const text = readTextIfNotBinary(abs);
    if (text === null) continue;
    scannedCount += 1;

    const isDocsHtml = /^docs\/[^/]+\.html$/.test(rel);
    const isDocsAssetText = rel.startsWith('docs/');
    const isCoreManifest =
      rel === 'package.json' ||
      rel === 'extensions/ssanj-vscode/package.json' ||
      (/^packages\/[^/]+\/package\.json$/.test(rel) && rel !== 'packages/ssanj-verify/package.json');
    const isPublicSurface =
      isDocsHtml ||
      isDocsAssetText ||
      PUBLIC_DOCS_FILES.has(rel) ||
      isCoreManifest ||
      rel === 'packages/ssanj-verify/package.json';
    const isPackageReadme =
      /^packages\/[^/]+\/README\.md$/.test(rel) && rel !== 'packages/ssanj-verify/README.md';

    // 2. Stray MIT License claims
    if (isCoreManifest) {
      checkManifestMit(findings, rel, text);
    } else if (isDocsHtml || PUBLIC_DOCS_FILES.has(rel) || isPackageReadme) {
      checkStrayMitInProse(findings, rel, text);
    }

    // 3. Orbzz.tech branding (allow pilotApiUrl strictly in site.config.json and docs/app.js)
    if (isPublicSurface || rel === 'site.config.json' || rel.startsWith('schemas/') || rel.startsWith('specs/')) {
      checkOrbzzBranding(findings, rel, text);
    }

    // 4. Legacy domains (openssanj.ai always banned; ss-coder22.github.io banned only after custom domain cutover)
    checkRegexPerLine(
      findings,
      'legacy-domain',
      rel,
      text,
      OPENSSANJ_RE,
      'Found banned openssanj.ai domain reference'
    );
    if (customDomainConfigured) {
      checkRegexPerLine(
        findings,
        'legacy-domain',
        rel,
        text,
        GH_PAGES_RE,
        'Found temporary GitHub Pages URL after customDomainConfigured=true'
      );
    }

    // 5. Decoupled non-core mascot & office export bloat claims in public docs/site/manifests
    if (isPublicSurface || rel.startsWith('schemas/') || rel.startsWith('specs/')) {
      checkRegexPerLine(
        findings,
        'decoupled-non-core',
        rel,
        text,
        DECOUPLED_NON_CORE_RE,
        'Found decoupled companion/mascot reference in public surface or manifest'
      );
      checkRegexPerLine(
        findings,
        'bloat-claim',
        rel,
        text,
        BLOAT_EXT_RE,
        'Found decoupled office-export (.pptx/.docx/.xlsx) claim in public surface or manifest'
      );
    }

    // 6. Vanity test badges (42/42, 48/48)
    if (isPublicSurface) {
      checkRegexPerLine(
        findings,
        'vanity-test-claim',
        rel,
        text,
        VANITY_TEST_RE,
        'Found unsubstantiated 42/42 or 48/48 vanity test badge'
      );
    }

    // 7. Version drift (excluding CHANGELOG.md, BENCHMARKS.md, docs/guides/COMPETITIVE-BENCHMARK.md)
    if (
      isCoreManifest ||
      rel === 'packages/ssanj-verify/package.json' ||
      rel === 'packages/ssanj-sdk-py/pyproject.toml' ||
      rel === 'site.config.json' ||
      isDocsHtml ||
      PUBLIC_DOCS_FILES.has(rel) ||
      rel.startsWith('schemas/') ||
      rel.startsWith('specs/')
    ) {
      checkVersionDrift(findings, rel, text, canonicalVersion);
    }
  }

  // 8. Dead @ssanj.ai placeholder emails anywhere in the repo when customDomainConfigured === false
  if (!customDomainConfigured) {
    for (const { abs, rel } of walkDir(ROOT)) {
      if (rel === 'scripts/audit-hygiene.mjs' || rel === 'scripts/sync-version.mjs') continue;
      if (rel.startsWith('benchmarks/tasks/fixtures/')) continue;
      const text = readTextIfNotBinary(abs);
      if (text === null) continue;
      checkRegexPerLine(
        findings,
        'dead-placeholder-email',
        rel,
        text,
        DEAD_EMAIL_RE,
        'Found unowned @ssanj.ai placeholder email while customDomainConfigured=false'
      );
    }
  }

  const counts = Object.fromEntries(RULE_NAMES.map((r) => [r, 0]));
  for (const f of findings) counts[f.rule] += 1;

  console.log('SSANJ Code Hygiene Audit Summary');
  console.log(`  Canonical VERSION:       ${canonicalVersion}`);
  console.log(`  customDomainConfigured:  ${customDomainConfigured}`);
  console.log(`  Files scanned:           ${scannedCount}`);
  console.log(`  Total findings:          ${findings.length}`);
  console.log('\nChecks:');
  for (const rule of RULE_NAMES) {
    const status = counts[rule] === 0 ? 'PASS' : `FAIL (${counts[rule]})`;
    console.log(`  [${status}] ${rule}`);
  }

  if (findings.length > 0) {
    console.error('\nFindings:');
    for (const f of findings) {
      console.error(`  ${f.file}:${f.line} [${f.rule}] ${f.message}`);
      if (f.snippet) console.error(`    > ${f.snippet}`);
    }
    process.exit(1);
  }

  console.log('\nHygiene audit passed cleanly.');
}

main();
