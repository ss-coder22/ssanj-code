#!/usr/bin/env node
/**
 * Zero-dependency version synchronization & domain cutover script for SSANJ Code.
 * Single source of truth: root VERSION and site.config.json.
 *
 * Usage:
 *   node scripts/sync-version.mjs --check
 *   node scripts/sync-version.mjs --write
 *   node scripts/sync-version.mjs --domain <domain>
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const INLINE_SEMVER_RE = /\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?/;
const INLINE_VERSION_RE = /(?<![\d.])(v?)(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)(?![\d.])/g;
const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;
const DEFAULT_GH_PAGES_URL = 'https://ss-coder22.github.io/ssanj-code';

function parseArgs(argv) {
  let mode = 'check';
  let domain = null;
  let updateEmails = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--check') {
      mode = 'check';
    } else if (arg === '--write') {
      mode = 'write';
    } else if (arg === '--update-emails') {
      updateEmails = true;
    } else if (arg === '--domain') {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) {
        console.error('Error: --domain requires a domain name (e.g. ssanj.ai)');
        process.exit(2);
      }
      domain = value.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '').toLowerCase();
      if (!DOMAIN_RE.test(domain)) {
        console.error(`Error: invalid domain "${value}"`);
        process.exit(2);
      }
      mode = 'domain';
      i += 1;
    } else if (arg === '--help' || arg === '-h') {
      console.log('Usage: node scripts/sync-version.mjs [--check | --write | --domain <domain> [--update-emails]]');
      process.exit(0);
    } else {
      console.error(`Unknown argument: ${arg}`);
      console.error('Usage: node scripts/sync-version.mjs [--check | --write | --domain <domain> [--update-emails]]');
      process.exit(2);
    }
  }
  return { mode, domain, updateEmails };
}

function readCanonicalVersion() {
  const versionPath = path.join(ROOT, 'VERSION');
  if (!fs.existsSync(versionPath)) {
    console.error(`Missing root VERSION file at ${versionPath}`);
    process.exit(2);
  }
  const version = fs.readFileSync(versionPath, 'utf8').trim();
  if (!SEMVER_RE.test(version)) {
    console.error(`Invalid semver in VERSION file: "${version}"`);
    process.exit(2);
  }
  return version;
}

function readSiteConfig() {
  const cfgPath = path.join(ROOT, 'site.config.json');
  if (!fs.existsSync(cfgPath)) {
    return {
      siteBaseUrl: DEFAULT_GH_PAGES_URL,
      pilotApiUrl: 'https://orbzz.tech/v1/pilot/request',
      contactEmail: 'ssanjcode@gmail.com',
      securityEmail: 'ssanjcode@gmail.com',
      legalEmail: 'ssanjcode@gmail.com',
      customDomainConfigured: false,
      _exists: false,
    };
  }
  const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  return {
    siteBaseUrl: String(parsed.siteBaseUrl ?? DEFAULT_GH_PAGES_URL).replace(/\/+$/, ''),
    pilotApiUrl: String(parsed.pilotApiUrl ?? 'https://orbzz.tech/v1/pilot/request'),
    contactEmail: String(parsed.contactEmail ?? 'ssanjcode@gmail.com'),
    securityEmail: String(parsed.securityEmail ?? 'ssanjcode@gmail.com'),
    legalEmail: String(parsed.legalEmail ?? 'ssanjcode@gmail.com'),
    customDomainConfigured: Boolean(parsed.customDomainConfigured),
    _exists: true,
  };
}

function rel(filePath) {
  return path.relative(ROOT, filePath).split(path.sep).join('/');
}

function detectJsonIndent(text) {
  const match = text.match(/\n([ \t]+)"/);
  return match ? match[1] : '  ';
}

function syncJsonManifest(filePath, expectedVersion, mode, report) {
  const label = rel(filePath);
  if (!fs.existsSync(filePath)) {
    report.skipped.push(`${label} (not present)`);
    return;
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    report.mismatches.push(`${label}: invalid JSON (${err.message})`);
    return;
  }

  if (typeof parsed.version !== 'string') {
    report.mismatches.push(`${label}: missing string "version" field`);
    return;
  }

  if (parsed.version === expectedVersion) {
    report.ok.push(`${label} (${parsed.version})`);
    return;
  }

  if (mode === 'write') {
    const indent = detectJsonIndent(raw);
    const trailingNewline = raw.endsWith('\n') ? '\n' : '';
    const previous = parsed.version;
    parsed.version = expectedVersion;
    fs.writeFileSync(filePath, `${JSON.stringify(parsed, null, indent)}${trailingNewline}`, 'utf8');
    report.updated.push(`${label} (${previous} -> ${expectedVersion})`);
  } else {
    report.mismatches.push(`${label}: found "${parsed.version}", expected "${expectedVersion}"`);
  }
}

function syncPyprojectToml(filePath, expectedVersion, mode, report) {
  const label = rel(filePath);
  if (!fs.existsSync(filePath)) {
    report.skipped.push(`${label} (not present)`);
    return;
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const eol = raw.includes('\r\n') ? '\r\n' : '\n';

  let inProject = false;
  let idx = -1;
  let current = null;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^\s*\[project\]\s*(?:#.*)?$/.test(line)) {
      inProject = true;
      continue;
    }
    if (inProject && /^\s*\[/.test(line)) break;
    if (inProject) {
      const m = line.match(/^(\s*version\s*=\s*)(["'])([^"']+)\2(.*)$/);
      if (m) {
        idx = i;
        current = m[3];
        break;
      }
    }
  }

  if (idx === -1) {
    report.mismatches.push(`${label}: could not find [project] version field`);
    return;
  }
  if (current === expectedVersion) {
    report.ok.push(`${label} (${current})`);
    return;
  }
  if (mode === 'write') {
    lines[idx] = lines[idx].replace(/^(\s*version\s*=\s*)(["'])([^"']+)\2(.*)$/, `$1$2${expectedVersion}$2$4`);
    fs.writeFileSync(filePath, lines.join(eol), 'utf8');
    report.updated.push(`${label} (${current} -> ${expectedVersion})`);
  } else {
    report.mismatches.push(`${label}: found "${current}", expected "${expectedVersion}"`);
  }
}

function syncOpenApiYaml(filePath, expectedVersion, mode, report) {
  const label = rel(filePath);
  if (!fs.existsSync(filePath)) {
    report.skipped.push(`${label} (not present)`);
    return;
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const eol = raw.includes('\r\n') ? '\r\n' : '\n';

  let inInfoBlock = false;
  let versionLineIdx = -1;
  let currentVersion = null;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^info:\s*(?:#.*)?$/.test(line)) {
      inInfoBlock = true;
      continue;
    }
    if (inInfoBlock) {
      if (line.trim() !== '' && !line.trimStart().startsWith('#') && !/^[ \t]/.test(line)) {
        break;
      }
      const m = line.match(/^([ \t]+version:\s*)(["']?)([^"'\s#]+)(\2.*)$/);
      if (m) {
        versionLineIdx = i;
        currentVersion = m[3];
        break;
      }
    }
  }

  if (versionLineIdx === -1) {
    report.mismatches.push(`${label}: could not find info.version field`);
    return;
  }
  if (currentVersion === expectedVersion) {
    report.ok.push(`${label} (info.version=${currentVersion})`);
    return;
  }
  if (mode === 'write') {
    lines[versionLineIdx] = lines[versionLineIdx].replace(
      /^([ \t]+version:\s*)(["']?)([^"'\s#]+)(\2.*)$/,
      `$1$2${expectedVersion}$4`
    );
    fs.writeFileSync(filePath, lines.join(eol), 'utf8');
    report.updated.push(`${label} (info.version ${currentVersion} -> ${expectedVersion})`);
  } else {
    report.mismatches.push(`${label}: info.version found "${currentVersion}", expected "${expectedVersion}"`);
  }
}

function syncHtmlMarkers(filePath, expectedVersion, mode, report) {
  const label = rel(filePath);
  const raw = fs.readFileSync(filePath, 'utf8');
  let updated = raw;
  let foundMarkers = 0;
  const localMismatches = [];

  // 1. <meta name="ssanj-version" content="X.Y.Z">
  updated = updated.replace(/<meta\b[^>]*>/gi, (tag) => {
    if (!/\bname\s*=\s*(["'])ssanj-version\1/i.test(tag)) return tag;
    const contentMatch = tag.match(/\bcontent\s*=\s*(["'])([^"']*)\1/i);
    if (!contentMatch) {
      localMismatches.push(`${label}: <meta name="ssanj-version"> missing content attribute`);
      return tag;
    }
    foundMarkers += 1;
    const quote = contentMatch[1];
    const current = contentMatch[2].trim();
    if (current === expectedVersion) return tag;
    localMismatches.push(`${label}: meta ssanj-version found "${current}", expected "${expectedVersion}"`);
    return tag.replace(contentMatch[0], `content=${quote}${expectedVersion}${quote}`);
  });

  // 2. data-ssanj-version="vX.Y.Z" or "X.Y.Z"
  updated = updated.replace(/(\bdata-ssanj-version\s*=\s*)(["'])(v?)([^"']+)\2/gi, (full, prefix, quote, vPrefix, val) => {
    const trimmed = val.trim();
    if (!SEMVER_RE.test(trimmed)) return full;
    foundMarkers += 1;
    if (trimmed === expectedVersion) return full;
    localMismatches.push(
      `${label}: data-ssanj-version attribute found "${vPrefix}${trimmed}", expected "${vPrefix}${expectedVersion}"`
    );
    return `${prefix}${quote}${vPrefix}${expectedVersion}${quote}`;
  });

  // 3. Text release marker inside element carrying data-ssanj-version
  updated = updated.replace(
    /(<([a-zA-Z][\w-]*)\b[^>]*\bdata-ssanj-version(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?[^>]*>)([^<]*)(<\/\2>)/gi,
    (full, openTag, _tagName, innerText, closeTag) => {
      if (!INLINE_SEMVER_RE.test(innerText)) return full;
      const matches = [...innerText.matchAll(INLINE_VERSION_RE)];
      if (matches.length === 0) return full;
      for (const match of matches) {
        foundMarkers += 1;
        if (match[2] !== expectedVersion) {
          localMismatches.push(
            `${label}: data-ssanj-version marker found "${match[1]}${match[2]}", expected "${match[1]}${expectedVersion}"`
          );
        }
      }
      const changedText = innerText.replace(INLINE_VERSION_RE, (_m, vPrefix) => `${vPrefix}${expectedVersion}`);
      return `${openTag}${changedText}${closeTag}`;
    }
  );

  if (foundMarkers === 0 && localMismatches.length === 0) {
    report.skipped.push(`${label} (no ssanj-version or data-ssanj-version markers)`);
    return;
  }
  if (localMismatches.length === 0) {
    report.ok.push(`${label} (${foundMarkers} marker${foundMarkers === 1 ? '' : 's'})`);
    return;
  }
  if (mode === 'write' && updated !== raw) {
    fs.writeFileSync(filePath, updated, 'utf8');
    report.updated.push(`${label} (${localMismatches.length} marker${localMismatches.length === 1 ? '' : 's'} updated)`);
    for (const msg of localMismatches) {
      if (msg.includes('missing content attribute')) report.mismatches.push(msg);
    }
  } else {
    report.mismatches.push(...localMismatches);
  }
}

function syncRegexPatterns(filePath, expectedVersion, patterns, mode, report) {
  const label = rel(filePath);
  if (!fs.existsSync(filePath)) {
    report.skipped.push(`${label} (not present)`);
    return;
  }

  const raw = fs.readFileSync(filePath, 'utf8');
  let updated = raw;
  let totalMatches = 0;
  const localMismatches = [];

  for (const { re, name, replace } of patterns) {
    updated = updated.replace(re, (...args) => {
      const current = args[2];
      totalMatches += 1;
      if (current === expectedVersion) return args[0];
      localMismatches.push(`${label}: ${name} found "${current}", expected "${expectedVersion}"`);
      return replace(expectedVersion, ...args);
    });
  }

  if (totalMatches === 0) {
    report.skipped.push(`${label} (no matching version markers)`);
    return;
  }
  if (localMismatches.length === 0) {
    report.ok.push(`${label} (${totalMatches} marker${totalMatches === 1 ? '' : 's'})`);
    return;
  }
  if (mode === 'write' && updated !== raw) {
    fs.writeFileSync(filePath, updated, 'utf8');
    report.updated.push(`${label} (${localMismatches.length} marker${localMismatches.length === 1 ? '' : 's'} updated)`);
  } else {
    report.mismatches.push(...localMismatches);
  }
}

function applyDomainCutover(domain, { updateEmails = false } = {}) {
  const siteCfgPath = path.join(ROOT, 'site.config.json');
  const prevCfg = readSiteConfig();
  const nextBaseUrl = `https://${domain}`;
  const nextPilotApiUrl = `https://api.${domain}/v1/pilot/request`;
  const updatedFiles = [];
  const skippedFiles = [];

  // 1. Write docs/CNAME
  const docsDir = path.join(ROOT, 'docs');
  fs.mkdirSync(docsDir, { recursive: true });
  const cnamePath = path.join(docsDir, 'CNAME');
  fs.writeFileSync(cnamePath, `${domain}\n`, 'utf8');
  updatedFiles.push(rel(cnamePath));

  // 2. Update site.config.json (only switch mailboxes when --update-emails is explicitly passed)
  const nextContactEmail = updateEmails ? `hello@${domain}` : prevCfg.contactEmail;
  const nextSecurityEmail = updateEmails ? `security@${domain}` : prevCfg.securityEmail;
  const nextLegalEmail = updateEmails ? `legal@${domain}` : prevCfg.legalEmail;
  const nextCfg = {
    siteBaseUrl: nextBaseUrl,
    pilotApiUrl: nextPilotApiUrl,
    contactEmail: nextContactEmail,
    securityEmail: nextSecurityEmail,
    legalEmail: nextLegalEmail,
    customDomainConfigured: true,
  };
  fs.writeFileSync(siteCfgPath, `${JSON.stringify(nextCfg, null, 2)}\n`, 'utf8');
  updatedFiles.push(rel(siteCfgPath));

  // Build candidate source URLs to rewrite cleanly
  const oldUrls = [...new Set([prevCfg.siteBaseUrl, DEFAULT_GH_PAGES_URL].filter((u) => u && u !== nextBaseUrl))];

  function replaceBaseUrlsInFile(filePath) {
    const label = rel(filePath);
    if (!fs.existsSync(filePath)) {
      skippedFiles.push(label);
      return;
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    let next = raw;
    for (const oldUrl of oldUrls) {
      next = next.replaceAll(oldUrl, nextBaseUrl);
    }
    if (next !== raw) {
      fs.writeFileSync(filePath, next, 'utf8');
      updatedFiles.push(label);
    }
  }

  // 3. docs/*.html, docs/robots.txt, docs/sitemap.xml, install.sh
  if (fs.existsSync(docsDir)) {
    const htmlEntries = fs
      .readdirSync(docsDir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.toLowerCase().endsWith('.html'))
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of htmlEntries) {
      replaceBaseUrlsInFile(path.join(docsDir, entry.name));
    }
  }
  replaceBaseUrlsInFile(path.join(docsDir, 'robots.txt'));
  replaceBaseUrlsInFile(path.join(docsDir, 'sitemap.xml'));
  replaceBaseUrlsInFile(path.join(ROOT, 'install.sh'));
  replaceBaseUrlsInFile(path.join(docsDir, 'install.sh'));

  console.log(`SSANJ Code custom domain cutover complete -> ${nextBaseUrl}`);
  console.log(`  Pilot API URL: ${nextPilotApiUrl}`);
  console.log(`  Emails:        ${updateEmails ? `updated (${nextContactEmail}, ${nextSecurityEmail}, ${nextLegalEmail})` : `preserved (${prevCfg.contactEmail})`}`);
  console.log(`  Updated (${updatedFiles.length}):`);
  for (const f of updatedFiles) console.log(`    [updated] ${f}`);
  if (skippedFiles.length > 0) {
    console.log(`  Skipped (${skippedFiles.length}):`);
    for (const f of skippedFiles) console.log(`    [skip] ${f}`);
  }
}

function main() {
  const { mode, domain, updateEmails } = parseArgs(process.argv.slice(2));

  if (mode === 'domain') {
    applyDomainCutover(domain, { updateEmails });
    return;
  }

  const version = readCanonicalVersion();
  const siteConfig = readSiteConfig();

  const report = {
    ok: [],
    updated: [],
    skipped: [],
    mismatches: [],
  };

  // Root & VS Code extension manifests
  syncJsonManifest(path.join(ROOT, 'package.json'), version, mode, report);
  syncJsonManifest(path.join(ROOT, 'extensions', 'ssanj-vscode', 'package.json'), version, mode, report);

  // Workspace packages/*/package.json
  const packagesDir = path.join(ROOT, 'packages');
  if (fs.existsSync(packagesDir)) {
    const entries = fs.readdirSync(packagesDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const pkgManifest = path.join(packagesDir, entry.name, 'package.json');
      if (fs.existsSync(pkgManifest)) {
        syncJsonManifest(pkgManifest, version, mode, report);
      }
    }
  } else {
    report.skipped.push('packages/ (directory not present)');
  }

  // Python SDK pyproject.toml
  syncPyprojectToml(path.join(ROOT, 'packages', 'ssanj-sdk-py', 'pyproject.toml'), version, mode, report);

  // OpenAPI schema info.version
  syncOpenApiYaml(path.join(ROOT, 'schemas', 'openapi.yaml'), version, mode, report);

  // docs/*.html (meta ssanj-version + data-ssanj-version)
  const docsDir = path.join(ROOT, 'docs');
  if (fs.existsSync(docsDir)) {
    const htmlFiles = fs
      .readdirSync(docsDir, { withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.toLowerCase().endsWith('.html'))
      .sort((a, b) => a.name.localeCompare(b.name));
    if (htmlFiles.length === 0) {
      report.skipped.push('docs/*.html (no HTML files present)');
    } else {
      for (const entry of htmlFiles) {
        syncHtmlMarkers(path.join(docsDir, entry.name), version, mode, report);
      }
    }
  } else {
    report.skipped.push('docs/ (directory not present)');
  }

  // cli/ssanj-tui.mjs version markers
  syncRegexPatterns(
    path.join(ROOT, 'cli', 'ssanj-tui.mjs'),
    version,
    [
      {
        name: 'TUI banner/label',
        re: /(SSANJ Code v)(\d+\.\d+\.\d+)/g,
        replace: (v, _full, p1) => `${p1}${v}`,
      },
      {
        name: 'toolVersions.tui',
        re: /(tui:\s*")(\d+\.\d+\.\d+)(")/g,
        replace: (v, _full, p1, _cur, p3) => `${p1}${v}${p3}`,
      },
      {
        name: 'CLI --version output',
        re: /(ssanj-code )(\d+\.\d+\.\d+)/g,
        replace: (v, _full, p1) => `${p1}${v}`,
      },
      {
        name: 'cli identifier',
        re: /(cli:\s*"ssanj-code-)(\d+\.\d+\.\d+)(")/g,
        replace: (v, _full, p1, _cur, p3) => `${p1}${v}${p3}`,
      },
    ],
    mode,
    report
  );

  // cli/ssanj-unified.mjs banner
  syncRegexPatterns(
    path.join(ROOT, 'cli', 'ssanj-unified.mjs'),
    version,
    [
      {
        name: 'unified CLI banner',
        re: /(SSANJ Code v)(\d+\.\d+\.\d+)/g,
        replace: (v, _full, p1) => `${p1}${v}`,
      },
    ],
    mode,
    report
  );

  // install.sh default version
  syncRegexPatterns(
    path.join(ROOT, 'install.sh'),
    version,
    [
      {
        name: 'install.sh version default',
        re: /((?:DEFAULT_VERSION|SSANJ_VERSION|VERSION)=["']?(?:\$\{[^}]+:-)?)(v?\d+\.\d+\.\d+)/g,
        replace: (v, _full, p1, cur) => `${p1}${cur.startsWith('v') ? `v${v}` : v}`,
      },
    ],
    mode,
    report
  );

  // packaging/homebrew/ssanj.rb
  syncRegexPatterns(
    path.join(ROOT, 'packaging', 'homebrew', 'ssanj.rb'),
    version,
    [
      {
        name: 'Homebrew formula version',
        re: /(^[ \t]*version\s+["'])(\d+\.\d+\.\d+)(["'])/gm,
        replace: (v, _full, p1, _cur, p3) => `${p1}${v}${p3}`,
      },
    ],
    mode,
    report
  );

  console.log(`SSANJ Code version sync (${mode}) — canonical VERSION: ${version}`);
  console.log(`  site.config: ${siteConfig.siteBaseUrl} (customDomainConfigured=${siteConfig.customDomainConfigured})`);
  console.log(`  OK:          ${report.ok.length}`);
  console.log(`  Updated:     ${report.updated.length}`);
  console.log(`  Skipped:     ${report.skipped.length}`);
  console.log(`  Mismatches:  ${report.mismatches.length}`);

  if (report.ok.length > 0) {
    console.log('\nIn sync:');
    for (const item of report.ok) console.log(`  [ok] ${item}`);
  }
  if (report.updated.length > 0) {
    console.log('\nUpdated:');
    for (const item of report.updated) console.log(`  [updated] ${item}`);
  }
  if (report.skipped.length > 0) {
    console.log('\nSkipped:');
    for (const item of report.skipped) console.log(`  [skip] ${item}`);
  }
  if (report.mismatches.length > 0) {
    console.error('\nMismatches:');
    for (const item of report.mismatches) console.error(`  [mismatch] ${item}`);
    process.exit(1);
  }
}

main();
