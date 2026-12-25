import fs from 'node:fs';
import path from 'node:path';

const SENSITIVE_PATH_PATTERNS = {
  authCryptoSession: [
    /(?:^|\/)(?:auth|authentication|authorization|oauth|oidc|sso|saml|jwt|sessions?|crypto|cryptography|kms|secrets?|credentials?|certs?|certificates?|tls|ssl|vault|passkey|webauthn|rbac|acl|iam|login|logout|signin|signup|password|passwd|mfa|totp|2fa|hmac|signing|ed25519|ssh|pgp|gpg)(?:\/|[._-]|$)/i,
    /(?:^|\/)keys?(?:\/|$)/i,
    /(?:^|\/)(?:private|signing|secret|master|api)[._-]?keys?(?:[._/-]|$)/i,
    /\.(?:pem|key|p12|pfx)$/i,
  ],
  billingPayment: [
    /(?:^|\/)(?:billing|payments?|stripe|paypal|paddle|braintree|adyen|checkout|invoices?|subscriptions?|pricing|ledger|refunds?|payouts?|charges?|wallet|entitlements?)(?:\/|[._-]|$)/i,
  ],
  dbSchemaMigrations: [
    /(?:^|\/)(?:migrations?|migrate|schemas?|prisma|drizzle|typeorm|sequelize|knex|alembic|flyway|liquibase|sql)(?:\/|[._-]|$)/i,
    /\.(?:sql|prisma)$/i,
    /(?:^|\/)db(?:\/|$).*(?:schema|migrat|seed|table)/i,
  ],
  protectedTestCi: [
    /(?:^|\/)(?:tests?|__tests__)(?:\/|$)/i,
    /\.(?:test|spec)\.[^/]+$/i,
    /(?:^|\/)\.github\/workflows(?:\/|$)/i,
    /(?:^|\/)\.gitlab-ci\.yml$/i,
    /(?:^|\/)ssanj\.policy\.ya?ml$/i,
  ],
};

const RUNTIME_PACKAGE_SECTIONS = new Set([
  'dependencies',
  'optionalDependencies',
  'peerDependencies',
]);

const CODE_FILE_RE = /\.(?:[cm]?[jt]sx?|py|go|rs)$/i;
const MULTI_SEGMENT_ROOTS = new Set(['packages', 'apps', 'extensions', 'libs']);

const TIER_LABELS = {
  RED: 'RED — Senior Review Required',
  YELLOW: 'YELLOW — Standard Review',
  GREEN: 'GREEN — Auto-Merge Eligible',
};

function normalizePath(filePath) {
  return String(filePath ?? '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/^[ab]\//, '');
}

function unquoteDiffPath(raw) {
  const trimmed = String(raw ?? '').trim();
  if (trimmed === '/dev/null') return null;
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return normalizePath(trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
  }
  return normalizePath(trimmed);
}

function uniqueSorted(items) {
  return [...new Set(items.filter(Boolean))].sort((a, b) => a.localeCompare(b));
}

function parseUnifiedDiff(diffText) {
  const files = [];
  if (typeof diffText !== 'string' || diffText.trim().length === 0) {
    return files;
  }

  const lines = diffText.split(/\r?\n/);
  let current = null;
  let pendingOld = null;
  let pendingNew = null;

  const startFile = (filePath) => {
    current = {
      path: filePath,
      addedLines: [],
      removedLines: [],
      hunks: [],
    };
    files.push(current);
  };

  let currentHunk = null;

  for (const line of lines) {
    if (line.startsWith('diff --git ')) {
      pendingOld = null;
      pendingNew = null;
      currentHunk = null;
      const match = line.match(/^diff --git ("?(?:\\.|[^" ])+"?) ("?(?:\\.|[^" ])+"?)$/);
      if (match) {
        const bPath = unquoteDiffPath(match[2]);
        const aPath = unquoteDiffPath(match[1]);
        startFile(bPath ?? aPath ?? '');
      } else {
        startFile('');
      }
      continue;
    }

    if (line.startsWith('rename from ')) {
      pendingOld = normalizePath(line.slice('rename from '.length));
      continue;
    }

    if (line.startsWith('rename to ')) {
      pendingNew = normalizePath(line.slice('rename to '.length));
      if (current) {
        current.path = pendingNew || pendingOld || current.path;
      }
      continue;
    }

    if (line.startsWith('--- ')) {
      pendingOld = unquoteDiffPath(line.slice(4));
      if (!current && pendingOld) {
        startFile(pendingOld);
      }
      continue;
    }

    if (line.startsWith('+++ ')) {
      pendingNew = unquoteDiffPath(line.slice(4));
      const resolvedPath = pendingNew ?? pendingOld ?? '';
      if (!current) {
        startFile(resolvedPath);
      } else if (resolvedPath) {
        current.path = resolvedPath;
      }
      continue;
    }

    if (line.startsWith('@@')) {
      if (!current) {
        startFile(pendingNew ?? pendingOld ?? '');
      }
      currentHunk = { lines: [] };
      current.hunks.push(currentHunk);
      continue;
    }

    if (!current || !currentHunk) continue;

    if (line.startsWith('\\')) continue;
    if (line.startsWith('+')) {
      const content = line.slice(1);
      current.addedLines.push(content);
      currentHunk.lines.push({ kind: 'add', text: content });
    } else if (line.startsWith('-')) {
      const content = line.slice(1);
      current.removedLines.push(content);
      currentHunk.lines.push({ kind: 'del', text: content });
    } else if (line.startsWith(' ')) {
      currentHunk.lines.push({ kind: 'ctx', text: line.slice(1) });
    }
  }

  return files.filter((file) => file.path);
}

function getTopLevelModule(filePath) {
  const normalized = normalizePath(filePath);
  if (!normalized) return '(unknown)';
  const segments = normalized.split('/').filter(Boolean);
  if (segments.length <= 1) return '(root)';
  if (MULTI_SEGMENT_ROOTS.has(segments[0]) && segments.length >= 3) {
    return `${segments[0]}/${segments[1]}`;
  }
  return segments[0];
}

function extractExportsFromLine(line, filePath) {
  const exportsFound = [];
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
    return exportsFound;
  }

  if (/\.(?:[cm]?[jt]sx?)$/i.test(filePath)) {
    const decl = trimmed.match(
      /^export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|class|const|let|var|interface|type|enum)\s+([A-Za-z_$][\w$]*)/
    );
    if (decl) exportsFound.push(decl[1]);

    const namedList = trimmed.match(/^export\s+(?:type\s+)?\{([^}]+)\}/);
    if (namedList) {
      for (const part of namedList[1].split(',')) {
        const cleaned = part.trim().replace(/^type\s+/, '');
        if (!cleaned) continue;
        const asMatch = cleaned.match(/\bas\s+([A-Za-z_$][\w$]*)$/);
        exportsFound.push(asMatch ? asMatch[1] : cleaned);
      }
    }

    const cjsNamed = trimmed.match(/^(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=/);
    if (cjsNamed) exportsFound.push(cjsNamed[1]);

    if (/^export\s+default\b/.test(trimmed) && !decl) {
      exportsFound.push('default');
    }
    return exportsFound;
  }

  if (/\.py$/i.test(filePath) && line === line.trimStart()) {
    const pyDecl = trimmed.match(/^(?:async\s+)?(?:def|class)\s+([A-Za-z][A-Za-z0-9_]*)\b/);
    if (pyDecl && !pyDecl[1].startsWith('_')) {
      exportsFound.push(pyDecl[1]);
    }
    return exportsFound;
  }

  if (/\.go$/i.test(filePath)) {
    const goDecl = trimmed.match(/^(?:func(?:\s*\([^)]+\))?|type)\s+([A-Z][A-Za-z0-9_]*)\b/);
    if (goDecl) exportsFound.push(goDecl[1]);
    return exportsFound;
  }

  if (/\.rs$/i.test(filePath)) {
    const rsDecl = trimmed.match(
      /^pub(?:\([^)]*\))?\s+(?:async\s+)?(?:fn|struct|enum|trait|const|type|mod)\s+([A-Za-z_][A-Za-z0-9_]*)\b/
    );
    if (rsDecl) exportsFound.push(rsDecl[1]);
  }

  return exportsFound;
}

function parsePackageJsonDependencies(fileEntry) {
  const addedMap = new Map();
  const removedMap = new Map();
  const depSections = new Set([
    'dependencies',
    'devDependencies',
    'optionalDependencies',
    'peerDependencies',
  ]);

  for (const hunk of fileEntry.hunks) {
    let activeSection = null;
    let sectionDepth = 0;

    for (const item of hunk.lines) {
      const text = item.text;
      const sectionOpen = text.match(/^\s*"([A-Za-z]+Dependencies|dependencies)"\s*:\s*\{/);
      if (sectionOpen && depSections.has(sectionOpen[1])) {
        activeSection = sectionOpen[1];
        sectionDepth = 1;
        continue;
      }

      if (activeSection) {
        const entryMatch = text.match(/^\s*"([^"]+)"\s*:\s*"([^"]+)"\s*,?\s*$/);
        if (entryMatch && sectionDepth === 1) {
          const [, name, version] = entryMatch;
          const record = {
            file: fileEntry.path,
            name,
            version,
            section: activeSection,
            runtime: RUNTIME_PACKAGE_SECTIONS.has(activeSection),
          };
          const key = `${activeSection}:${name}`;
          if (item.kind === 'add') addedMap.set(key, record);
          if (item.kind === 'del') removedMap.set(key, record);
        }

        for (const ch of text) {
          if (ch === '{') sectionDepth += 1;
          else if (ch === '}') sectionDepth -= 1;
        }
        if (sectionDepth <= 0) {
          activeSection = null;
          sectionDepth = 0;
        }
      }
    }
  }

  return { addedMap, removedMap };
}

function normalizePyDepName(spec) {
  const match = String(spec ?? '').trim().match(/^([A-Za-z0-9][A-Za-z0-9._-]*)/);
  return match ? match[1].toLowerCase().replace(/[._-]+/g, '-') : null;
}

function parsePyprojectDependencies(fileEntry) {
  const addedMap = new Map();
  const removedMap = new Map();

  for (const hunk of fileEntry.hunks) {
    let activeSection = '';
    let inDepsArray = false;

    for (const item of hunk.lines) {
      const text = item.text;
      const trimmed = text.trim();

      const headerMatch = trimmed.match(/^\[([^\]]+)\]$/);
      if (headerMatch) {
        activeSection = headerMatch[1].trim();
        inDepsArray = false;
        continue;
      }

      if (activeSection === 'project' && /^dependencies\s*=\s*\[/.test(trimmed)) {
        inDepsArray = !trimmed.includes(']');
        const inlineItems = [...trimmed.matchAll(/["']([^"']+)["']/g)].map((m) => m[1]);
        for (const spec of inlineItems) {
          const name = normalizePyDepName(spec);
          if (!name) continue;
          const key = `project.dependencies:${name}`;
          const rec = {
            file: fileEntry.path,
            name,
            version: spec,
            section: 'project.dependencies',
            runtime: true,
          };
          if (item.kind === 'add') addedMap.set(key, rec);
          if (item.kind === 'del') removedMap.set(key, rec);
        }
        continue;
      }

      if (inDepsArray) {
        if (trimmed.startsWith(']')) {
          inDepsArray = false;
          continue;
        }
        const quoted = trimmed.match(/^["']([^"']+)["']/);
        if (quoted) {
          const spec = quoted[1];
          const name = normalizePyDepName(spec);
          if (name) {
            const key = `project.dependencies:${name}`;
            const rec = {
              file: fileEntry.path,
              name,
              version: spec,
              section: 'project.dependencies',
              runtime: true,
            };
            if (item.kind === 'add') addedMap.set(key, rec);
            if (item.kind === 'del') removedMap.set(key, rec);
          }
        }
        continue;
      }

      if (activeSection === 'tool.poetry.dependencies' || activeSection === 'project.optional-dependencies') {
        const kv = trimmed.match(/^([A-Za-z0-9._-]+)\s*=\s*(.+)$/);
        if (kv && kv[1].toLowerCase() !== 'python') {
          const name = normalizePyDepName(kv[1]);
          if (name) {
            const key = `${activeSection}:${name}`;
            const rec = {
              file: fileEntry.path,
              name,
              version: kv[2].trim(),
              section: activeSection,
              runtime: activeSection === 'tool.poetry.dependencies',
            };
            if (item.kind === 'add') addedMap.set(key, rec);
            if (item.kind === 'del') removedMap.set(key, rec);
          }
        }
      }
    }
  }

  return { addedMap, removedMap };
}

function finalizeDependencyDiff(addedMap, removedMap) {
  const added = [];
  const removed = [];
  const updated = [];

  for (const [key, rec] of addedMap.entries()) {
    if (removedMap.has(key)) {
      const prev = removedMap.get(key);
      if (prev.version !== rec.version) {
        updated.push({
          file: rec.file,
          name: rec.name,
          from: prev.version,
          to: rec.version,
          section: rec.section,
          runtime: rec.runtime,
        });
      }
    } else {
      added.push(rec);
    }
  }

  for (const [key, rec] of removedMap.entries()) {
    if (!addedMap.has(key)) {
      removed.push(rec);
    }
  }

  return { added, removed, updated };
}

function parseAuditJsonl(auditJsonl) {
  if (Array.isArray(auditJsonl)) {
    return { events: auditJsonl.filter((item) => item && typeof item === 'object'), malformedLines: 0 };
  }
  if (typeof auditJsonl !== 'string' || auditJsonl.trim().length === 0) {
    return { events: [], malformedLines: 0 };
  }

  const events = [];
  let malformedLines = 0;
  for (const rawLine of auditJsonl.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed === 'object') {
        events.push(parsed);
      } else {
        malformedLines += 1;
      }
    } catch {
      malformedLines += 1;
    }
  }
  return { events, malformedLines };
}

function collectEgressSignals({ auditEvents, report, explicitBlocked, explicitNew }) {
  const allowedHosts = new Set();
  const blockedHosts = new Set();
  const newHosts = new Set();

  const allowlistConfigured = Array.isArray(report?.allowHosts)
    ? report.allowHosts
    : Array.isArray(report?.allowedHosts)
      ? report.allowedHosts
      : Array.isArray(report?.egressAllowlist)
        ? report.egressAllowlist
        : null;
  const allowlistSet = allowlistConfigured
    ? new Set(allowlistConfigured.map((h) => String(h).trim().toLowerCase()).filter(Boolean))
    : null;

  const inspectEntry = (entry) => {
    if (!entry) return;
    if (typeof entry === 'string') {
      const host = entry.trim().toLowerCase();
      if (host) allowedHosts.add(host);
      return;
    }
    if (typeof entry !== 'object') return;
    const host = String(entry.host ?? entry.domain ?? '').trim().toLowerCase();
    if (!host) return;
    const blocked = entry.allowed === false || entry.status === 403 || entry.blocked === true;
    if (blocked) {
      blockedHosts.add(host);
    } else {
      allowedHosts.add(host);
      if (entry.isNew === true || (allowlistSet !== null && !allowlistSet.has(host))) {
        newHosts.add(host);
      }
    }
  };

  for (const ev of auditEvents) {
    const log = ev.egress_log ?? ev.egressLog;
    if (Array.isArray(log)) {
      for (const entry of log) inspectEntry(entry);
    }
  }

  const reportLog = report?.egressLog ?? report?.egress_log;
  if (Array.isArray(reportLog)) {
    for (const entry of reportLog) inspectEntry(entry);
  }

  if (report?.egress && typeof report.egress === 'object' && !Array.isArray(report.egress)) {
    if (Array.isArray(report.egress.allowed)) {
      for (const h of report.egress.allowed) inspectEntry(h);
    }
    if (Array.isArray(report.egress.blocked)) {
      for (const h of report.egress.blocked) {
        const host = typeof h === 'string' ? h : h?.host ?? h?.domain;
        if (host) blockedHosts.add(String(host).trim().toLowerCase());
      }
    }
    if (Array.isArray(report.egress.newDomains)) {
      for (const h of report.egress.newDomains) {
        const host = typeof h === 'string' ? h : h?.host ?? h?.domain;
        if (host) newHosts.add(String(host).trim().toLowerCase());
      }
    }
  }

  if (Array.isArray(report?.newEgressDomains)) {
    for (const h of report.newEgressDomains) {
      if (h) newHosts.add(String(h).trim().toLowerCase());
    }
  }
  if (Array.isArray(explicitBlocked)) {
    for (const h of explicitBlocked) {
      if (h) blockedHosts.add(String(h).trim().toLowerCase());
    }
  }
  if (Array.isArray(explicitNew)) {
    for (const h of explicitNew) {
      if (h) newHosts.add(String(h).trim().toLowerCase());
    }
  }

  return {
    allowed: uniqueSorted([...allowedHosts]),
    blocked: uniqueSorted([...blockedHosts]),
    newDomains: uniqueSorted([...newHosts]),
  };
}

function resolveAdversarialStatus({ input, report, auditEvents }) {
  const explicit =
    input?.adversarial_status ??
    input?.adversarialStatus ??
    report?.adversarial_status ??
    report?.adversarialStatus ??
    report?.adversarial?.status ??
    null;

  if (typeof explicit === 'string' && explicit.trim()) {
    const normalized = explicit.trim().toUpperCase();
    if (normalized === 'WARNING') return 'WARN';
    if (normalized === 'PASSED') return 'PASS';
    if (normalized === 'FAILED') return 'FAIL';
    return normalized;
  }

  for (const ev of auditEvents) {
    if (typeof ev.adversarial_status === 'string' && ev.adversarial_status.trim()) {
      return ev.adversarial_status.trim().toUpperCase();
    }
    if (ev.ast_verdict?.allowed === false) {
      return 'FAIL';
    }
  }

  if (report?.ast?.allowed === false || report?.reason === 'ast_policy_violation') {
    return 'FAIL';
  }

  if (report?.ast?.allowed === true) {
    return 'PASS';
  }

  return 'UNCHECKED';
}

function classifySensitivePaths(files) {
  const matched = {
    authCryptoSession: [],
    billingPayment: [],
    dbSchemaMigrations: [],
    protectedTestCi: [],
  };

  for (const rawFile of files) {
    const file = normalizePath(rawFile);
    if (!file) continue;
    for (const [category, patterns] of Object.entries(SENSITIVE_PATH_PATTERNS)) {
      if (patterns.some((re) => re.test(file))) {
        matched[category].push(file);
      }
    }
  }

  for (const category of Object.keys(matched)) {
    matched[category] = uniqueSorted(matched[category]);
  }
  return matched;
}

/**
 * Extracts touched top-level modules, changed public exports, dependency diffs,
 * and changed line counts from a unified Git diff.
 */
export function extractBlastRadius(input = {}) {
  const normalizedInput = typeof input === 'string' ? { diffText: input } : input ?? {};
  const diffFiles = parseUnifiedDiff(normalizedInput.diffText ?? '');
  const extraFiles = [
    ...(Array.isArray(normalizedInput.files) ? normalizedInput.files : []),
    ...(Array.isArray(normalizedInput.touchedFiles) ? normalizedInput.touchedFiles : []),
  ].map(normalizePath);

  const touchedFiles = uniqueSorted([...diffFiles.map((f) => f.path), ...extraFiles]);
  const touchedModules = uniqueSorted(touchedFiles.map(getTopLevelModule));

  const addedExports = [];
  const removedExports = [];
  const allAddedDeps = [];
  const allRemovedDeps = [];
  const allUpdatedDeps = [];
  let addedLoc = 0;
  let removedLoc = 0;

  for (const fileEntry of diffFiles) {
    addedLoc += fileEntry.addedLines.length;
    removedLoc += fileEntry.removedLines.length;

    if (CODE_FILE_RE.test(fileEntry.path)) {
      for (const line of fileEntry.addedLines) {
        for (const sym of extractExportsFromLine(line, fileEntry.path)) {
          addedExports.push(`${fileEntry.path}:${sym}`);
        }
      }
      for (const line of fileEntry.removedLines) {
        for (const sym of extractExportsFromLine(line, fileEntry.path)) {
          removedExports.push(`${fileEntry.path}:${sym}`);
        }
      }
    }

    if (/(?:^|\/)package\.json$/i.test(fileEntry.path)) {
      const { addedMap, removedMap } = parsePackageJsonDependencies(fileEntry);
      const depDiff = finalizeDependencyDiff(addedMap, removedMap);
      allAddedDeps.push(...depDiff.added);
      allRemovedDeps.push(...depDiff.removed);
      allUpdatedDeps.push(...depDiff.updated);
    } else if (/(?:^|\/)pyproject\.toml$/i.test(fileEntry.path)) {
      const { addedMap, removedMap } = parsePyprojectDependencies(fileEntry);
      const depDiff = finalizeDependencyDiff(addedMap, removedMap);
      allAddedDeps.push(...depDiff.added);
      allRemovedDeps.push(...depDiff.removed);
      allUpdatedDeps.push(...depDiff.updated);
    }
  }

  const changedPublicExports = {
    added: uniqueSorted(addedExports),
    removed: uniqueSorted(removedExports),
    all: uniqueSorted([...addedExports, ...removedExports]),
  };

  return {
    touchedFiles,
    touchedModules,
    changedPublicExports,
    dependencies: {
      added: allAddedDeps,
      removed: allRemovedDeps,
      updated: allUpdatedDeps,
    },
    addedLoc,
    removedLoc,
    changedLoc: addedLoc + removedLoc,
  };
}

/**
 * Deterministically classifies a change into RED, YELLOW, or GREEN review tiers.
 */
export function classifyRiskTier(input = {}) {
  const opts = input ?? {};
  const blast = opts.blastRadius ?? extractBlastRadius({
    diffText: opts.diffText ?? '',
    files: opts.files ?? opts.touchedFiles ?? opts.report?.touchedFiles ?? [],
  });
  const { events: auditEvents } = parseAuditJsonl(opts.auditJsonl ?? '');
  const report = opts.report ?? {};
  const verifyResult = opts.verifyResult ?? null;

  const files = uniqueSorted([
    ...blast.touchedFiles,
    ...(Array.isArray(opts.files) ? opts.files.map(normalizePath) : []),
    ...(Array.isArray(opts.touchedFiles) ? opts.touchedFiles.map(normalizePath) : []),
    ...(Array.isArray(report?.touchedFiles) ? report.touchedFiles.map(normalizePath) : []),
  ]);

  const sensitivePathsTouched = classifySensitivePaths(files);
  const protectedPathsTouched = uniqueSorted([
    ...sensitivePathsTouched.authCryptoSession,
    ...sensitivePathsTouched.billingPayment,
    ...sensitivePathsTouched.dbSchemaMigrations,
    ...sensitivePathsTouched.protectedTestCi,
  ]);

  const runtimeNewDepsFromDiff = blast.dependencies.added
    .filter((dep) => dep.runtime)
    .map((dep) => `${dep.name}@${dep.version} (${dep.file})`);
  const explicitNewDeps = Array.isArray(opts.newDeps ?? opts.addedDependencies)
    ? (opts.newDeps ?? opts.addedDependencies).map(String)
    : [];
  const newDependencies = uniqueSorted([...runtimeNewDepsFromDiff, ...explicitNewDeps]);

  const egress = collectEgressSignals({
    auditEvents,
    report,
    explicitBlocked: opts.egressViolations ?? opts.blockedDomains,
    explicitNew: opts.newOutboundDomains,
  });

  const verifyOk = verifyResult?.ok === true;
  const adversarialStatus = resolveAdversarialStatus({ input: opts, report, auditEvents });
  const changedLoc = Number.isFinite(opts.changedLoc) ? Number(opts.changedLoc) : blast.changedLoc;
  const fileCount = files.length;

  const redReasons = [];
  if (sensitivePathsTouched.authCryptoSession.length > 0) {
    redReasons.push(`Touches auth/crypto/session path(s): ${sensitivePathsTouched.authCryptoSession.join(', ')}`);
  }
  if (sensitivePathsTouched.billingPayment.length > 0) {
    redReasons.push(`Touches billing/payment path(s): ${sensitivePathsTouched.billingPayment.join(', ')}`);
  }
  if (sensitivePathsTouched.dbSchemaMigrations.length > 0) {
    redReasons.push(`Touches DB schema/migration path(s): ${sensitivePathsTouched.dbSchemaMigrations.join(', ')}`);
  }
  if (sensitivePathsTouched.protectedTestCi.length > 0) {
    redReasons.push(`Touches protected test/CI path(s): ${sensitivePathsTouched.protectedTestCi.join(', ')}`);
  }
  if (newDependencies.length > 0) {
    redReasons.push(`Adds new runtime dependency/ies: ${newDependencies.join(', ')}`);
  }
  if (egress.blocked.length > 0) {
    redReasons.push(`Blocked outbound egress domain(s): ${egress.blocked.join(', ')}`);
  }
  if (egress.newDomains.length > 0) {
    redReasons.push(`New outbound egress domain(s): ${egress.newDomains.join(', ')}`);
  }
  if (!verifyOk) {
    redReasons.push('Ed25519 proof verification did not pass (verifyResult.ok !== true)');
  }
  if (adversarialStatus === 'FAIL') {
    redReasons.push('Adversarial AST/mutation gate returned FAIL');
  }

  const yellowReasons = [];
  if (fileCount > 5) {
    yellowReasons.push(`Modifies ${fileCount} files (>5 threshold)`);
  }
  if (changedLoc > 250) {
    yellowReasons.push(`Changes ${changedLoc} LoC (>250 threshold)`);
  }
  if (adversarialStatus === 'WARN') {
    yellowReasons.push('Adversarial AST/mutation gate returned WARN');
  }

  let tier = 'GREEN';
  let reasons = ['Within <=5 files, <=250 LoC, zero sensitive/protected touches, zero new deps, clean egress, and verified proof'];

  if (redReasons.length > 0) {
    tier = 'RED';
    reasons = redReasons;
  } else if (yellowReasons.length > 0) {
    tier = 'YELLOW';
    reasons = yellowReasons;
  }

  return {
    tier,
    label: TIER_LABELS[tier],
    reasons,
    signals: {
      fileCount,
      changedLoc,
      protectedPathsTouched,
      sensitivePathsTouched,
      newDependencies,
      egressAllowed: egress.allowed,
      egressBlocked: egress.blocked,
      egressNew: egress.newDomains,
      verifyOk,
      adversarialStatus,
    },
  };
}

function formatSandboxMode(report) {
  const mode =
    report?.test?.mode ??
    report?.sandbox?.mode ??
    report?.sandboxMode ??
    null;
  const backend =
    report?.test?.backend ??
    report?.sandbox?.backend ??
    null;

  if (mode && backend && backend !== 'unknown') return `${mode} (${backend})`;
  if (mode) return String(mode);
  if (backend) return String(backend);
  return 'unknown';
}

function formatBundleArg(outputDir) {
  if (!outputDir) return '.ssanj-ci-bundle';
  const rel = path.relative(process.cwd(), path.resolve(outputDir));
  if (!rel || rel.startsWith('..')) return String(outputDir);
  return rel;
}

function buildMarkdown({
  risk,
  blastRadius,
  proofStatus,
  proofMeta,
  sandboxMode,
  report,
  malformedAuditLines,
  verifyCommand,
}) {
  const lines = [
    '<!-- ssanj-merge-brief -->',
    '# SSANJ 2-Minute PR Merge Brief',
    '',
    '## 1. Header Badge',
    `- **Risk Tier:** \`${risk.label}\``,
    `- **Ed25519 Proof:** \`${proofStatus}\`${proofMeta}`,
    `- **Sandbox Mode:** \`${sandboxMode}\``,
    '',
    '### Classification Rationale',
    ...risk.reasons.map((r) => `- ${r}`),
    '',
    '## 2. Blast Radius',
    `- **Files Changed:** ${risk.signals.fileCount} (${blastRadius.addedLoc} added / ${blastRadius.removedLoc} removed / ${risk.signals.changedLoc} total LoC)`,
    `- **Top-Level Modules:** ${blastRadius.touchedModules.length > 0 ? blastRadius.touchedModules.map((m) => `\`${m}\``).join(', ') : 'None'}`,
    `- **Changed Public Exports:** ${
      blastRadius.changedPublicExports.all.length > 0
        ? [
            ...(blastRadius.changedPublicExports.added.length > 0
              ? [`Added: ${blastRadius.changedPublicExports.added.map((e) => `\`${e}\``).join(', ')}`]
              : []),
            ...(blastRadius.changedPublicExports.removed.length > 0
              ? [`Removed: ${blastRadius.changedPublicExports.removed.map((e) => `\`${e}\``).join(', ')}`]
              : []),
          ].join(' · ')
        : 'None detected'
    }`,
    `- **Dependencies Added:** ${
      blastRadius.dependencies.added.length > 0
        ? blastRadius.dependencies.added
            .map((d) => `\`${d.name}@${d.version}\` (${d.runtime ? 'runtime' : d.section})`)
            .join(', ')
        : 'None'
    }`,
    `- **Dependencies Removed:** ${
      blastRadius.dependencies.removed.length > 0
        ? blastRadius.dependencies.removed
            .map((d) => `\`${d.name}@${d.version}\` (${d.runtime ? 'runtime' : d.section})`)
            .join(', ')
        : 'None'
    }`,
    ...(blastRadius.dependencies.updated.length > 0
      ? [
          `- **Dependencies Updated:** ${blastRadius.dependencies.updated
            .map((d) => `\`${d.name}\` (\`${d.from}\` -> \`${d.to}\`)`)
            .join(', ')}`,
        ]
      : []),
    '',
    '## 3. Behavioral & Security Summary',
    `- **Egress Allowed:** ${risk.signals.egressAllowed.length > 0 ? risk.signals.egressAllowed.map((h) => `\`${h}\``).join(', ') : 'None observed'}`,
    `- **Egress Blocked:** ${risk.signals.egressBlocked.length > 0 ? risk.signals.egressBlocked.map((h) => `\`${h}\``).join(', ') : 'None'}`,
    `- **Egress New Domains:** ${risk.signals.egressNew.length > 0 ? risk.signals.egressNew.map((h) => `\`${h}\``).join(', ') : 'None'}`,
    `- **Protected / Sensitive Paths Touched:** ${
      risk.signals.protectedPathsTouched.length > 0
        ? risk.signals.protectedPathsTouched.map((p) => `\`${p}\``).join(', ')
        : 'None'
    }`,
    `- **Adversarial AST / Mutation Result:** \`${risk.signals.adversarialStatus}\`${
      Array.isArray(report?.ast?.findings) ? ` (${report.ast.findings.length} finding(s))` : ''
    }`,
    ...(report?.test
      ? [
          `- **Sandboxed Test Exit Code:** \`${report.test.exitCode}\`${report.test.timedOut ? ' (timed out)' : ''}`,
        ]
      : []),
    ...(malformedAuditLines > 0
      ? [`- **Audit Parse Warnings:** ${malformedAuditLines} malformed JSONL line(s) skipped`]
      : []),
    '',
    '## 4. Reproducible Verification Command',
    '```bash',
    verifyCommand,
    '```',
    '',
  ];

  return lines.join('\n');
}

/**
 * Generates the 2-Minute PR Merge Brief (`merge-brief.md` and `merge-brief.json`)
 * and writes both files when `outputDir` is provided.
 */
export function generateMergeBrief({
  diffText = '',
  auditJsonl = '',
  report = {},
  verifyResult = null,
  outputDir,
} = {}) {
  const safeReport = report && typeof report === 'object' ? report : {};
  const { events: auditEvents, malformedLines: malformedAuditLines } = parseAuditJsonl(auditJsonl);
  const blastRadius = extractBlastRadius({
    diffText,
    files: safeReport.touchedFiles ?? [],
  });
  const risk = classifyRiskTier({
    diffText,
    files: blastRadius.touchedFiles,
    auditJsonl: auditEvents,
    report: safeReport,
    verifyResult,
    blastRadius,
  });

  const proofVerified = verifyResult?.ok === true;
  const proofStatus = proofVerified ? 'VERIFIED' : 'FAILED';
  const eventCount = verifyResult?.eventCount ?? safeReport?.proof?.eventCount ?? auditEvents.length;
  const headHash = verifyResult?.headHash ?? safeReport?.proof?.headHash ?? null;
  const keyId = safeReport?.proof?.keyId ?? null;
  const proofParts = [];
  if (Number.isInteger(eventCount)) proofParts.push(`${eventCount} event(s)`);
  if (typeof headHash === 'string' && headHash.length > 0) {
    proofParts.push(`head \`${headHash.slice(0, 12)}\``);
  }
  const proofMeta = proofParts.length > 0 ? ` (${proofParts.join(', ')})` : '';

  const sandboxMode = formatSandboxMode(safeReport);
  const bundleArg = formatBundleArg(outputDir);
  const verifyCommand = `npx @ssanj/verify ${bundleArg}`;

  const markdown = buildMarkdown({
    risk,
    blastRadius,
    proofStatus,
    proofMeta,
    sandboxMode,
    report: safeReport,
    malformedAuditLines,
    verifyCommand,
  });

  const json = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    riskTier: risk.tier,
    riskLabel: risk.label,
    reasons: risk.reasons,
    proof: {
      status: proofStatus,
      verified: proofVerified,
      eventCount,
      headHash,
      keyId,
      malformedAuditLines,
    },
    sandbox: {
      mode: safeReport?.test?.mode ?? safeReport?.sandbox?.mode ?? safeReport?.sandboxMode ?? 'unknown',
      backend: safeReport?.test?.backend ?? safeReport?.sandbox?.backend ?? 'unknown',
      display: sandboxMode,
    },
    blastRadius,
    security: {
      egressAllowed: risk.signals.egressAllowed,
      egressBlocked: risk.signals.egressBlocked,
      egressNew: risk.signals.egressNew,
      protectedPathsTouched: risk.signals.protectedPathsTouched,
      sensitivePathsTouched: risk.signals.sensitivePathsTouched,
      adversarialStatus: risk.signals.adversarialStatus,
      astAllowed: typeof safeReport?.ast?.allowed === 'boolean' ? safeReport.ast.allowed : null,
      astRiskLevel: safeReport?.ast?.riskLevel ?? null,
      astFindingCount: Array.isArray(safeReport?.ast?.findings) ? safeReport.ast.findings.length : 0,
    },
    verifyCommand,
  };

  let outputFiles = null;
  if (outputDir) {
    const resolvedDir = path.resolve(outputDir);
    fs.mkdirSync(resolvedDir, { recursive: true });
    const markdownPath = path.join(resolvedDir, 'merge-brief.md');
    const jsonPath = path.join(resolvedDir, 'merge-brief.json');
    fs.writeFileSync(markdownPath, markdown, 'utf8');
    fs.writeFileSync(jsonPath, `${JSON.stringify(json, null, 2)}\n`, 'utf8');
    outputFiles = { markdownPath, jsonPath };
  }

  return {
    risk,
    blastRadius,
    json,
    markdown,
    outputFiles,
  };
}
