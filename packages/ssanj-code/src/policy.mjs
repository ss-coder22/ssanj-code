// Zero-dependency strict YAML-subset / JSON policy parser & 3-tier risk-adaptive evaluator.
// Strict precedence: hard_deny ALWAYS overrides human_gate and silent_allow;
//                    human_gate ALWAYS overrides silent_allow.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const MAX_POLICY_BYTES = 1024 * 1024;
const MAX_NESTING_DEPTH = 20;
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'fd00:ec2::254',
]);

export const DEFAULT_POLICY = Object.freeze({
  version: 1,
  sandbox: {
    mode: 'auto',
    require_strict: false,
    strip_env: true,
    timeout_ms: 120000,
    block_ast: false,
  },
  tiers: {
    silent_allow: {
      paths: [
        'src/**',
        'lib/**',
        'app/**',
        'packages/**',
        'docs/**',
        'README.md',
      ],
      commands: [
        'node --test *',
        'npm test*',
        'pnpm test*',
        'pytest *',
        'go test *',
        'cargo test *',
        'git status*',
        'git diff*',
        'git log*',
        'ls*',
        'cat *',
        'echo *',
      ],
    },
    hard_deny: {
      paths: [
        '**/.env',
        '**/.env.*',
        '**/*.pem',
        '**/*.key',
        '**/id_rsa*',
        '**/id_ed25519*',
        '~/.ssh/**',
        '~/.aws/**',
        '~/.gnupg/**',
        '.git/hooks/**',
        '/etc/shadow',
      ],
      commands: [
        'rm -rf /',
        'rm -rf ~*',
        'mkfs*',
        'dd if=*',
        'curl * | sh',
        'curl * | bash',
        'wget * | sh',
        'wget * | bash',
        'chmod 777 /*',
        'git push --force*',
        'git push -f *',
        'git reset --hard*',
      ],
      hosts: [
        '169.254.169.254',
        '169.254.170.2',
        'metadata.google.internal',
        'metadata.goog',
        'fd00:ec2::254',
      ],
    },
    human_gate: {
      paths: [
        'tests/**',
        'test/**',
        '__tests__/**',
        '**/__tests__/**',
        '**/*.test.*',
        '**/*.spec.*',
        '.github/workflows/**',
        '.gitlab-ci.yml',
        'ssanj.policy.yaml',
        'ssanj.policy.yml',
        'package.json',
        'package-lock.json',
        'pnpm-lock.yaml',
        'Dockerfile*',
        'docker-compose*.yml',
        'infra/**',
        'terraform/**',
        'migrations/**',
        'PROPRIETARY-EULA.md',
        'SECURITY.md',
      ],
      commands: [
        'npm publish*',
        'git push*',
        'docker push*',
        'kubectl apply*',
        'terraform apply*',
        'sudo *',
      ],
    },
  },
  egress_proxy: {
    allow_hosts: [],
  },
  credentials: {
    broker_enabled: true,
    token_ttl_seconds: 900,
    branch_prefix: 'ssanj/*',
    secret_mappings: {},
  },
});

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function deepClone(value) {
  return JSON.parse(JSON.stringify(value));
}

function assertSafeKey(key, lineNo) {
  if (DANGEROUS_KEYS.has(key)) {
    throw new Error(`Policy YAML error${lineNo ? ` on line ${lineNo}` : ''}: forbidden key "${key}"`);
  }
}

function assertNoDangerousObjectKeys(value, seen = new Set()) {
  if (value === null || typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) assertNoDangerousObjectKeys(item, seen);
    return;
  }
  for (const key of Object.keys(value)) {
    assertSafeKey(key);
    assertNoDangerousObjectKeys(value[key], seen);
  }
}

function stripInlineComment(rawLine) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < rawLine.length; i += 1) {
    const ch = rawLine[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (rawLine[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '#') {
      if (i === 0 || /\s/.test(rawLine[i - 1])) {
        return rawLine.slice(0, i);
      }
    }
  }
  return rawLine;
}

function rejectDangerousToken(rawValue, lineNo) {
  const val = rawValue.trim();
  if (!val) return;
  if (val.startsWith('"') || val.startsWith("'")) return;
  if (/^!{1,2}[^\s]*/.test(val)) {
    throw new Error(`Policy YAML error on line ${lineNo}: YAML tags are forbidden ("${val}")`);
  }
  if (/^&[A-Za-z_][A-Za-z0-9_-]*/.test(val)) {
    throw new Error(`Policy YAML error on line ${lineNo}: YAML anchors are forbidden ("${val}")`);
  }
  if (/^\*[A-Za-z_][A-Za-z0-9_-]*$/.test(val)) {
    throw new Error(`Policy YAML error on line ${lineNo}: YAML aliases are forbidden ("${val}")`);
  }
  if (val === '|' || val === '|-' || val === '|+' || val === '>' || val === '>-' || val === '>+') {
    throw new Error(`Policy YAML error on line ${lineNo}: multiline block scalars are not supported`);
  }
}

function unquoteDouble(str, lineNo) {
  let out = '';
  for (let i = 1; i < str.length - 1; i += 1) {
    const ch = str[i];
    if (ch === '\\') {
      i += 1;
      if (i >= str.length - 1) {
        throw new Error(`Policy YAML error on line ${lineNo}: invalid escape sequence`);
      }
      const next = str[i];
      if (next === '"') out += '"';
      else if (next === '\\') out += '\\';
      else if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 't') out += '\t';
      else if (next === '/') out += '/';
      else throw new Error(`Policy YAML error on line ${lineNo}: unsupported escape "\\${next}"`);
    } else {
      out += ch;
    }
  }
  return out;
}

function parseInlineArray(raw, lineNo, depth) {
  if (depth > MAX_NESTING_DEPTH) {
    throw new Error(`Policy YAML error on line ${lineNo}: nesting depth exceeded`);
  }
  const inner = raw.slice(1, -1).trim();
  if (!inner) return [];
  const items = [];
  let start = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let bracketDepth = 0;

  for (let i = 0; i <= inner.length; i += 1) {
    const ch = i < inner.length ? inner[i] : ',';
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (inner[i + 1] === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (i < inner.length) {
      if (ch === '"') {
        inDouble = true;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        continue;
      }
      if (ch === '[' || ch === '{') {
        bracketDepth += 1;
        continue;
      }
      if (ch === ']' || ch === '}') {
        bracketDepth -= 1;
        if (bracketDepth < 0) {
          throw new Error(`Policy YAML error on line ${lineNo}: unmatched closing bracket`);
        }
        continue;
      }
    }
    if (ch === ',' && bracketDepth === 0) {
      const part = inner.slice(start, i).trim();
      if (part.length === 0) {
        if (i < inner.length) {
          throw new Error(`Policy YAML error on line ${lineNo}: empty item in inline list`);
        }
      } else {
        items.push(parseScalarOrInline(part, lineNo, depth + 1));
      }
      start = i + 1;
    }
  }
  if (inSingle || inDouble || bracketDepth !== 0) {
    throw new Error(`Policy YAML error on line ${lineNo}: unterminated inline list`);
  }
  return items;
}

function parseInlineObject(raw, lineNo, depth) {
  if (depth > MAX_NESTING_DEPTH) {
    throw new Error(`Policy YAML error on line ${lineNo}: nesting depth exceeded`);
  }
  const inner = raw.slice(1, -1).trim();
  if (!inner) return {};
  const obj = {};
  let start = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let bracketDepth = 0;

  for (let i = 0; i <= inner.length; i += 1) {
    const ch = i < inner.length ? inner[i] : ',';
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (inner[i + 1] === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (i < inner.length) {
      if (ch === '"') {
        inDouble = true;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        continue;
      }
      if (ch === '[' || ch === '{') {
        bracketDepth += 1;
        continue;
      }
      if (ch === ']' || ch === '}') {
        bracketDepth -= 1;
        continue;
      }
    }
    if (ch === ',' && bracketDepth === 0) {
      const part = inner.slice(start, i).trim();
      if (part.length > 0) {
        const kv = splitMappingLine(part, lineNo);
        assertSafeKey(kv.key, lineNo);
        if (kv.key === '<<') {
          throw new Error(`Policy YAML error on line ${lineNo}: YAML merge key "<<" is forbidden`);
        }
        if (Object.hasOwn(obj, kv.key)) {
          throw new Error(`Policy YAML error on line ${lineNo}: duplicate key "${kv.key}"`);
        }
        obj[kv.key] = parseScalarOrInline(kv.rest, lineNo, depth + 1);
      }
      start = i + 1;
    }
  }
  return obj;
}

function parseScalarOrInline(rawValue, lineNo, depth = 0) {
  const val = rawValue.trim();
  rejectDangerousToken(val, lineNo);

  if (val.startsWith('[')) {
    if (!val.endsWith(']')) {
      throw new Error(`Policy YAML error on line ${lineNo}: unterminated inline array`);
    }
    return parseInlineArray(val, lineNo, depth);
  }
  if (val.startsWith('{')) {
    if (!val.endsWith('}')) {
      throw new Error(`Policy YAML error on line ${lineNo}: unterminated inline map`);
    }
    return parseInlineObject(val, lineNo, depth);
  }
  if (val.startsWith('"')) {
    if (!val.endsWith('"') || val.length < 2) {
      throw new Error(`Policy YAML error on line ${lineNo}: unterminated double-quoted string`);
    }
    return unquoteDouble(val, lineNo);
  }
  if (val.startsWith("'")) {
    if (!val.endsWith("'") || val.length < 2) {
      throw new Error(`Policy YAML error on line ${lineNo}: unterminated single-quoted string`);
    }
    return val.slice(1, -1).replace(/''/g, "'");
  }
  if (val === 'true') return true;
  if (val === 'false') return false;
  if (val === 'null' || val === '~') return null;
  if (/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(val)) {
    const num = Number(val);
    if (!Number.isFinite(num)) {
      throw new Error(`Policy YAML error on line ${lineNo}: non-finite number "${val}"`);
    }
    return num;
  }
  return val;
}

function splitMappingLine(content, lineNo) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let colonIdx = -1;

  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i];
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        if (content[i + 1] === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === ':') {
      const next = content[i + 1];
      if (next === undefined || /\s/.test(next)) {
        colonIdx = i;
        break;
      }
    }
  }

  if (colonIdx === -1) {
    throw new Error(`Policy YAML error on line ${lineNo}: expected "key: value" mapping entry`);
  }
  const rawKey = content.slice(0, colonIdx).trim();
  const rest = content.slice(colonIdx + 1).trim();
  let key;
  if (rawKey.startsWith('"') && rawKey.endsWith('"') && rawKey.length >= 2) {
    key = unquoteDouble(rawKey, lineNo);
  } else if (rawKey.startsWith("'") && rawKey.endsWith("'") && rawKey.length >= 2) {
    key = rawKey.slice(1, -1).replace(/''/g, "'");
  } else {
    if (!rawKey) {
      throw new Error(`Policy YAML error on line ${lineNo}: empty mapping key`);
    }
    rejectDangerousToken(rawKey, lineNo);
    key = rawKey;
  }
  return { key, rest };
}

/**
 * Strictly parses a safe YAML subset (or JSON object) for SSANJ policy files.
 * Rejects anchors, aliases, custom tags, merge keys, directives, tabs, and duplicate keys.
 */
export function parsePolicyYaml(text) {
  if (typeof text !== 'string') {
    throw new TypeError('Policy input must be a string');
  }
  if (Buffer.byteLength(text, 'utf8') > MAX_POLICY_BYTES) {
    throw new Error(`Policy file exceeds maximum allowed size (${MAX_POLICY_BYTES} bytes)`);
  }

  const stripped = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const trimmed = stripped.trim();
  if (!trimmed) {
    return {};
  }

  // Allow JSON documents directly.
  if (trimmed.startsWith('{')) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Policy JSON error: ${err.message}`);
    }
    if (!isPlainObject(parsed)) {
      throw new Error('Policy root must be an object/mapping');
    }
    assertNoDangerousObjectKeys(parsed);
    return parsed;
  }

  const rawLines = stripped.split(/\r?\n/);
  const lines = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = rawLines[i];
    const withoutComment = stripInlineComment(rawLine).replace(/\s+$/, '');
    if (!withoutComment.trim()) continue;

    const leadingWs = withoutComment.match(/^[ \t]*/)[0];
    if (leadingWs.includes('\t')) {
      throw new Error(`Policy YAML error on line ${lineNo}: tab indentation is forbidden`);
    }
    const indent = leadingWs.length;
    const content = withoutComment.slice(indent);

    if (content.startsWith('%')) {
      throw new Error(`Policy YAML error on line ${lineNo}: YAML directives are forbidden`);
    }
    if (content === '---' || content === '...') {
      throw new Error(`Policy YAML error on line ${lineNo}: multi-document YAML markers are forbidden`);
    }
    lines.push({ indent, content, lineNo });
  }

  if (lines.length === 0) return {};

  let idx = 0;

  function parseBlock(expectedIndent, depth) {
    if (depth > MAX_NESTING_DEPTH) {
      throw new Error(`Policy YAML error on line ${lines[idx]?.lineNo ?? 0}: nesting depth exceeded`);
    }
    const first = lines[idx];
    if (first.content.startsWith('- ') || first.content === '-') {
      return parseSequence(expectedIndent, depth);
    }
    return parseMapping(expectedIndent, depth);
  }

  function parseSequence(seqIndent, depth) {
    const arr = [];
    while (idx < lines.length) {
      const line = lines[idx];
      if (line.indent < seqIndent) break;
      if (line.indent > seqIndent) {
        throw new Error(`Policy YAML error on line ${line.lineNo}: unexpected indentation in list`);
      }
      if (!(line.content === '-' || line.content.startsWith('- '))) break;
      const itemRaw = line.content === '-' ? '' : line.content.slice(2).trim();
      idx += 1;

      if (!itemRaw) {
        if (idx < lines.length && lines[idx].indent > seqIndent) {
          arr.push(parseBlock(lines[idx].indent, depth + 1));
        } else {
          arr.push(null);
        }
      } else {
        arr.push(parseScalarOrInline(itemRaw, line.lineNo, depth + 1));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent, depth) {
    const obj = {};
    while (idx < lines.length) {
      const line = lines[idx];
      if (line.indent < mapIndent) break;
      if (line.indent > mapIndent) {
        throw new Error(`Policy YAML error on line ${line.lineNo}: unexpected indentation in mapping`);
      }
      if (line.content === '-' || line.content.startsWith('- ')) {
        throw new Error(`Policy YAML error on line ${line.lineNo}: unexpected list item inside mapping`);
      }

      const { key, rest } = splitMappingLine(line.content, line.lineNo);
      if (key === '<<') {
        throw new Error(`Policy YAML error on line ${line.lineNo}: YAML merge key "<<" is forbidden`);
      }
      assertSafeKey(key, line.lineNo);
      if (Object.hasOwn(obj, key)) {
        throw new Error(`Policy YAML error on line ${line.lineNo}: duplicate key "${key}"`);
      }
      idx += 1;

      if (rest.length > 0) {
        obj[key] = parseScalarOrInline(rest, line.lineNo, depth + 1);
      } else if (idx < lines.length) {
        const next = lines[idx];
        // Allow YAML "same-indent sequence" under a mapping key (common idiom).
        if (next.indent > mapIndent) {
          obj[key] = parseBlock(next.indent, depth + 1);
        } else if (next.indent === mapIndent && (next.content === '-' || next.content.startsWith('- '))) {
          obj[key] = parseSequence(next.indent, depth + 1);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = null;
      }
    }
    return obj;
  }

  if (lines[0].indent !== 0) {
    throw new Error(`Policy YAML error on line ${lines[0].lineNo}: root mapping must start at column 0`);
  }
  const root = parseBlock(0, 0);
  if (!isPlainObject(root)) {
    throw new Error('Policy root must be an object/mapping');
  }
  if (idx !== lines.length) {
    throw new Error(`Policy YAML error on line ${lines[idx].lineNo}: unexpected trailing content`);
  }
  return root;
}

function asStringArray(value, fallback) {
  if (!Array.isArray(value)) return [...fallback];
  return value.map((v) => String(v)).filter((s) => s.trim().length > 0);
}

/**
 * Merges a raw parsed policy document (v1 YAML or migrated .ssanj/policy.json)
 * onto DEFAULT_POLICY without losing mandatory hard-deny safeguards.
 */
export function normalizePolicy(raw = {}, source = 'default') {
  const base = deepClone(DEFAULT_POLICY);
  if (!isPlainObject(raw)) {
    return { ...base, source };
  }

  if (typeof raw.version === 'number') base.version = raw.version;

  if (isPlainObject(raw.sandbox)) {
    if (typeof raw.sandbox.mode === 'string') base.sandbox.mode = raw.sandbox.mode;
    if (typeof raw.sandbox.require_strict === 'boolean') base.sandbox.require_strict = raw.sandbox.require_strict;
    if (typeof raw.sandbox.strip_env === 'boolean') base.sandbox.strip_env = raw.sandbox.strip_env;
    if (typeof raw.sandbox.timeout_ms === 'number' && Number.isFinite(raw.sandbox.timeout_ms)) {
      base.sandbox.timeout_ms = raw.sandbox.timeout_ms;
    }
    if (typeof raw.sandbox.block_ast === 'boolean') base.sandbox.block_ast = raw.sandbox.block_ast;
  }

  if (isPlainObject(raw.tiers)) {
    if (isPlainObject(raw.tiers.silent_allow)) {
      if (Array.isArray(raw.tiers.silent_allow.paths)) {
        base.tiers.silent_allow.paths = asStringArray(raw.tiers.silent_allow.paths, []);
      }
      if (Array.isArray(raw.tiers.silent_allow.commands)) {
        base.tiers.silent_allow.commands = asStringArray(raw.tiers.silent_allow.commands, []);
      }
    }
    if (isPlainObject(raw.tiers.hard_deny)) {
      if (Array.isArray(raw.tiers.hard_deny.paths)) {
        base.tiers.hard_deny.paths = asStringArray(raw.tiers.hard_deny.paths, []);
      }
      if (Array.isArray(raw.tiers.hard_deny.commands)) {
        base.tiers.hard_deny.commands = asStringArray(raw.tiers.hard_deny.commands, []);
      }
      if (Array.isArray(raw.tiers.hard_deny.hosts)) {
        base.tiers.hard_deny.hosts = asStringArray(raw.tiers.hard_deny.hosts, []);
      }
    }
    if (isPlainObject(raw.tiers.human_gate)) {
      if (Array.isArray(raw.tiers.human_gate.paths)) {
        base.tiers.human_gate.paths = asStringArray(raw.tiers.human_gate.paths, []);
      }
      if (Array.isArray(raw.tiers.human_gate.commands)) {
        base.tiers.human_gate.commands = asStringArray(raw.tiers.human_gate.commands, []);
      }
    }
  }

  if (isPlainObject(raw.egress_proxy) && Array.isArray(raw.egress_proxy.allow_hosts)) {
    base.egress_proxy.allow_hosts = asStringArray(raw.egress_proxy.allow_hosts, []);
  }

  if (isPlainObject(raw.credentials)) {
    if (typeof raw.credentials.broker_enabled === 'boolean') {
      base.credentials.broker_enabled = raw.credentials.broker_enabled;
    }
    if (
      typeof raw.credentials.token_ttl_seconds === 'number' &&
      Number.isFinite(raw.credentials.token_ttl_seconds) &&
      raw.credentials.token_ttl_seconds > 0
    ) {
      base.credentials.token_ttl_seconds = Math.floor(raw.credentials.token_ttl_seconds);
    }
    if (typeof raw.credentials.branch_prefix === 'string' && raw.credentials.branch_prefix.trim()) {
      base.credentials.branch_prefix = raw.credentials.branch_prefix.trim();
    }
    if (isPlainObject(raw.credentials.secret_mappings)) {
      base.credentials.secret_mappings = deepClone(raw.credentials.secret_mappings);
    }
  }

  // Always keep cloud metadata hosts in hard_deny regardless of policy edits.
  const hardDenyHostSet = new Set(base.tiers.hard_deny.hosts.map((h) => h.toLowerCase()));
  for (const meta of METADATA_HOSTS) {
    hardDenyHostSet.add(meta);
  }
  base.tiers.hard_deny.hosts = [...hardDenyHostSet];

  return {
    ...base,
    source,
  };
}

/**
 * Loads `ssanj.policy.yaml` (or `.yml`), falls back to `.ssanj/policy.json`, or DEFAULT_POLICY.
 * Accepts either a file path string or `{ policyPath?, repoRoot?, cwd? }`.
 */
export function loadPolicy(input) {
  let explicitPath = null;
  let searchRoot = process.cwd();

  if (typeof input === 'string' && input.trim()) {
    explicitPath = path.resolve(input.trim());
  } else if (isPlainObject(input)) {
    if (typeof input.policyPath === 'string' && input.policyPath.trim()) {
      explicitPath = path.resolve(input.policyPath.trim());
    }
    if (typeof input.repoRoot === 'string' && input.repoRoot.trim()) {
      searchRoot = path.resolve(input.repoRoot.trim());
    } else if (typeof input.cwd === 'string' && input.cwd.trim()) {
      searchRoot = path.resolve(input.cwd.trim());
    }
  }

  if (explicitPath) {
    if (!fs.existsSync(explicitPath)) {
      throw new Error(`Policy file not found: ${explicitPath}`);
    }
    const rawText = fs.readFileSync(explicitPath, 'utf8');
    return normalizePolicy(parsePolicyYaml(rawText), explicitPath);
  }

  const candidates = [
    path.join(searchRoot, 'ssanj.policy.yaml'),
    path.join(searchRoot, 'ssanj.policy.yml'),
    path.join(searchRoot, '.ssanj', 'policy.json'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      const rawText = fs.readFileSync(candidate, 'utf8');
      return normalizePolicy(parsePolicyYaml(rawText), candidate);
    }
  }

  return normalizePolicy(DEFAULT_POLICY, 'default');
}

function escapeRegExp(char) {
  return char.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function globToRegExp(pattern) {
  let re = '^';
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else {
      re += escapeRegExp(ch);
    }
  }
  re += '$';
  return new RegExp(re);
}

function commandPatternMatches(pattern, text) {
  const normPattern = String(pattern).trim().replace(/\s+/g, ' ');
  const normText = String(text).trim().replace(/\s+/g, ' ');
  if (!normPattern || !normText) return false;

  // Guard `rm -rf /` from false-positiving on `/tmp/...` while still catching `/`, `/*`, `/ --no-preserve-root`.
  if (normPattern === 'rm -rf /') {
    return /^rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r)\s+\/(?:\*|\s|$|;|&|\|)/.test(normText);
  }

  let re = '^';
  for (let i = 0; i < normPattern.length; i += 1) {
    const ch = normPattern[i];
    if (ch === '*') {
      re += '.*';
    } else if (ch === '?') {
      re += '.';
    } else if (ch === ' ') {
      re += '\\s+';
    } else {
      re += escapeRegExp(ch);
    }
  }
  re += '$';
  return new RegExp(re, 'i').test(normText);
}

function splitCommandSegments(commandStr) {
  const segments = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < commandStr.length; i += 1) {
    const ch = commandStr[i];
    if (inDouble) {
      current += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      current += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      current += ch;
      continue;
    }
    if (ch === ';' || (ch === '&' && commandStr[i + 1] === '&') || (ch === '|' && commandStr[i + 1] === '|')) {
      const trimmed = current.trim();
      if (trimmed) segments.push(trimmed);
      current = '';
      if (ch !== ';') i += 1;
      continue;
    }
    current += ch;
  }
  const tail = current.trim();
  if (tail) segments.push(tail);
  return segments;
}

function normalizePathCandidates(filePath) {
  const raw = String(filePath ?? '').trim().replace(/\\/g, '/');
  const candidates = new Set();
  const stripped = raw.replace(/^\.\//, '');
  if (stripped) candidates.add(stripped);

  const home = os.homedir().replace(/\\/g, '/');
  if (raw.startsWith('~/')) {
    candidates.add(raw);
    candidates.add(`${home}/${raw.slice(2)}`);
  } else if (home && raw.startsWith(`${home}/`)) {
    candidates.add(raw);
    candidates.add(`~/${raw.slice(home.length + 1)}`);
  }
  return [...candidates];
}

function matchAnyPathRule(candidates, rules) {
  for (const rule of rules) {
    const normRule = String(rule).trim().replace(/\\/g, '/').replace(/^\.\//, '');
    if (!normRule) continue;
    const re = globToRegExp(normRule);
    for (const candidate of candidates) {
      if (re.test(candidate)) return normRule;
    }
  }
  return null;
}

/**
 * Evaluates a file path against the 3-tier policy.
 * Precedence: hard_deny > human_gate > silent_allow > default(human_gate).
 */
export function evaluatePathPolicy(filePath, policyInput) {
  const policy = isPlainObject(policyInput?.tiers) ? policyInput : normalizePolicy(policyInput);
  const candidates = normalizePathCandidates(filePath);
  const raw = String(filePath ?? '').trim().replace(/\\/g, '/');

  if (!raw || raw.includes('\0') || raw.split('/').some((seg) => seg === '..')) {
    return {
      decision: 'deny',
      tier: 'hard_deny',
      matchedRule: 'path_traversal_guard',
      reason: 'path_traversal_or_empty',
    };
  }

  const hardDenyMatch = matchAnyPathRule(candidates, policy.tiers.hard_deny.paths);
  if (hardDenyMatch) {
    const alsoHuman = matchAnyPathRule(candidates, policy.tiers.human_gate.paths);
    const alsoAllow = matchAnyPathRule(candidates, policy.tiers.silent_allow.paths);
    return {
      decision: 'deny',
      tier: 'hard_deny',
      matchedRule: hardDenyMatch,
      reason: 'matched_hard_deny',
      overridden: Boolean(alsoHuman || alsoAllow),
    };
  }

  const humanGateMatch = matchAnyPathRule(candidates, policy.tiers.human_gate.paths);
  if (humanGateMatch) {
    const alsoAllow = matchAnyPathRule(candidates, policy.tiers.silent_allow.paths);
    return {
      decision: 'human_gate',
      tier: 'human_gate',
      matchedRule: humanGateMatch,
      reason: 'matched_human_gate',
      overridden: Boolean(alsoAllow),
    };
  }

  const silentAllowMatch = matchAnyPathRule(candidates, policy.tiers.silent_allow.paths);
  if (silentAllowMatch) {
    return {
      decision: 'allow',
      tier: 'silent_allow',
      matchedRule: silentAllowMatch,
      reason: 'matched_silent_allow',
      overridden: false,
    };
  }

  return {
    decision: 'human_gate',
    tier: 'default',
    matchedRule: null,
    reason: 'path_not_in_silent_allow',
    overridden: false,
  };
}

/**
 * Evaluates a command (string or argv array) against the 3-tier policy.
 * Precedence: hard_deny > human_gate > silent_allow > default(human_gate).
 */
export function evaluateCommandPolicy(commandInput, policyInput) {
  const policy = isPlainObject(policyInput?.tiers) ? policyInput : normalizePolicy(policyInput);
  const fullCmd = Array.isArray(commandInput)
    ? commandInput.map((part) => String(part)).join(' ').trim()
    : String(commandInput ?? '').trim();

  if (!fullCmd) {
    return {
      decision: 'deny',
      tier: 'hard_deny',
      matchedRule: 'empty_command',
      reason: 'empty_command',
      overridden: false,
    };
  }

  const normalizedFull = fullCmd.replace(/\s+/g, ' ');
  const segments = splitCommandSegments(fullCmd);
  const targets = [normalizedFull, ...segments];

  // Check hard_deny across full command and every chained segment.
  for (const rule of policy.tiers.hard_deny.commands) {
    if (targets.some((t) => commandPatternMatches(rule, t))) {
      const alsoHuman = policy.tiers.human_gate.commands.some((r) =>
        targets.some((t) => commandPatternMatches(r, t)),
      );
      const alsoAllow =
        segments.length > 0 &&
        segments.every((seg) =>
          policy.tiers.silent_allow.commands.some((r) => commandPatternMatches(r, seg)),
        );
      return {
        decision: 'deny',
        tier: 'hard_deny',
        matchedRule: rule,
        reason: 'matched_hard_deny',
        overridden: Boolean(alsoHuman || alsoAllow),
      };
    }
  }

  // Check human_gate across full command and every chained segment.
  for (const rule of policy.tiers.human_gate.commands) {
    if (targets.some((t) => commandPatternMatches(rule, t))) {
      const alsoAllow =
        segments.length > 0 &&
        segments.every((seg) =>
          policy.tiers.silent_allow.commands.some((r) => commandPatternMatches(r, seg)),
        );
      return {
        decision: 'human_gate',
        tier: 'human_gate',
        matchedRule: rule,
        reason: 'matched_human_gate',
        overridden: Boolean(alsoAllow),
      };
    }
  }

  // silent_allow only passes if every chained segment matches silent_allow.
  if (segments.length > 0) {
    const matchedRules = [];
    let allAllowed = true;
    for (const seg of segments) {
      const match = policy.tiers.silent_allow.commands.find((rule) =>
        commandPatternMatches(rule, seg),
      );
      if (!match) {
        allAllowed = false;
        break;
      }
      matchedRules.push(match);
    }
    if (allAllowed) {
      return {
        decision: 'allow',
        tier: 'silent_allow',
        matchedRule: matchedRules[0],
        reason: 'matched_silent_allow',
        overridden: false,
      };
    }
  }

  return {
    decision: 'human_gate',
    tier: 'default',
    matchedRule: null,
    reason: 'command_not_in_silent_allow',
    overridden: false,
  };
}

function normalizeHost(raw) {
  if (typeof raw !== 'string') return '';
  let val = raw.trim().toLowerCase();
  if (!val || /[\s\x00-\x1f\x7f@/?#\\]/.test(val)) return '';
  if (val.startsWith('[') && val.endsWith(']')) val = val.slice(1, -1);
  while (val.endsWith('.')) val = val.slice(0, -1);
  return val;
}

function canonicalizeIpv4Literal(host) {
  let candidate = host;
  if (candidate.startsWith('::ffff:')) candidate = candidate.slice(7);
  if (/^(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)$/i.test(candidate)) {
    const val = Number(candidate);
    if (!Number.isInteger(val) || val < 0 || val > 0xffffffff) return null;
    return `${(val >>> 24) & 255}.${(val >>> 16) & 255}.${(val >>> 8) & 255}.${val & 255}`;
  }
  const parts = candidate.split('.');
  if (parts.length < 2 || parts.length > 4) return null;
  const nums = [];
  for (const part of parts) {
    if (!/^(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)$/i.test(part)) return null;
    nums.push(Number(part));
  }
  for (let i = 0; i < nums.length - 1; i += 1) {
    if (!Number.isInteger(nums[i]) || nums[i] < 0 || nums[i] > 255) return null;
  }
  const lastMax = 2 ** (8 * (5 - nums.length)) - 1;
  const last = nums[nums.length - 1];
  if (!Number.isInteger(last) || last < 0 || last > lastMax) return null;
  let value = 0;
  for (let i = 0; i < nums.length - 1; i += 1) {
    value = value * 256 + nums[i];
  }
  value = value * (lastMax + 1) + last;
  return `${(value >>> 24) & 255}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`;
}

function matchesHostRule(host, ipv4, rawRule) {
  const rule = normalizeHost(rawRule);
  if (!rule) return false;
  if (rule.startsWith('*.')) {
    const suffix = rule.slice(2);
    if (!suffix || suffix.includes('*') || suffix.startsWith('.')) return false;
    return host.endsWith(`.${suffix}`) && host.length > suffix.length + 1;
  }
  if (rule.includes('*')) return false;
  return host === rule || (ipv4 !== null && ipv4 === rule);
}

/**
 * Evaluates an egress destination hostname against the 3-tier policy.
 * hard_deny.hosts (and cloud metadata endpoints) ALWAYS override egress_proxy.allow_hosts.
 */
export function evaluateEgressPolicy(rawHost, policyInput) {
  const policy = isPlainObject(policyInput?.tiers) ? policyInput : normalizePolicy(policyInput);
  const host = normalizeHost(rawHost);
  if (!host) {
    return {
      allowed: false,
      decision: 'deny',
      tier: 'hard_deny',
      host: String(rawHost ?? ''),
      matchedRule: null,
      reason: 'invalid_hostname',
      overridden: false,
    };
  }

  const ipv4 = canonicalizeIpv4Literal(host);
  const allowMatch = (policy.egress_proxy?.allow_hosts ?? []).find((rule) =>
    matchesHostRule(host, ipv4, rule),
  );

  // Cloud metadata is unconditionally denied regardless of allowlist.
  if (METADATA_HOSTS.has(host) || (ipv4 !== null && METADATA_HOSTS.has(ipv4))) {
    return {
      allowed: false,
      decision: 'deny',
      tier: 'hard_deny',
      host,
      matchedRule: ipv4 && METADATA_HOSTS.has(ipv4) ? ipv4 : host,
      reason: 'cloud_metadata_blocked',
      overridden: Boolean(allowMatch),
    };
  }

  const hardDenyMatch = (policy.tiers?.hard_deny?.hosts ?? []).find((rule) =>
    matchesHostRule(host, ipv4, rule),
  );
  if (hardDenyMatch) {
    return {
      allowed: false,
      decision: 'deny',
      tier: 'hard_deny',
      host,
      matchedRule: hardDenyMatch,
      reason: 'matched_hard_deny_host',
      overridden: Boolean(allowMatch),
    };
  }

  if (allowMatch) {
    return {
      allowed: true,
      decision: 'allow',
      tier: 'silent_allow',
      host,
      matchedRule: allowMatch,
      reason: 'host_allowlisted',
      overridden: false,
    };
  }

  return {
    allowed: false,
    decision: 'deny',
    tier: 'hard_deny',
    host,
    matchedRule: null,
    reason: 'host_not_allowlisted',
    overridden: false,
  };
}
