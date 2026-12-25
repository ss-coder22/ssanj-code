#!/usr/bin/env node
/**
 * SSANJ Code — Opt-in Anonymized Rollback Trace Collector (zero dependencies).
 *
 * Projects local report/event JSON into strictly anonymized structural traces
 * for VPC-local verifier model training. Refuses to run without --opt-in.
 *
 * Usage:
 *   node scripts/collect-rollback-trace.mjs \
 *     --input <report.json> \
 *     --output <trace.jsonl> \
 *     --opt-in \
 *     [--salt <ENV_VAR_NAME>]
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SCHEMA_VERSION = '1.0.0';
const SAFE_RULE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const ALLOWED_RUNTIME_MODES = new Set(['strict', 'degraded', 'unknown']);
const ALLOWED_RISK_LEVELS = new Set(['none', 'low', 'medium', 'high', 'critical']);
const ALLOWED_OUTCOMES = new Set([
  'pass',
  'ast_blocked',
  'egress_blocked',
  'merge_conflict',
  'test_failure',
  'timeout',
  'crash_rollback',
  'policy_violation',
  'unknown',
]);

const LEAK_PATTERNS = [
  { name: 'pem_private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { name: 'unix_abs_path', re: /(?:^|[\s"'`:=])(?:\/home\/|\/Users\/|\/root\/|\/tmp\/|\/var\/|\/etc\/)[^\s"'`]+/ },
  { name: 'windows_abs_path', re: /[A-Za-z]:\\(?:[^\s"'`\\]+\\)*[^\s"'`]*/ },
  { name: 'email_address', re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/ },
  { name: 'url_scheme', re: /\b(?:https?|ssh|ftp):\/\/[^\s"'`]+/i },
  { name: 'git_ssh_remote', re: /\bgit@[A-Za-z0-9.-]+:[^\s"'`]+/ },
  { name: 'ipv4_address', re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/ },
  { name: 'secret_prefix', re: /\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{12,}|xox[bp]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{12,}|Bearer\s+[A-Za-z0-9._-]{12,})/ },
];

const SENSITIVE_KEY_RE = /(?:code|diff|patch|snippet|stdout|stderr|prompt|message|env|token|secret|password|passwd|apikey|api_key|private|pubkey|public_key|signature|email|user|username|host|hostname|url|uri|path|root|cwd|dir|branch|repo|command|cmd|args|raw|body|header|cookie|auth|credential|reason)/i;

const CONSUMED_KEYS = new Set([
  'schema_version',
  'ssanj_version',
  'version',
  'timestamp',
  'createdAt',
  'created_at',
  'repo',
  'repoRoot',
  'repo_root',
  'repoId',
  'repo_id',
  'lane',
  'laneId',
  'lane_id',
  'taskId',
  'task_id',
  'id',
  'mode',
  'runtime_mode',
  'runtimeMode',
  'platform',
  'os',
  'outcome',
  'outcome_class',
  'outcomeClass',
  'status',
  'action',
  'category',
  'timedOut',
  'timed_out',
  'ast_verdict',
  'astVerdict',
  'ast_rule_ids',
  'astRuleIds',
  'ast_risk_level',
  'astRiskLevel',
  'egress_log',
  'egressLog',
  'egress_status_codes',
  'conflictFiles',
  'conflict_files',
  'conflictFileCount',
  'conflict_file_count',
  'conflicts',
  'diff',
  'diffText',
  'diff_text',
  'diffLines',
  'diff_lines',
  'diffLineCount',
  'diff_line_count',
  'rollbackMs',
  'rollback_ms',
  'rollbackLatencyMs',
  'rollback_latency_ms',
  'signature',
  'auditJsonl',
  'audit_jsonl',
  'has_ed25519_proof',
  'hasEd25519Proof',
  'proofBundle',
  'proof_bundle',
]);

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input), 'utf8').digest('hex');
}

function saltedHash(salt, namespace, value, length = 16) {
  const normalized = String(value).trim().toLowerCase();
  return sha256Hex(`${salt}:${namespace}:${normalized}`).slice(0, length);
}

function bucketCount(n, ranges) {
  const num = Number.isFinite(n) && n >= 0 ? Math.floor(n) : 0;
  for (const [max, label] of ranges) {
    if (num <= max) return label;
  }
  return ranges[ranges.length - 1][1];
}

function bucketConflictFiles(count) {
  return bucketCount(count, [
    [0, '0'],
    [1, '1'],
    [3, '2-3'],
    [10, '4-10'],
    [Infinity, '11+'],
  ]);
}

function bucketDiffLines(count) {
  return bucketCount(count, [
    [0, '0'],
    [10, '1-10'],
    [50, '11-50'],
    [200, '51-200'],
    [1000, '201-1000'],
    [Infinity, '1001+'],
  ]);
}

function bucketRollbackLatency(ms) {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return 'none';
  if (ms < 10) return '<10ms';
  if (ms < 25) return '10-25ms';
  if (ms < 100) return '25-100ms';
  if (ms < 500) return '100-500ms';
  return '>500ms';
}

function truncateToUtcHour(ts) {
  const date = ts ? new Date(ts) : new Date();
  const safe = Number.isNaN(date.getTime()) ? new Date() : date;
  safe.setUTCMinutes(0, 0, 0);
  return safe.toISOString().replace('.000Z', 'Z');
}

function normalizePlatform(raw) {
  const str = String(raw ?? process.platform).toLowerCase();
  if (str.startsWith('linux')) return 'linux';
  if (str.startsWith('darwin') || str.includes('mac')) return 'darwin';
  if (str.startsWith('win')) return 'win32';
  return 'other';
}

function normalizeRuntimeMode(raw) {
  const str = String(raw ?? 'unknown').toLowerCase();
  return ALLOWED_RUNTIME_MODES.has(str) ? str : 'unknown';
}

function normalizeRiskLevel(raw) {
  const str = String(raw ?? 'none').toLowerCase();
  return ALLOWED_RISK_LEVELS.has(str) ? str : 'none';
}

function mapReasonClass(rawReason, allowed) {
  if (allowed) return 'allowlisted';
  const r = String(rawReason ?? '').toLowerCase();
  if (!r) return 'denied';
  if (r.includes('metadata') || r.includes('169.254') || r.includes('link-local')) return 'metadata_blocked';
  if (r.includes('allowlist') || r.includes('not allowed') || r.includes('disallowed') || r.includes('forbidden')) {
    return 'not_allowlisted';
  }
  if (r.includes('invalid') || r.includes('malformed') || r.includes('parse')) return 'invalid_target';
  if (r.includes('upstream') || r.includes('timeout') || r.includes('econn')) return 'upstream_error';
  if (r.includes('deny') || r.includes('denied') || r.includes('block')) return 'denied';
  return 'unknown';
}

function inferOutcomeClass(rec, astAllowed, egressDenied, conflictCount, timedOut) {
  const explicit = String(rec.outcome_class ?? rec.outcomeClass ?? '').toLowerCase();
  if (ALLOWED_OUTCOMES.has(explicit)) return explicit;

  const status = String(rec.status ?? rec.outcome ?? '').toLowerCase();
  const action = String(rec.action ?? '').toLowerCase();

  if (timedOut || status.includes('timeout')) return 'timeout';
  if (astAllowed === false || status.includes('ast_block') || action.includes('ast_block')) return 'ast_blocked';
  if (egressDenied || status.includes('egress_block')) return 'egress_blocked';
  if (conflictCount > 0 || status.includes('conflict')) return 'merge_conflict';
  if (status.includes('crash')) return 'crash_rollback';
  if (status.includes('policy_violation') || status.includes('violation') || status.includes('blocked')) {
    return 'policy_violation';
  }
  if (status.includes('fail') || status.includes('error')) return 'test_failure';
  if (status === 'pass' || status === 'passed' || status === 'ok' || status === 'valid' || status === 'success') {
    return 'pass';
  }
  return 'unknown';
}

function sanitizeRuleId(rawRuleId, salt, stats) {
  const id = String(rawRuleId ?? '').trim();
  if (!id) return null;
  // Reject values that look like paths, URLs, emails, or credential prefixes even if regex-compatible.
  const looksSensitive =
    id.includes('/') ||
    id.includes('\\') ||
    id.includes('@') ||
    id.includes('://') ||
    /^(?:sk-|ghp_|gho_|AKIA|xox|AIza)/i.test(id);
  if (SAFE_RULE_ID_RE.test(id) && !looksSensitive) {
    return id;
  }
  stats.identifiersHashed += 1;
  return `CUSTOM_RULE_${saltedHash(salt, 'rule_id', id, 12)}`;
}

function collectSensitiveCanaries(obj, out, depth = 0) {
  if (depth > 5 || obj === null || obj === undefined) return;
  if (Array.isArray(obj)) {
    for (const item of obj) collectSensitiveCanaries(item, out, depth + 1);
    return;
  }
  if (typeof obj !== 'object') return;
  for (const [k, v] of Object.entries(obj)) {
    if (SENSITIVE_KEY_RE.test(k)) {
      if (typeof v === 'string' && v.trim().length >= 12) {
        out.add(v.trim());
        // Also sample first non-empty line for multi-line diffs/code/prompts.
        const firstLine = v
          .split(/\r?\n/)
          .map((l) => l.trim())
          .find((l) => l.length >= 12);
        if (firstLine) out.add(firstLine);
      } else if (v && typeof v === 'object') {
        for (const sub of Object.values(v)) {
          if (typeof sub === 'string' && sub.trim().length >= 12) {
            out.add(sub.trim());
          }
        }
      }
    } else if (v && typeof v === 'object') {
      collectSensitiveCanaries(v, out, depth + 1);
    }
  }
}

export function assertNoLeak(serializedJsonlLine, canaries = []) {
  for (const { name, re } of LEAK_PATTERNS) {
    if (re.test(serializedJsonlLine)) {
      throw new Error(`Redaction leak gate failed: matched pattern "${name}"`);
    }
  }
  for (const canary of canaries) {
    if (canary.length >= 12 && serializedJsonlLine.includes(canary)) {
      throw new Error('Redaction leak gate failed: raw sensitive input value detected in serialized output');
    }
  }
}

function countDiffLines(rec) {
  const numeric = rec.diff_line_count ?? rec.diffLineCount ?? rec.diffLines ?? rec.diff_lines;
  if (Number.isFinite(numeric)) return Math.max(0, Math.floor(numeric));
  const rawDiff = typeof rec.diffText === 'string' ? rec.diffText : typeof rec.diff === 'string' ? rec.diff : typeof rec.diff_text === 'string' ? rec.diff_text : null;
  if (rawDiff === null || rawDiff.length === 0) return 0;
  return rawDiff.split(/\r?\n/).filter((line) => line.length > 0).length;
}

function countConflictFiles(rec) {
  const numeric = rec.conflict_file_count ?? rec.conflictFileCount ?? (typeof rec.conflicts === 'number' ? rec.conflicts : undefined);
  if (Number.isFinite(numeric)) return Math.max(0, Math.floor(numeric));
  if (Array.isArray(rec.conflictFiles)) return rec.conflictFiles.length;
  if (Array.isArray(rec.conflict_files)) return rec.conflict_files.length;
  if (Array.isArray(rec.conflicts)) return rec.conflicts.length;
  return 0;
}

function extractRollbackMs(rec) {
  const raw = rec.rollback_latency_ms ?? rec.rollbackLatencyMs ?? rec.rollback_ms ?? rec.rollbackMs;
  if (raw === undefined || raw === null || raw === '') return null;
  const num = Number(raw);
  if (!Number.isFinite(num) || num < 0) return null;
  return Math.round(num * 100) / 100;
}

function countDroppedFields(rec) {
  let dropped = 0;
  const sensitivePresent = new Set(['diff', 'diffText', 'diff_text', 'conflictFiles', 'conflict_files', 'signature', 'auditJsonl', 'audit_jsonl', 'repoRoot', 'repo_root', 'repo', 'lane', 'laneId', 'lane_id', 'taskId', 'task_id']);
  for (const key of Object.keys(rec)) {
    if (!CONSUMED_KEYS.has(key) || sensitivePresent.has(key)) {
      dropped += 1;
    }
  }
  const ast = rec.ast_verdict ?? rec.astVerdict;
  if (ast && typeof ast === 'object' && Array.isArray(ast.findings)) {
    for (const f of ast.findings) {
      if (f && typeof f === 'object') {
        if ('snippet' in f) dropped += 1;
        if ('message' in f) dropped += 1;
        if ('filePath' in f || 'file_path' in f || 'path' in f) dropped += 1;
      }
    }
  }
  const egress = rec.egress_log ?? rec.egressLog;
  if (Array.isArray(egress)) {
    for (const e of egress) {
      if (e && typeof e === 'object') {
        if ('host' in e || 'hostname' in e || 'url' in e) dropped += 1;
        if ('reason' in e) dropped += 1;
      }
    }
  }
  return dropped;
}

export function collectTraceRecord(rawRecord, options = {}) {
  if (!rawRecord || typeof rawRecord !== 'object' || Array.isArray(rawRecord)) {
    throw new Error('Each input record must be a JSON object');
  }
  const salt = options.salt || crypto.randomBytes(32).toString('hex');
  const defaults = options.defaults || {};
  const stats = { identifiersHashed: 0 };
  const canaries = new Set();
  collectSensitiveCanaries(rawRecord, canaries);

  const rawRepo = rawRecord.repo_id ?? rawRecord.repoId ?? rawRecord.repoRoot ?? rawRecord.repo_root ?? rawRecord.repo ?? defaults.repo;
  const repoFingerprint = rawRepo ? (stats.identifiersHashed += 1, saltedHash(salt, 'repo', rawRepo, 16)) : null;

  const rawLane = rawRecord.lane_id ?? rawRecord.laneId ?? rawRecord.lane ?? rawRecord.task_id ?? rawRecord.taskId ?? rawRecord.id;
  const laneHash = rawLane ? (stats.identifiersHashed += 1, saltedHash(salt, 'lane', rawLane, 16)) : null;

  const ast = rawRecord.ast_verdict ?? rawRecord.astVerdict ?? {};
  const astAllowed = typeof ast.allowed === 'boolean' ? ast.allowed : null;
  const ruleIdSet = new Set();
  if (Array.isArray(rawRecord.ast_rule_ids ?? rawRecord.astRuleIds)) {
    for (const id of rawRecord.ast_rule_ids ?? rawRecord.astRuleIds) {
      const safe = sanitizeRuleId(id, salt, stats);
      if (safe) ruleIdSet.add(safe);
    }
  }
  if (Array.isArray(ast.findings)) {
    for (const f of ast.findings) {
      if (f && typeof f === 'object') {
        const safe = sanitizeRuleId(f.ruleId ?? f.rule_id, salt, stats);
        if (safe) ruleIdSet.add(safe);
      }
    }
  }
  const astRuleIds = Array.from(ruleIdSet).sort();

  const rawRisk = ast.riskLevel ?? ast.risk_level ?? rawRecord.ast_risk_level ?? rawRecord.astRiskLevel ?? (astRuleIds.length > 0 ? 'high' : 'none');
  const astRiskLevel = normalizeRiskLevel(rawRisk);

  const rawEgress = rawRecord.egress_log ?? rawRecord.egressLog ?? rawRecord.egress_status_codes ?? [];
  let egressDenied = false;
  const egressStatusCodes = [];
  if (Array.isArray(rawEgress)) {
    for (const entry of rawEgress) {
      if (!entry || typeof entry !== 'object') continue;
      const statusCode = Number.isFinite(Number(entry.status_code ?? entry.status))
        ? Math.floor(Number(entry.status_code ?? entry.status))
        : 0;
      const allowed = Boolean(entry.allowed);
      if (!allowed) egressDenied = true;
      const rawHost = entry.host ?? entry.hostname ?? entry.url ?? entry.target ?? 'unknown-host';
      stats.identifiersHashed += 1;
      egressStatusCodes.push({
        status_code: statusCode,
        allowed,
        host_hash: saltedHash(salt, 'egress_host', rawHost, 16),
        reason_class: mapReasonClass(entry.reason ?? entry.reason_class, allowed),
      });
    }
  }

  const conflictCount = countConflictFiles(rawRecord);
  const diffLines = countDiffLines(rawRecord);
  const rollbackMs = extractRollbackMs(rawRecord);
  const timedOut = Boolean(rawRecord.timedOut ?? rawRecord.timed_out);

  const rawVersion = String(rawRecord.ssanj_version ?? rawRecord.version ?? defaults.version ?? '3.5.0').trim();
  const ssanjVersion = /^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(rawVersion) ? rawVersion : '3.5.0';

  const coreSignals = {
    schema_version: SCHEMA_VERSION,
    ssanj_version: ssanjVersion,
    collected_at_hour: truncateToUtcHour(rawRecord.timestamp ?? rawRecord.createdAt ?? rawRecord.created_at ?? defaults.timestamp),
    repo_fingerprint: repoFingerprint,
    lane_hash: laneHash,
    runtime_mode: normalizeRuntimeMode(rawRecord.runtime_mode ?? rawRecord.runtimeMode ?? rawRecord.mode ?? defaults.mode),
    platform_bucket: normalizePlatform(rawRecord.platform ?? rawRecord.os ?? defaults.platform),
    outcome_class: inferOutcomeClass(rawRecord, astAllowed, egressDenied, conflictCount, timedOut),
    ast_rule_ids: astRuleIds,
    ast_risk_level: astRiskLevel,
    conflict_file_count_bucket: bucketConflictFiles(conflictCount),
    diff_line_count_bucket: bucketDiffLines(diffLines),
    egress_status_codes: egressStatusCodes,
    rollback_latency_ms: rollbackMs,
    rollback_latency_bucket: bucketRollbackLatency(rollbackMs),
    has_ed25519_proof: Boolean(
      rawRecord.has_ed25519_proof ??
        rawRecord.hasEd25519Proof ??
        rawRecord.signature ??
        rawRecord.auditJsonl ??
        rawRecord.audit_jsonl ??
        rawRecord.proofBundle ??
        rawRecord.proof_bundle
    ),
  };

  const traceId = saltedHash(salt, 'trace', JSON.stringify(coreSignals), 24);
  const trace = {
    schema_version: coreSignals.schema_version,
    trace_id: traceId,
    ssanj_version: coreSignals.ssanj_version,
    collected_at_hour: coreSignals.collected_at_hour,
    repo_fingerprint: coreSignals.repo_fingerprint,
    lane_hash: coreSignals.lane_hash,
    runtime_mode: coreSignals.runtime_mode,
    platform_bucket: coreSignals.platform_bucket,
    outcome_class: coreSignals.outcome_class,
    ast_rule_ids: coreSignals.ast_rule_ids,
    ast_risk_level: coreSignals.ast_risk_level,
    conflict_file_count_bucket: coreSignals.conflict_file_count_bucket,
    diff_line_count_bucket: coreSignals.diff_line_count_bucket,
    egress_status_codes: coreSignals.egress_status_codes,
    rollback_latency_ms: coreSignals.rollback_latency_ms,
    rollback_latency_bucket: coreSignals.rollback_latency_bucket,
    has_ed25519_proof: coreSignals.has_ed25519_proof,
    redaction_summary: {
      fields_dropped: countDroppedFields(rawRecord),
      identifiers_hashed: stats.identifiersHashed + 1, // +1 for trace_id
      raw_values_retained: 0,
    },
  };

  const serialized = JSON.stringify(trace);
  assertNoLeak(serialized, Array.from(canaries));
  return { trace, serialized };
}

export function collectRollbackTraces(payload, options = {}) {
  const salt = options.salt || crypto.randomBytes(32).toString('hex');
  let records = [];
  const defaults = {};

  if (Array.isArray(payload)) {
    records = payload;
  } else if (payload && typeof payload === 'object') {
    if (payload.metadata && typeof payload.metadata === 'object') {
      defaults.version = payload.metadata.ssanj_version ?? payload.metadata.version;
      defaults.platform = payload.metadata.platform;
      defaults.timestamp = payload.metadata.timestamp;
      defaults.mode = payload.metadata.mode;
    } else {
      defaults.version = payload.ssanj_version ?? payload.version;
      defaults.platform = payload.platform;
      defaults.timestamp = payload.timestamp;
      defaults.mode = payload.runtime_mode ?? payload.mode;
      defaults.repo = payload.repo_id ?? payload.repoRoot ?? payload.repo;
    }
    if (Array.isArray(payload.events)) records = payload.events;
    else if (Array.isArray(payload.records)) records = payload.records;
    else if (Array.isArray(payload.tasks)) records = payload.tasks;
    else if (Array.isArray(payload.results)) records = payload.results;
    else records = [payload];
  } else {
    throw new Error('Input report JSON must be an object or array of objects');
  }

  return records.map((rec) => collectTraceRecord(rec, { salt, defaults }));
}

function parseArgs(argv) {
  const opts = {
    input: null,
    output: null,
    optIn: false,
    saltEnv: null,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--input') {
      opts.input = argv[++i] ?? null;
    } else if (arg === '--output') {
      opts.output = argv[++i] ?? null;
    } else if (arg === '--opt-in') {
      opts.optIn = true;
    } else if (arg === '--salt') {
      opts.saltEnv = argv[++i] ?? null;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function printHelp() {
  console.log(`Usage:
  node scripts/collect-rollback-trace.mjs --input <report.json> --output <trace.jsonl> --opt-in [--salt <ENV_VAR>]

Options:
  --input <path>   Input local report JSON (single record, array, or {events|records|tasks|results})
  --output <path>  Output JSONL file to append anonymized trace records
  --opt-in         Required explicit consent flag (collector refuses to run without it)
  --salt <env>     Name of environment variable holding customer-controlled SHA-256 salt
  -h, --help       Show help`);
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (!opts.optIn) {
    console.error('Refused: rollback trace collection is strictly opt-in and disabled by default. Re-run with --opt-in.');
    process.exit(2);
  }

  if (!opts.input || !opts.output) {
    console.error('Error: both --input <report.json> and --output <trace.jsonl> are required.');
    process.exit(2);
  }

  let saltMode = 'ephemeral_random_salt';
  let salt;
  if (opts.saltEnv !== null) {
    if (!ENV_VAR_NAME_RE.test(opts.saltEnv)) {
      console.error('Error: --salt expects an environment variable name (e.g., SSANJ_TRACE_SALT), never a raw secret in argv.');
      process.exit(2);
    }
    const envVal = process.env[opts.saltEnv];
    if (!envVal || envVal.length === 0) {
      console.error(`Error: environment variable "${opts.saltEnv}" specified via --salt is unset or empty.`);
      process.exit(2);
    }
    salt = envVal;
    saltMode = `env:${opts.saltEnv}`;
  } else {
    salt = crypto.randomBytes(32).toString('hex');
  }

  let payload;
  try {
    const rawText = fs.readFileSync(path.resolve(opts.input), 'utf8');
    payload = JSON.parse(rawText);
  } catch (err) {
    console.error(`Error reading/parsing input JSON: ${err.message}`);
    process.exit(1);
  }

  let collected;
  try {
    collected = collectRollbackTraces(payload, { salt });
  } catch (err) {
    console.error(`Aborted before writing output: ${err.message}`);
    process.exit(1);
  }

  const outPath = path.resolve(opts.output);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const chunk = collected.map((item) => item.serialized).join('\n') + (collected.length > 0 ? '\n' : '');
  fs.appendFileSync(outPath, chunk, 'utf8');

  console.log(
    JSON.stringify({
      ok: true,
      schema_version: SCHEMA_VERSION,
      records_written: collected.length,
      salt_mode: saltMode,
      raw_values_retained: 0,
      leak_gate: 'passed',
    })
  );
}

const isCliEntry = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isCliEntry) {
  main();
}
