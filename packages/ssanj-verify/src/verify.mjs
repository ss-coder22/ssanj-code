import crypto from 'node:crypto';
import { canonicalizeJson, isPlainObject, sha256Hex } from './canonical.mjs';

export const GENESIS_PREV_HASH = '0'.repeat(64);

const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const VALID_RISK_LEVELS = new Set(['low', 'medium', 'high', 'critical']);

const ALLOWED_EVENT_KEYS = new Set([
  'seq',
  'timestamp',
  'action',
  'ast_verdict',
  'egress_log',
  'diff_sha256',
  'prev_hash',
  'event_hash',
  'key_id',
  'signature',
]);

const ALLOWED_PAYLOAD_KEYS = new Set([
  'timestamp',
  'action',
  'ast_verdict',
  'egress_log',
  'diff_sha256',
]);

const ALLOWED_AST_VERDICT_KEYS = new Set(['allowed', 'engine', 'findings', 'riskLevel']);
const ALLOWED_EGRESS_KEYS = new Set(['host', 'port', 'allowed', 'status', 'reason']);

/**
 * Validate an ISO-8601 UTC timestamp string including real calendar date check.
 * @param {unknown} value
 * @returns {boolean}
 */
export function isValidIsoUtcTimestamp(value) {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) {
    return false;
  }
  const datePart = value.slice(0, 10);
  const [year, month, day] = datePart.split('-').map(Number);
  const timePart = value.slice(11, 19);
  const [hour, minute, second] = timePart.split(':').map(Number);
  if (hour > 23 || minute > 59 || second > 59) {
    return false;
  }
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) {
    return false;
  }
  const check = new Date(parsed);
  return (
    check.getUTCFullYear() === year &&
    check.getUTCMonth() + 1 === month &&
    check.getUTCDate() === day
  );
}

/**
 * Validate core payload fields shared between chain creation and verification.
 * Returns an array of error message strings.
 *
 * @param {unknown} payload
 * @param {{ requireTimestamp: boolean, allowEnvelopeFields: boolean }} options
 * @returns {string[]}
 */
export function validateEventFields(payload, { requireTimestamp, allowEnvelopeFields }) {
  const issues = [];
  if (!isPlainObject(payload)) {
    return ['Event must be a JSON object'];
  }

  const allowedKeys = allowEnvelopeFields ? ALLOWED_EVENT_KEYS : ALLOWED_PAYLOAD_KEYS;
  for (const key of Object.keys(payload)) {
    if (!allowedKeys.has(key)) {
      issues.push(`Unexpected field "${key}"`);
    }
  }

  if (requireTimestamp || payload.timestamp !== undefined) {
    if (!isValidIsoUtcTimestamp(payload.timestamp)) {
      issues.push('"timestamp" must be a valid ISO-8601 UTC string (e.g. 2026-12-24T16:53:00.000Z)');
    }
  }

  if (typeof payload.action !== 'string' || payload.action.trim().length === 0) {
    issues.push('"action" must be a non-empty string');
  }

  if (!isPlainObject(payload.ast_verdict)) {
    issues.push('"ast_verdict" must be an object');
  } else {
    const verdict = payload.ast_verdict;
    for (const key of Object.keys(verdict)) {
      if (!ALLOWED_AST_VERDICT_KEYS.has(key)) {
        issues.push(`Unexpected field "ast_verdict.${key}"`);
      }
    }
    if (typeof verdict.allowed !== 'boolean') {
      issues.push('"ast_verdict.allowed" must be a boolean');
    }
    if (typeof verdict.engine !== 'string' || verdict.engine.trim().length === 0) {
      issues.push('"ast_verdict.engine" must be a non-empty string');
    }
    if (verdict.riskLevel !== undefined && !VALID_RISK_LEVELS.has(verdict.riskLevel)) {
      issues.push('"ast_verdict.riskLevel" must be one of: low, medium, high, critical');
    }
    if (!Array.isArray(verdict.findings)) {
      issues.push('"ast_verdict.findings" must be an array of objects');
    } else {
      for (let i = 0; i < verdict.findings.length; i += 1) {
        if (!isPlainObject(verdict.findings[i])) {
          issues.push(`"ast_verdict.findings[${i}]" must be an object`);
        }
      }
    }
  }

  if (!Array.isArray(payload.egress_log)) {
    issues.push('"egress_log" must be an array');
  } else {
    for (let i = 0; i < payload.egress_log.length; i += 1) {
      const entry = payload.egress_log[i];
      if (!isPlainObject(entry)) {
        issues.push(`"egress_log[${i}]" must be an object`);
        continue;
      }
      for (const key of Object.keys(entry)) {
        if (!ALLOWED_EGRESS_KEYS.has(key)) {
          issues.push(`Unexpected field "egress_log[${i}].${key}"`);
        }
      }
      if (typeof entry.host !== 'string' || entry.host.trim().length === 0) {
        issues.push(`"egress_log[${i}].host" must be a non-empty string`);
      }
      if (entry.port !== undefined) {
        if (!Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535) {
          issues.push(`"egress_log[${i}].port" must be an integer between 1 and 65535`);
        }
      }
      if (typeof entry.allowed !== 'boolean') {
        issues.push(`"egress_log[${i}].allowed" must be a boolean`);
      }
      if (!Number.isInteger(entry.status) || entry.status < 0 || entry.status > 599) {
        issues.push(`"egress_log[${i}].status" must be an integer between 0 and 599`);
      }
      if (entry.reason !== undefined && typeof entry.reason !== 'string') {
        issues.push(`"egress_log[${i}].reason" must be a string`);
      }
    }
  }

  if (typeof payload.diff_sha256 !== 'string' || !HEX64_RE.test(payload.diff_sha256)) {
    issues.push('"diff_sha256" must be a 64-character lowercase hex SHA-256 string');
  }

  if (allowEnvelopeFields) {
    if (!Number.isInteger(payload.seq) || payload.seq < 1) {
      issues.push('"seq" must be an integer >= 1');
    }
    if (typeof payload.prev_hash !== 'string' || !HEX64_RE.test(payload.prev_hash)) {
      issues.push('"prev_hash" must be a 64-character lowercase hex SHA-256 string');
    }
    if (typeof payload.event_hash !== 'string' || !HEX64_RE.test(payload.event_hash)) {
      issues.push('"event_hash" must be a 64-character lowercase hex SHA-256 string');
    }
    if (
      typeof payload.key_id !== 'string' ||
      payload.key_id.length < 1 ||
      payload.key_id.length > 128 ||
      payload.key_id.trim().length === 0
    ) {
      issues.push('"key_id" must be a non-empty string (1..128 chars)');
    }
    if (
      typeof payload.signature !== 'string' ||
      payload.signature.length === 0 ||
      !STRICT_BASE64_RE.test(payload.signature)
    ) {
      issues.push('"signature" must be a valid non-empty standard base64 string');
    }
  }

  return issues;
}

/**
 * Strict RFC 8259 JSON parser that rejects duplicate object keys at any nesting depth
 * and rejects any trailing garbage after the root JSON value.
 *
 * @param {string} text
 * @returns {{ ok: true, value: unknown } | { ok: false, code: 'DUPLICATE_KEY' | 'INVALID_JSON', message: string }}
 */
export function parseStrictJsonNoDuplicates(text) {
  let i = 0;
  const len = text.length;

  function skipWs() {
    while (i < len) {
      const ch = text.charCodeAt(i);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        i += 1;
      } else {
        break;
      }
    }
  }

  function makeError(code, message) {
    return { ok: false, code, message };
  }

  function parseStringRaw() {
    if (text.charCodeAt(i) !== 0x22) {
      return makeError('INVALID_JSON', `Expected '"' at offset ${i}`);
    }
    const start = i;
    i += 1;
    while (i < len) {
      const ch = text.charCodeAt(i);
      if (ch === 0x22) {
        i += 1;
        const slice = text.slice(start, i);
        try {
          return { ok: true, value: JSON.parse(slice) };
        } catch (err) {
          return makeError('INVALID_JSON', `Invalid JSON string at offset ${start}: ${err.message}`);
        }
      }
      if (ch === 0x5c) {
        i += 1;
        if (i >= len) {
          return makeError('INVALID_JSON', `Unterminated escape sequence at offset ${start}`);
        }
        const esc = text.charCodeAt(i);
        if (esc === 0x75) {
          // \uXXXX
          if (i + 4 >= len) {
            return makeError('INVALID_JSON', `Invalid unicode escape at offset ${i}`);
          }
          i += 5;
        } else {
          i += 1;
        }
      } else if (ch < 0x20) {
        return makeError('INVALID_JSON', `Unescaped control character in string at offset ${i}`);
      } else {
        i += 1;
      }
    }
    return makeError('INVALID_JSON', `Unterminated string starting at offset ${start}`);
  }

  function parseNumber() {
    const start = i;
    if (text.charCodeAt(i) === 0x2d) i += 1;
    if (i >= len) return makeError('INVALID_JSON', `Invalid number at offset ${start}`);
    if (text.charCodeAt(i) === 0x30) {
      i += 1;
    } else if (text.charCodeAt(i) >= 0x31 && text.charCodeAt(i) <= 0x39) {
      while (i < len && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i += 1;
    } else {
      return makeError('INVALID_JSON', `Invalid number at offset ${start}`);
    }
    if (i < len && text.charCodeAt(i) === 0x2e) {
      i += 1;
      if (i >= len || text.charCodeAt(i) < 0x30 || text.charCodeAt(i) > 0x39) {
        return makeError('INVALID_JSON', `Invalid fractional number at offset ${start}`);
      }
      while (i < len && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i += 1;
    }
    if (i < len && (text.charCodeAt(i) === 0x65 || text.charCodeAt(i) === 0x45)) {
      i += 1;
      if (i < len && (text.charCodeAt(i) === 0x2b || text.charCodeAt(i) === 0x2d)) i += 1;
      if (i >= len || text.charCodeAt(i) < 0x30 || text.charCodeAt(i) > 0x39) {
        return makeError('INVALID_JSON', `Invalid exponent in number at offset ${start}`);
      }
      while (i < len && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i += 1;
    }
    const num = Number(text.slice(start, i));
    if (!Number.isFinite(num)) {
      return makeError('INVALID_JSON', `Non-finite number at offset ${start}`);
    }
    return { ok: true, value: num };
  }

  function parseObject() {
    i += 1; // skip '{'
    skipWs();
    const obj = {};
    const seenKeys = new Set();
    if (i < len && text.charCodeAt(i) === 0x7d) {
      i += 1;
      return { ok: true, value: obj };
    }
    while (i < len) {
      skipWs();
      const keyRes = parseStringRaw();
      if (!keyRes.ok) return keyRes;
      const key = keyRes.value;
      if (seenKeys.has(key)) {
        return makeError('DUPLICATE_KEY', `Duplicate JSON object key "${key}"`);
      }
      seenKeys.add(key);
      skipWs();
      if (i >= len || text.charCodeAt(i) !== 0x3a) {
        return makeError('INVALID_JSON', `Expected ':' after key "${key}" at offset ${i}`);
      }
      i += 1;
      skipWs();
      const valRes = parseValue();
      if (!valRes.ok) return valRes;
      Object.defineProperty(obj, key, {
        value: valRes.value,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      skipWs();
      if (i >= len) {
        return makeError('INVALID_JSON', 'Unterminated object');
      }
      const delim = text.charCodeAt(i);
      if (delim === 0x7d) {
        i += 1;
        return { ok: true, value: obj };
      }
      if (delim !== 0x2c) {
        return makeError('INVALID_JSON', `Expected ',' or '}' in object at offset ${i}`);
      }
      i += 1;
    }
    return makeError('INVALID_JSON', 'Unterminated object');
  }

  function parseArray() {
    i += 1; // skip '['
    skipWs();
    const arr = [];
    if (i < len && text.charCodeAt(i) === 0x5d) {
      i += 1;
      return { ok: true, value: arr };
    }
    while (i < len) {
      skipWs();
      const valRes = parseValue();
      if (!valRes.ok) return valRes;
      arr.push(valRes.value);
      skipWs();
      if (i >= len) {
        return makeError('INVALID_JSON', 'Unterminated array');
      }
      const delim = text.charCodeAt(i);
      if (delim === 0x5d) {
        i += 1;
        return { ok: true, value: arr };
      }
      if (delim !== 0x2c) {
        return makeError('INVALID_JSON', `Expected ',' or ']' in array at offset ${i}`);
      }
      i += 1;
    }
    return makeError('INVALID_JSON', 'Unterminated array');
  }

  function parseValue() {
    skipWs();
    if (i >= len) {
      return makeError('INVALID_JSON', 'Unexpected end of JSON input');
    }
    const ch = text.charCodeAt(i);
    if (ch === 0x7b) return parseObject();
    if (ch === 0x5b) return parseArray();
    if (ch === 0x22) return parseStringRaw();
    if (ch === 0x74) {
      if (text.startsWith('true', i)) {
        i += 4;
        return { ok: true, value: true };
      }
      return makeError('INVALID_JSON', `Invalid token at offset ${i}`);
    }
    if (ch === 0x66) {
      if (text.startsWith('false', i)) {
        i += 5;
        return { ok: true, value: false };
      }
      return makeError('INVALID_JSON', `Invalid token at offset ${i}`);
    }
    if (ch === 0x6e) {
      if (text.startsWith('null', i)) {
        i += 4;
        return { ok: true, value: null };
      }
      return makeError('INVALID_JSON', `Invalid token at offset ${i}`);
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return parseNumber();
    }
    return makeError('INVALID_JSON', `Unexpected character "${text[i]}" at offset ${i}`);
  }

  skipWs();
  const res = parseValue();
  if (!res.ok) return res;
  skipWs();
  if (i !== len) {
    return makeError('INVALID_JSON', `Unexpected trailing content at offset ${i}`);
  }
  return res;
}

/**
 * Strip `event_hash` and `signature` from an event object to construct the hashed payload.
 * @param {Record<string, unknown>} event
 * @returns {Record<string, unknown>}
 */
function withoutHashAndSignature(event) {
  const copy = {};
  for (const [k, v] of Object.entries(event)) {
    if (k === 'event_hash' || k === 'signature') continue;
    copy[k] = v;
  }
  return copy;
}

/**
 * Verify a hash-chained, Ed25519-signed SSANJ audit bundle offline.
 *
 * @param {{ auditJsonl: string, publicKeyPem: string | Buffer, diffText?: string | Buffer }} params
 * @returns {{ ok: boolean, eventCount: number, headHash: string | null, errors: Array<{ seq: number | null, code: string, message: string }> }}
 */
export function verifyAuditBundle({ auditJsonl, publicKeyPem, diffText } = {}) {
  /** @type {Array<{ seq: number | null, code: string, message: string }>} */
  const errors = [];

  let pubKeyObj;
  try {
    if (typeof publicKeyPem !== 'string' && !Buffer.isBuffer(publicKeyPem)) {
      throw new TypeError('publicKeyPem must be a PEM string or Buffer');
    }
    pubKeyObj = crypto.createPublicKey(publicKeyPem);
    if (pubKeyObj.asymmetricKeyType !== 'ed25519') {
      throw new TypeError(`Expected Ed25519 public key, got "${pubKeyObj.asymmetricKeyType ?? 'unknown'}"`);
    }
  } catch (err) {
    errors.push({
      seq: null,
      code: 'INVALID_PUBLIC_KEY',
      message: `Invalid Ed25519 public key: ${err.message}`,
    });
    return { ok: false, eventCount: 0, headHash: null, errors };
  }

  if (typeof auditJsonl !== 'string' || auditJsonl.trim().length === 0) {
    errors.push({
      seq: null,
      code: 'EMPTY_AUDIT_LOG',
      message: 'audit.jsonl is empty or missing',
    });
    return { ok: false, eventCount: 0, headHash: null, errors };
  }

  // Allow exactly one trailing newline (LF or CRLF); reject any extra blank lines.
  let normalized = auditJsonl;
  if (normalized.endsWith('\r\n')) {
    normalized = normalized.slice(0, -2);
  } else if (normalized.endsWith('\n')) {
    normalized = normalized.slice(0, -1);
  }

  const lines = normalized.split(/\r?\n/);
  let expectedPrevHash = GENESIS_PREV_HASH;
  let lastEvent = null;
  let currentHeadHash = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const expectedSeq = idx + 1;
    const rawLine = lines[idx];

    if (rawLine.trim().length === 0) {
      errors.push({
        seq: expectedSeq,
        code: 'EMPTY_LINE',
        message: `Line ${expectedSeq} is empty`,
      });
      continue;
    }

    const parsed = parseStrictJsonNoDuplicates(rawLine);
    if (!parsed.ok) {
      errors.push({
        seq: expectedSeq,
        code: parsed.code,
        message: `Line ${expectedSeq}: ${parsed.message}`,
      });
      continue;
    }

    const event = parsed.value;
    const schemaIssues = validateEventFields(event, {
      requireTimestamp: true,
      allowEnvelopeFields: true,
    });
    if (schemaIssues.length > 0) {
      errors.push({
        seq: isPlainObject(event) && Number.isInteger(event.seq) ? event.seq : expectedSeq,
        code: 'SCHEMA_ERROR',
        message: `Line ${expectedSeq}: ${schemaIssues.join('; ')}`,
      });
      if (isPlainObject(event) && typeof event.event_hash === 'string' && HEX64_RE.test(event.event_hash)) {
        expectedPrevHash = event.event_hash;
      }
      continue;
    }

    if (event.seq !== expectedSeq) {
      errors.push({
        seq: event.seq,
        code: 'SEQ_MISMATCH',
        message: `Expected seq ${expectedSeq} on line ${expectedSeq}, got ${event.seq}`,
      });
    }

    if (event.prev_hash !== expectedPrevHash) {
      errors.push({
        seq: event.seq,
        code: 'PREV_HASH_MISMATCH',
        message: `prev_hash mismatch at seq ${event.seq}: expected ${expectedPrevHash}, got ${event.prev_hash}`,
      });
    }

    let computedHash;
    try {
      const canonicalPayload = canonicalizeJson(withoutHashAndSignature(event));
      computedHash = sha256Hex(event.prev_hash + canonicalPayload);
    } catch (err) {
      errors.push({
        seq: event.seq,
        code: 'SCHEMA_ERROR',
        message: `Failed to canonicalize event at seq ${event.seq}: ${err.message}`,
      });
      expectedPrevHash = event.event_hash;
      continue;
    }

    if (computedHash !== event.event_hash) {
      errors.push({
        seq: event.seq,
        code: 'EVENT_HASH_MISMATCH',
        message: `event_hash mismatch at seq ${event.seq}: expected ${computedHash}, got ${event.event_hash}`,
      });
    }

    const sigBuf = Buffer.from(event.signature, 'base64');
    if (sigBuf.length !== 64 || sigBuf.toString('base64') !== event.signature) {
      errors.push({
        seq: event.seq,
        code: 'INVALID_SIGNATURE',
        message: `Invalid Ed25519 signature encoding at seq ${event.seq}`,
      });
    } else {
      let sigValid = false;
      try {
        sigValid = crypto.verify(
          null,
          Buffer.from(event.event_hash, 'utf8'),
          pubKeyObj,
          sigBuf
        );
      } catch {
        sigValid = false;
      }
      if (!sigValid) {
        errors.push({
          seq: event.seq,
          code: 'INVALID_SIGNATURE',
          message: `Ed25519 signature verification failed at seq ${event.seq}`,
        });
      }
    }

    expectedPrevHash = event.event_hash;
    currentHeadHash = event.event_hash;
    lastEvent = event;
  }

  if (diffText !== undefined) {
    if (typeof diffText !== 'string' && !Buffer.isBuffer(diffText)) {
      errors.push({
        seq: lastEvent ? lastEvent.seq : null,
        code: 'DIFF_HASH_MISMATCH',
        message: 'diffText must be a UTF-8 string or Buffer',
      });
    } else if (lastEvent !== null) {
      const actualDiffHash = sha256Hex(diffText);
      if (lastEvent.diff_sha256 !== actualDiffHash) {
        errors.push({
          seq: lastEvent.seq,
          code: 'DIFF_HASH_MISMATCH',
          message: `diff_sha256 mismatch at final event seq ${lastEvent.seq}: audit records ${lastEvent.diff_sha256}, diff hashes to ${actualDiffHash}`,
        });
      }
    }
  }

  const ok = errors.length === 0;
  return {
    ok,
    eventCount: lines.length,
    headHash: ok ? currentHeadHash : null,
    errors,
  };
}
