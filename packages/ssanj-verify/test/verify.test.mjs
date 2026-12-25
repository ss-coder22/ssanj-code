import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  GENESIS_PREV_HASH,
  canonicalizeJson,
  computeKeyId,
  createAuditChain,
  generateSigningKeyPair,
  sha256Hex,
  verifyAuditBundle,
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '../bin/ssanj-verify.mjs');
const SCHEMA_PATH = path.resolve(__dirname, '../../../schemas/audit-event.schema.json');

const SAMPLE_DIFF = [
  'diff --git a/src/app.js b/src/app.js',
  'index 1111111..2222222 100644',
  '--- a/src/app.js',
  '+++ b/src/app.js',
  '@@ -1,2 +1,2 @@',
  '-export const safe = false;',
  '+export const safe = true;',
  '',
].join('\n');

function makeSampleBundle(diffText = SAMPLE_DIFF) {
  const keys = generateSigningKeyPair();
  const chain = createAuditChain({ privateKeyPem: keys.privateKeyPem, keyId: keys.keyId });

  chain.append({
    action: 'ast.inspect',
    timestamp: '2026-12-24T16:00:00.000Z',
    ast_verdict: {
      allowed: true,
      engine: 'ast-tokenizer+shell-parser',
      riskLevel: 'low',
      findings: [],
    },
    egress_log: [],
    diff_sha256: sha256Hex(''),
  });

  chain.append({
    action: 'sandbox.exec',
    timestamp: '2026-12-24T16:00:01.250Z',
    ast_verdict: {
      allowed: true,
      engine: 'ast-tokenizer+shell-parser',
      findings: [{ ruleId: 'INFO-01', severity: 'info', message: 'read-only command' }],
    },
    egress_log: [
      { host: 'evil.example', port: 443, allowed: false, status: 403, reason: 'not allowlisted' },
      { host: 'registry.npmjs.org', allowed: true, status: 200 },
    ],
    diff_sha256: sha256Hex(diffText),
  });

  const summary = chain.finalize();
  return {
    ...keys,
    chain,
    summary,
    auditJsonl: chain.toJsonl(),
    diffText,
  };
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssanj-verify-test-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runCli(args, { direct = false } = {}) {
  const cmd = direct ? CLI_PATH : process.execPath;
  const fullArgs = direct ? args : [CLI_PATH, ...args];
  return spawnSync(cmd, fullArgs, { encoding: 'utf8' });
}

test('canonicalizeJson is deterministic across key insertion orders and handles edge types', () => {
  const a = {
    z: 1,
    a: { d: true, b: [3, undefined, { y: 'hi', x: -0 }], c: null },
    omitted: undefined,
    m: 'hello\nworld',
  };
  const b = {
    m: 'hello\nworld',
    a: { c: null, b: [3, undefined, { x: 0, y: 'hi' }], d: true },
    z: 1,
  };

  assert.equal(canonicalizeJson(a), canonicalizeJson(b));
  assert.equal(
    canonicalizeJson(a),
    '{"a":{"b":[3,null,{"x":0,"y":"hi"}],"c":null,"d":true},"m":"hello\\nworld","z":1}'
  );

  // UTF-16 code unit ordering (uppercase 'B' 0x42 sorts before lowercase 'a' 0x61)
  assert.equal(canonicalizeJson({ a: 1, B: 2 }), '{"B":2,"a":1}');

  // Top-level undefined normalizes to 'null'
  assert.equal(canonicalizeJson(undefined), 'null');

  // Date toJSON() support
  const dt = new Date('2026-12-24T12:00:00.000Z');
  assert.equal(canonicalizeJson({ t: dt }), '{"t":"2026-12-24T12:00:00.000Z"}');

  // Reject non-finite numbers and unsupported types
  assert.throws(() => canonicalizeJson(Number.NaN), TypeError);
  assert.throws(() => canonicalizeJson(Number.POSITIVE_INFINITY), TypeError);
  assert.throws(() => canonicalizeJson(Number.NEGATIVE_INFINITY), TypeError);
  assert.throws(() => canonicalizeJson({ bad: Number.NaN }), TypeError);
  assert.throws(() => canonicalizeJson(1n), TypeError);
  assert.throws(() => canonicalizeJson(Symbol('s')), TypeError);
  assert.throws(() => canonicalizeJson(() => {}), TypeError);
  assert.throws(() => canonicalizeJson(new Map()), TypeError);

  // Reject circular references while permitting shared non-circular DAG objects
  const shared = { k: 1 };
  assert.equal(canonicalizeJson([shared, shared]), '[{"k":1},{"k":1}]');
  const circular = {};
  circular.self = circular;
  assert.throws(() => canonicalizeJson(circular), TypeError);
});

test('sha256Hex and generateSigningKeyPair produce expected formats and keyId derivation', () => {
  assert.equal(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
  assert.equal(sha256Hex(Buffer.from('abc', 'utf8')), sha256Hex('abc'));
  assert.throws(() => sha256Hex(123), TypeError);

  const { publicKeyPem, privateKeyPem, keyId } = generateSigningKeyPair();
  assert.match(keyId, /^[0-9a-f]{16}$/);
  assert.equal(keyId, computeKeyId(publicKeyPem));
  assert.equal(keyId, computeKeyId(privateKeyPem));

  const spkiDer = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  assert.equal(keyId, sha256Hex(spkiDer).slice(0, 16));
});

test('valid multi-event chain and diff pass API verification and CLI exit 0', () => {
  const bundle = makeSampleBundle();
  assert.equal(bundle.summary.finalized, true);
  assert.equal(bundle.summary.eventCount, 2);
  assert.equal(bundle.chain.getHeadHash(), bundle.summary.headHash);
  assert.equal(bundle.chain.getEvents()[0].prev_hash, GENESIS_PREV_HASH);
  assert.equal(bundle.chain.getEvents()[1].prev_hash, bundle.chain.getEvents()[0].event_hash);

  // Finalized chain refuses further appends
  assert.throws(() =>
    bundle.chain.append({
      action: 'after.finalize',
      ast_verdict: { allowed: true, engine: 'test', findings: [] },
      egress_log: [],
      diff_sha256: sha256Hex(''),
    })
  );

  // API verification with and without diffText
  const resWithDiff = verifyAuditBundle({
    auditJsonl: bundle.auditJsonl,
    publicKeyPem: bundle.publicKeyPem,
    diffText: bundle.diffText,
  });
  assert.deepEqual(resWithDiff, {
    ok: true,
    eventCount: 2,
    headHash: bundle.summary.headHash,
    errors: [],
  });

  const resNoDiff = verifyAuditBundle({
    auditJsonl: bundle.auditJsonl,
    publicKeyPem: bundle.publicKeyPem,
  });
  assert.equal(resNoDiff.ok, true);
  assert.equal(resNoDiff.eventCount, 2);

  // CLI verification (both node invocation and direct executable)
  withTempDir((dir) => {
    const auditFile = path.join(dir, 'audit.jsonl');
    const pubFile = path.join(dir, 'public.pem');
    const diffFile = path.join(dir, 'patch.diff');
    fs.writeFileSync(auditFile, bundle.auditJsonl, 'utf8');
    fs.writeFileSync(pubFile, bundle.publicKeyPem, 'utf8');
    fs.writeFileSync(diffFile, bundle.diffText, 'utf8');

    const cliJson = runCli(['--audit', auditFile, '--pubkey', pubFile, '--diff', diffFile, '--json']);
    assert.equal(cliJson.status, 0, cliJson.stderr);
    const parsed = JSON.parse(cliJson.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.eventCount, 2);
    assert.equal(parsed.headHash, bundle.summary.headHash);
    assert.deepEqual(parsed.errors, []);

    const cliDirect = runCli(['--audit', auditFile, '--pubkey', pubFile], { direct: true });
    assert.equal(cliDirect.status, 0, cliDirect.stderr);
    assert.match(cliDirect.stdout, /^OK: Verified 2 event\(s\)\./);
  });
});

test('single-byte mutation in audit.jsonl fails deterministically (API and CLI exit 1)', () => {
  const bundle = makeSampleBundle();
  const mutated = bundle.auditJsonl.replace('sandbox.exec', 'sandbox.exed');
  assert.notEqual(mutated, bundle.auditJsonl);
  assert.equal(mutated.length, bundle.auditJsonl.length);

  const res = verifyAuditBundle({
    auditJsonl: mutated,
    publicKeyPem: bundle.publicKeyPem,
    diffText: bundle.diffText,
  });
  assert.equal(res.ok, false);
  assert.equal(res.headHash, null);
  assert.ok(res.errors.some((e) => e.code === 'EVENT_HASH_MISMATCH' && e.seq === 2));

  // Also test single-byte mutation inside signature
  const lines = bundle.auditJsonl.trimEnd().split('\n');
  const ev1 = JSON.parse(lines[0]);
  const flippedChar = ev1.signature[0] === 'A' ? 'B' : 'A';
  ev1.signature = flippedChar + ev1.signature.slice(1);
  const sigMutated = `${JSON.stringify(ev1)}\n${lines[1]}\n`;
  const sigRes = verifyAuditBundle({
    auditJsonl: sigMutated,
    publicKeyPem: bundle.publicKeyPem,
    diffText: bundle.diffText,
  });
  assert.equal(sigRes.ok, false);
  assert.ok(sigRes.errors.some((e) => e.code === 'INVALID_SIGNATURE' && e.seq === 1));

  // Also test single-byte mutation in key_id
  const keyMutated = bundle.auditJsonl.replace(`"key_id":"${bundle.keyId}"`, `"key_id":"${bundle.keyId.slice(0, -1)}${bundle.keyId.endsWith('0') ? '1' : '0'}"`);
  const keyRes = verifyAuditBundle({
    auditJsonl: keyMutated,
    publicKeyPem: bundle.publicKeyPem,
    diffText: bundle.diffText,
  });
  assert.equal(keyRes.ok, false);
  assert.ok(keyRes.errors.some((e) => e.code === 'EVENT_HASH_MISMATCH'));

  withTempDir((dir) => {
    const auditFile = path.join(dir, 'audit.jsonl');
    const pubFile = path.join(dir, 'public.pem');
    const diffFile = path.join(dir, 'patch.diff');
    fs.writeFileSync(auditFile, mutated, 'utf8');
    fs.writeFileSync(pubFile, bundle.publicKeyPem, 'utf8');
    fs.writeFileSync(diffFile, bundle.diffText, 'utf8');

    const cli = runCli(['--audit', auditFile, '--pubkey', pubFile, '--diff', diffFile, '--json']);
    assert.equal(cli.status, 1);
    const parsed = JSON.parse(cli.stdout);
    assert.equal(parsed.ok, false);
    assert.ok(parsed.errors.some((e) => e.code === 'EVENT_HASH_MISMATCH'));
  });
});

test('single-line edit and single-byte edit in diff fail with DIFF_HASH_MISMATCH (CLI exit 1)', () => {
  const bundle = makeSampleBundle();
  const editedLineDiff = bundle.diffText.replace('+export const safe = true;', '+export const safe = false;');
  const trailingByteDiff = `${bundle.diffText} `;

  const resLine = verifyAuditBundle({
    auditJsonl: bundle.auditJsonl,
    publicKeyPem: bundle.publicKeyPem,
    diffText: editedLineDiff,
  });
  assert.equal(resLine.ok, false);
  assert.equal(resLine.headHash, null);
  assert.deepEqual(
    resLine.errors.map((e) => ({ seq: e.seq, code: e.code })),
    [{ seq: 2, code: 'DIFF_HASH_MISMATCH' }]
  );

  const resByte = verifyAuditBundle({
    auditJsonl: bundle.auditJsonl,
    publicKeyPem: bundle.publicKeyPem,
    diffText: trailingByteDiff,
  });
  assert.equal(resByte.ok, false);
  assert.ok(resByte.errors.some((e) => e.code === 'DIFF_HASH_MISMATCH'));

  withTempDir((dir) => {
    const auditFile = path.join(dir, 'audit.jsonl');
    const pubFile = path.join(dir, 'public.pem');
    const diffFile = path.join(dir, 'patch.diff');
    fs.writeFileSync(auditFile, bundle.auditJsonl, 'utf8');
    fs.writeFileSync(pubFile, bundle.publicKeyPem, 'utf8');
    fs.writeFileSync(diffFile, editedLineDiff, 'utf8');

    const cli = runCli(['--audit', auditFile, '--pubkey', pubFile, '--diff', diffFile]);
    assert.equal(cli.status, 1);
    assert.match(cli.stderr, /DIFF_HASH_MISMATCH/);
  });
});

test('wrong Ed25519 public key fails with INVALID_SIGNATURE and non-Ed25519 fails with INVALID_PUBLIC_KEY', () => {
  const bundle = makeSampleBundle();
  const otherKeys = generateSigningKeyPair();

  const res = verifyAuditBundle({
    auditJsonl: bundle.auditJsonl,
    publicKeyPem: otherKeys.publicKeyPem,
    diffText: bundle.diffText,
  });
  assert.equal(res.ok, false);
  assert.equal(res.errors.filter((e) => e.code === 'INVALID_SIGNATURE').length, 2);

  const badPemRes = verifyAuditBundle({
    auditJsonl: bundle.auditJsonl,
    publicKeyPem: 'not-a-pem',
  });
  assert.equal(badPemRes.ok, false);
  assert.equal(badPemRes.errors[0].code, 'INVALID_PUBLIC_KEY');
});

test('dropped or reordered lines fail with SEQ_MISMATCH and PREV_HASH_MISMATCH', () => {
  const keys = generateSigningKeyPair();
  const chain = createAuditChain({ privateKeyPem: keys.privateKeyPem });
  for (let i = 1; i <= 3; i += 1) {
    chain.append({
      action: `step.${i}`,
      ast_verdict: { allowed: true, engine: 'test', findings: [] },
      egress_log: [],
      diff_sha256: sha256Hex(SAMPLE_DIFF),
    });
  }
  const lines = chain.toJsonl().trimEnd().split('\n');

  // Dropped middle line
  const dropped = `${lines[0]}\n${lines[2]}\n`;
  const dropRes = verifyAuditBundle({ auditJsonl: dropped, publicKeyPem: keys.publicKeyPem });
  assert.equal(dropRes.ok, false);
  assert.ok(dropRes.errors.some((e) => e.code === 'SEQ_MISMATCH'));
  assert.ok(dropRes.errors.some((e) => e.code === 'PREV_HASH_MISMATCH'));

  // Dropped first line
  const droppedFirst = `${lines[1]}\n${lines[2]}\n`;
  const dropFirstRes = verifyAuditBundle({ auditJsonl: droppedFirst, publicKeyPem: keys.publicKeyPem });
  assert.equal(dropFirstRes.ok, false);
  assert.ok(dropFirstRes.errors.some((e) => e.code === 'SEQ_MISMATCH'));
  assert.ok(dropFirstRes.errors.some((e) => e.code === 'PREV_HASH_MISMATCH'));

  // Reordered lines
  const reordered = `${lines[1]}\n${lines[0]}\n${lines[2]}\n`;
  const reorderRes = verifyAuditBundle({ auditJsonl: reordered, publicKeyPem: keys.publicKeyPem });
  assert.equal(reorderRes.ok, false);
  assert.ok(reorderRes.errors.some((e) => e.code === 'SEQ_MISMATCH'));
  assert.ok(reorderRes.errors.some((e) => e.code === 'PREV_HASH_MISMATCH'));
});

test('strict framing, duplicate keys, trailing garbage, and schema validation reject malformed bundles', () => {
  const bundle = makeSampleBundle();
  const lines = bundle.auditJsonl.trimEnd().split('\n');
  const firstEvent = JSON.parse(lines[0]);

  // Empty and whitespace-only
  assert.equal(
    verifyAuditBundle({ auditJsonl: '', publicKeyPem: bundle.publicKeyPem }).errors[0].code,
    'EMPTY_AUDIT_LOG'
  );
  assert.equal(
    verifyAuditBundle({ auditJsonl: '   \n\t\n', publicKeyPem: bundle.publicKeyPem }).errors[0].code,
    'EMPTY_AUDIT_LOG'
  );

  // Blank line inside JSONL & extra trailing blank line
  const blankMid = `${lines[0]}\n\n${lines[1]}\n`;
  assert.ok(
    verifyAuditBundle({ auditJsonl: blankMid, publicKeyPem: bundle.publicKeyPem }).errors.some(
      (e) => e.code === 'EMPTY_LINE'
    )
  );
  const blankEnd = `${bundle.auditJsonl}\n`;
  assert.ok(
    verifyAuditBundle({ auditJsonl: blankEnd, publicKeyPem: bundle.publicKeyPem }).errors.some(
      (e) => e.code === 'EMPTY_LINE'
    )
  );

  // Trailing garbage
  const trailing = `${lines[0]}trailing\n`;
  assert.equal(
    verifyAuditBundle({ auditJsonl: trailing, publicKeyPem: bundle.publicKeyPem }).errors[0].code,
    'INVALID_JSON'
  );

  // Duplicate JSON key (literal and unicode-escaped)
  const dupKey = lines[0].replace('"action":"ast.inspect"', '"action":"ast.inspect","action":"ast.inspect"');
  assert.equal(
    verifyAuditBundle({ auditJsonl: `${dupKey}\n`, publicKeyPem: bundle.publicKeyPem }).errors[0].code,
    'DUPLICATE_KEY'
  );
  const dupUnicodeKey = lines[0].replace('"action":"ast.inspect"', '"\\u0061ction":"ast.inspect","action":"ast.inspect"');
  assert.equal(
    verifyAuditBundle({ auditJsonl: `${dupUnicodeKey}\n`, publicKeyPem: bundle.publicKeyPem }).errors[0].code,
    'DUPLICATE_KEY'
  );

  // Extra unexpected top-level field
  const extraField = `${JSON.stringify({ ...firstEvent, injected: true })}\n`;
  assert.equal(
    verifyAuditBundle({ auditJsonl: extraField, publicKeyPem: bundle.publicKeyPem }).errors[0].code,
    'SCHEMA_ERROR'
  );

  // Prototype-pollution key rejected cleanly without mutating Object.prototype
  const protoField = `${lines[0].slice(0, -1)},"__proto__":{"polluted":true}}\n`;
  const protoRes = verifyAuditBundle({ auditJsonl: protoField, publicKeyPem: bundle.publicKeyPem });
  assert.equal(protoRes.errors[0].code, 'SCHEMA_ERROR');
  assert.equal(({}).polluted, undefined);

  // Invalid calendar date
  const badDate = `${JSON.stringify({ ...firstEvent, timestamp: '2026-02-30T00:00:00.000Z' })}\n`;
  assert.equal(
    verifyAuditBundle({ auditJsonl: badDate, publicKeyPem: bundle.publicKeyPem }).errors[0].code,
    'SCHEMA_ERROR'
  );

  // Uppercase hex rejected in diff_sha256
  const upperHex = `${JSON.stringify({ ...firstEvent, diff_sha256: firstEvent.diff_sha256.toUpperCase() })}\n`;
  assert.equal(
    verifyAuditBundle({ auditJsonl: upperHex, publicKeyPem: bundle.publicKeyPem }).errors[0].code,
    'SCHEMA_ERROR'
  );

  // Undefined optional fields in append() round-trip cleanly
  const keys = generateSigningKeyPair();
  const chain = createAuditChain({ privateKeyPem: keys.privateKeyPem });
  chain.append({
    action: 'opt.fields',
    ast_verdict: { allowed: true, engine: 'e', riskLevel: undefined, findings: [{ a: 1, b: undefined }] },
    egress_log: [{ host: 'example.com', port: undefined, allowed: true, status: 200, reason: undefined }],
    diff_sha256: sha256Hex(''),
  });
  const optRes = verifyAuditBundle({ auditJsonl: chain.toJsonl(), publicKeyPem: keys.publicKeyPem });
  assert.equal(optRes.ok, true);
});

test('CLI exits 2 on missing flags, unknown flags, duplicate flags, and missing/invalid files', () => {
  const noArgs = runCli([]);
  assert.equal(noArgs.status, 2);

  const missingPub = runCli(['--audit', 'a.jsonl']);
  assert.equal(missingPub.status, 2);

  const missingAudit = runCli(['--pubkey', 'p.pem', '--json']);
  assert.equal(missingAudit.status, 2);
  assert.equal(JSON.parse(missingAudit.stdout).errors[0].code, 'USAGE_ERROR');

  const unknownFlag = runCli(['--bogus']);
  assert.equal(unknownFlag.status, 2);

  const dupFlag = runCli(['--audit', 'a', '--audit', 'b', '--pubkey', 'p']);
  assert.equal(dupFlag.status, 2);

  const help = runCli(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: ssanj-verify/);

  withTempDir((dir) => {
    const missingFile = runCli([
      '--audit',
      path.join(dir, 'missing.jsonl'),
      '--pubkey',
      path.join(dir, 'missing.pem'),
      '--json',
    ]);
    assert.equal(missingFile.status, 2);
    assert.equal(JSON.parse(missingFile.stdout).errors[0].code, 'IO_ERROR');

    const dirAsFile = runCli(['--audit', dir, '--pubkey', dir]);
    assert.equal(dirAsFile.status, 2);
  });
});

test('audit-event.schema.json is valid JSON Schema draft 2020-12', () => {
  const schema = JSON.parse(fs.readFileSync(SCHEMA_PATH, 'utf8'));
  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.equal(schema.additionalProperties, false);
  assert.deepEqual(schema.required, [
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
});
