#!/usr/bin/env node
/**
 * Standalone offline CLI verifier for SSANJ Code Proof Bundles.
 *
 * Usage:
 *   ssanj-verify --audit <path> --pubkey <path> [--diff <path>] [--json]
 *
 * Exit codes:
 *   0  Valid proof bundle
 *   1  Verification mismatch, tampered event/diff, invalid signature, or schema error
 *   2  Usage error or I/O error
 */

import fs from 'node:fs';
import path from 'node:path';
import { verifyAuditBundle } from '../src/index.mjs';

const USAGE =
  'Usage: ssanj-verify --audit <path> --pubkey <path> [--diff <path>] [--json]\n' +
  '\n' +
  'Options:\n' +
  '  --audit <path>   Path to .ssanj/audit.jsonl proof log (required)\n' +
  '  --pubkey <path>  Path to Ed25519 SPKI PEM public key (required)\n' +
  '  --diff <path>    Path to exact UTF-8 Git diff file to bind against audit log\n' +
  '  --json           Emit deterministic JSON verification report to stdout\n' +
  '  -h, --help       Show this help text\n' +
  '\n' +
  'Exit codes:\n' +
  '  0  Valid proof bundle\n' +
  '  1  Verification failure (tamper, hash/signature/diff mismatch, schema error)\n' +
  '  2  Usage or I/O error';

function parseArgs(argv) {
  const opts = {
    auditPath: null,
    pubkeyPath: null,
    diffPath: null,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i];
    if (raw === '--help' || raw === '-h') {
      opts.help = true;
      continue;
    }
    if (raw === '--json') {
      opts.json = true;
      continue;
    }

    let flag = raw;
    let inlineValue = null;
    const eqIdx = raw.indexOf('=');
    if (raw.startsWith('--') && eqIdx !== -1) {
      flag = raw.slice(0, eqIdx);
      inlineValue = raw.slice(eqIdx + 1);
    }

    const consumeValue = () => {
      if (inlineValue !== null) {
        if (inlineValue.length === 0) {
          throw new Error(`Flag ${flag} requires a non-empty path value`);
        }
        return inlineValue;
      }
      if (i + 1 >= argv.length) {
        throw new Error(`Flag ${flag} requires a value`);
      }
      i += 1;
      const val = argv[i];
      if (val.length === 0) {
        throw new Error(`Flag ${flag} requires a non-empty path value`);
      }
      return val;
    };

    if (flag === '--audit') {
      if (opts.auditPath !== null) throw new Error('Duplicate flag --audit');
      opts.auditPath = consumeValue();
    } else if (flag === '--pubkey') {
      if (opts.pubkeyPath !== null) throw new Error('Duplicate flag --pubkey');
      opts.pubkeyPath = consumeValue();
    } else if (flag === '--diff') {
      if (opts.diffPath !== null) throw new Error('Duplicate flag --diff');
      opts.diffPath = consumeValue();
    } else {
      throw new Error(`Unknown argument: ${raw}`);
    }
  }

  return opts;
}

function readUtf8File(filePath, label) {
  const resolved = path.resolve(filePath);
  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch (err) {
    throw new Error(`Cannot access ${label} file "${filePath}": ${err.message}`);
  }
  if (!stat.isFile()) {
    throw new Error(`${label} path "${filePath}" is not a regular file`);
  }
  try {
    return fs.readFileSync(resolved, 'utf8');
  } catch (err) {
    throw new Error(`Failed to read ${label} file "${filePath}": ${err.message}`);
  }
}

function main() {
  const argv = process.argv.slice(2);
  const jsonRequestedEarly = argv.includes('--json');

  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    if (jsonRequestedEarly) {
      process.stdout.write(
        `${JSON.stringify({ ok: false, eventCount: 0, headHash: null, errors: [{ seq: null, code: 'USAGE_ERROR', message: err.message }] }, null, 2)}\n`
      );
    } else {
      process.stderr.write(`Error: ${err.message}\n\n${USAGE}\n`);
    }
    process.exit(2);
  }

  if (opts.help) {
    process.stdout.write(`${USAGE}\n`);
    process.exit(0);
  }

  if (!opts.auditPath || !opts.pubkeyPath) {
    const missing = [];
    if (!opts.auditPath) missing.push('--audit');
    if (!opts.pubkeyPath) missing.push('--pubkey');
    const message = `Missing required flag(s): ${missing.join(', ')}`;
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify({ ok: false, eventCount: 0, headHash: null, errors: [{ seq: null, code: 'USAGE_ERROR', message }] }, null, 2)}\n`
      );
    } else {
      process.stderr.write(`Error: ${message}\n\n${USAGE}\n`);
    }
    process.exit(2);
  }

  let auditJsonl;
  let publicKeyPem;
  let diffText;
  try {
    auditJsonl = readUtf8File(opts.auditPath, 'audit');
    publicKeyPem = readUtf8File(opts.pubkeyPath, 'pubkey');
    if (opts.diffPath !== null) {
      diffText = readUtf8File(opts.diffPath, 'diff');
    }
  } catch (err) {
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify({ ok: false, eventCount: 0, headHash: null, errors: [{ seq: null, code: 'IO_ERROR', message: err.message }] }, null, 2)}\n`
      );
    } else {
      process.stderr.write(`Error: ${err.message}\n`);
    }
    process.exit(2);
  }

  const result = verifyAuditBundle({ auditJsonl, publicKeyPem, diffText });

  if (opts.json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          ...result,
          auditPath: opts.auditPath,
          pubkeyPath: opts.pubkeyPath,
          diffPath: opts.diffPath,
        },
        null,
        2
      )}\n`
    );
  } else if (result.ok) {
    const diffStatus = opts.diffPath !== null ? ' (diff hash verified)' : '';
    process.stdout.write(
      `OK: Verified ${result.eventCount} event(s)${diffStatus}. headHash=${result.headHash}\n`
    );
  } else {
    process.stderr.write(
      `FAIL: Verification failed with ${result.errors.length} error(s) across ${result.eventCount} line(s):\n`
    );
    for (const err of result.errors) {
      const seqLabel = err.seq === null ? 'global' : `seq=${err.seq}`;
      process.stderr.write(`  [${seqLabel}] ${err.code}: ${err.message}\n`);
    }
  }

  process.exit(result.ok ? 0 : 1);
}

main();
