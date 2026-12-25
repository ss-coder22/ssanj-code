# `@ssanj/verify`

Standalone, zero-dependency, open-source cryptographic Proof Bundle verifier for SSANJ Code.

- **License:** MIT License (applies solely to `packages/ssanj-verify/`; see [`LICENSE`](./LICENSE))
- **Version:** `3.5.0`
- **Runtime:** Node.js `>=22.0.0` (uses only built-in `node:crypto`, `node:fs`, `node:path`)
- **External Dependencies:** None (`0`)

## Why Standalone Open Source?

Security teams, auditors, and CI pipelines can independently inspect and execute offline verification of `.ssanj/audit.jsonl` Proof Bundles against an Ed25519 public key and exact Git diff without installing or trusting any proprietary runtime.

## CLI Usage

```bash
node packages/ssanj-verify/bin/ssanj-verify.mjs \
  --audit .ssanj/audit.jsonl \
  --pubkey .ssanj/public.pem \
  --diff patch.diff \
  --json
```

When installed as a bin:

```bash
ssanj-verify --audit .ssanj/audit.jsonl --pubkey .ssanj/public.pem [--diff patch.diff] [--json]
```

### Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | Proof Bundle is valid (schema, sequence, SHA-256 hash chain, Ed25519 signatures, and optional diff digest match) |
| `1` | Verification failure (tampered log, invalid signature, broken hash chain, duplicate keys, schema violation, or diff mismatch) |
| `2` | Usage error or I/O error (missing flags, unknown arguments, unreadable/missing files) |

## Programmatic API

```js
import {
  canonicalizeJson,
  sha256Hex,
  generateSigningKeyPair,
  createAuditChain,
  verifyAuditBundle,
} from '@ssanj/verify';

const { publicKeyPem, privateKeyPem, keyId } = generateSigningKeyPair();
const diffText = 'diff --git a/app.js b/app.js\n...';

const chain = createAuditChain({ privateKeyPem, keyId });
chain.append({
  action: 'ci.verify',
  ast_verdict: { allowed: true, engine: 'ast-tokenizer+shell-parser', findings: [] },
  egress_log: [{ host: 'registry.npmjs.org', port: 443, allowed: false, status: 403, reason: 'not allowlisted' }],
  diff_sha256: sha256Hex(diffText),
});
chain.finalize();

const result = verifyAuditBundle({
  auditJsonl: chain.toJsonl(),
  publicKeyPem,
  diffText,
});
// { ok: true, eventCount: 1, headHash: '...', errors: [] }
```

### Exports

- `canonicalizeJson(value) -> string`: Deterministic RFC 8785-style sorted-key JSON serialization (UTF-16 code unit key ordering; rejects `NaN`, `Infinity`, `-Infinity`, circular references, `bigint`, `symbol`, `function`, and non-plain objects without `toJSON()`; normalizes `-0` to `0`; omits `undefined` object properties; serializes array/top-level `undefined` as `null`).
- `sha256Hex(input) -> string`: Lowercase 64-character hex SHA-256 digest of a UTF-8 string, `Buffer`, or `Uint8Array`.
- `computeKeyId(keyInput) -> string`: First 16 lowercase hex chars of `SHA-256(SPKI DER public key)`.
- `generateSigningKeyPair() -> { publicKeyPem, privateKeyPem, keyId }`: Generates an Ed25519 key pair in SPKI/PKCS#8 PEM format.
- `createAuditChain({ privateKeyPem, keyId? })`: Returns `{ append, finalize, toJsonl, getHeadHash, getEvents }`.
- `verifyAuditBundle({ auditJsonl, publicKeyPem, diffText? })`: Strictly validates JSONL framing, duplicate keys, JSON schema, monotonic `seq`, `prev_hash` linkage, recomputed `event_hash`, canonical Ed25519 signature encoding and verification, and optional `diffText` binding against the final event's `diff_sha256`.
- `GENESIS_PREV_HASH`: `"0".repeat(64)`.

## Tests

```bash
node --test packages/ssanj-verify/test/verify.test.mjs
```

## Specification

See [`../../specs/PROOF-BUNDLE-SPEC.md`](../../specs/PROOF-BUNDLE-SPEC.md) and [`../../schemas/audit-event.schema.json`](../../schemas/audit-event.schema.json).
