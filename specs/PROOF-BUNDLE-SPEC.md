# SSANJ Code Proof Bundle Specification

**Version:** `3.5.0`
**Schema:** [`schemas/audit-event.schema.json`](../schemas/audit-event.schema.json)
**Reference Verifier:** `@ssanj/verify` ([`packages/ssanj-verify`](../packages/ssanj-verify)) — MIT License

## 1. Purpose

A SSANJ Code **Proof Bundle** cryptographically binds every audited autonomous coding or CI verification action (AST verdict, egress proxy log, timestamp, action identifier, and Git diff digest) into an append-only, hash-chained, Ed25519-signed log that can be verified offline with zero external dependencies.

## 2. Bundle Artifacts

| Artifact | Format | Description |
| --- | --- | --- |
| `audit.jsonl` | UTF-8 newline-delimited JSON (JSONL) | One canonical JSON audit event per line, ordered by strictly monotonic `seq` starting at `1`. |
| `public.pem` | SPKI PEM | Ed25519 public key used to verify every event signature. |
| `patch.diff` (optional) | Exact UTF-8 text / bytes | Git diff payload bound to the bundle via `diff_sha256`. |

## 3. Canonical JSON Serialization (`canonicalizeJson`)

Before hashing, event objects are serialized deterministically using RFC 8785-style rules:

1. **Object keys** are sorted lexicographically by UTF-16 code units (`a < b ? -1 : a > b ? 1 : 0`), never locale collation.
2. **Whitespace**: No insignificant whitespace is emitted between tokens.
3. **Numbers**: Must be finite IEEE-754 numbers. `NaN`, `Infinity`, and `-Infinity` are rejected with `TypeError`. `-0` is normalized to `0`. Finite numbers are serialized via ECMAScript `JSON.stringify`.
4. **Strings & Booleans**: Serialized per RFC 8259 / `JSON.stringify`.
5. **`null` and `undefined`**:
   - Object properties whose value is `undefined` are omitted.
   - Array elements and top-level `undefined` serialize as `null`.
   - `null` serializes as `null`.
6. **Rejected types**: Circular references, `bigint`, `symbol`, `function`, and non-plain objects without `toJSON()` throw `TypeError`.

## 4. Event Format & Schema

Each line of `audit.jsonl` must be a valid RFC 8259 JSON object with:

- **No duplicate keys** at any nesting depth (including unicode-escaped equivalents such as `"\u0061"` and `"a"`).
- **No trailing garbage** after the closing `}`.
- **No additional properties** beyond the strict schema (`additionalProperties: false`).

### Required Top-Level Fields

| Field | Type / Constraint | Notes |
| --- | --- | --- |
| `seq` | integer `>= 1` | Strictly monotonic, equal to 1-based line number (`i + 1`). |
| `timestamp` | ISO-8601 UTC string (`YYYY-MM-DDTHH:MM:SS(.sss...)Z`) | Calendar date and clock bounds must be valid UTC. |
| `action` | non-empty string | Contains at least one non-whitespace character. |
| `ast_verdict` | object (`allowed`, `engine`, `findings`, optional `riskLevel`) | `allowed: boolean`, `engine: non-empty string`, `findings: object[]`, `riskLevel?: 'low' \| 'medium' \| 'high' \| 'critical'`. |
| `egress_log` | array of objects | Each item: `host: non-empty string`, `allowed: boolean`, `status: int 0..599`, optional `port: int 1..65535`, optional `reason: string`. |
| `diff_sha256` | `/^[0-9a-f]{64}$/` | Lowercase hex SHA-256 of the exact UTF-8 Git diff string/bytes. |
| `prev_hash` | `/^[0-9a-f]{64}$/` | `"0".repeat(64)` when `seq === 1`; otherwise equal to previous line's `event_hash`. |
| `event_hash` | `/^[0-9a-f]{64}$/` | Digest defined in Section 5. |
| `key_id` | non-empty string (`1..128` chars) | Included inside the hashed payload. Default derivation in Section 6. |
| `signature` | canonical base64 (88 chars, 64 raw bytes) | Ed25519 signature defined in Section 6. |

## 5. Hash Chain Construction

Let:

- `GENESIS_PREV_HASH = "0".repeat(64)` (64 ASCII `'0'` characters).
- For event `i` (1-indexed):
  - `prev_hash = (i === 1) ? GENESIS_PREV_HASH : event[i - 1].event_hash`
  - `payloadWithoutHashAndSig` = shallow copy of the event object with `event_hash` and `signature` removed (all other fields including `key_id` are retained).
  - `event_hash = lowercase_hex(SHA-256(UTF8(prev_hash + canonicalizeJson(payloadWithoutHashAndSig))))`

Prepending `prev_hash` before the canonical JSON string binds both the event content and its exact chain predecessor in a single SHA-256 digest.

## 6. Key Identifier & Ed25519 Signature

- **Algorithm:** Pure Ed25519 (EdDSA over Curve25519, RFC 8032; Node.js `crypto.sign(null, ...)` / `crypto.verify(null, ...)`).
- **Default `key_id`:** First 16 lowercase hexadecimal characters of `SHA-256(SPKI_DER(publicKey))`. Callers may supply an explicit non-empty `keyId` string when constructing a chain.
- **Signature bytes:** `Ed25519.Sign(privateKey, UTF8(event_hash))` (signs the 64 ASCII bytes of the lowercase hex `event_hash` string).
- **Encoding:** Canonical standard RFC 4648 base64 (88 characters ending in `==`, round-tripping strictly to 64 bytes).

## 7. Git Diff Binding

When a verifier receives `diffText` (via `--diff <path>` or API parameter `diffText !== undefined`):

1. Compute `actualDiffHash = lowercase_hex(SHA-256(UTF8(diffText)))` without trimming, normalizing line endings, or modifying bytes.
2. Compare `actualDiffHash` against the **final event's** `diff_sha256`.
3. Any difference — even a single byte, whitespace change, or trailing newline edit — yields a deterministic `DIFF_HASH_MISMATCH` error.

(Single-byte edits to earlier events' `diff_sha256` fields remain protected by `EVENT_HASH_MISMATCH`, `PREV_HASH_MISMATCH`, and `INVALID_SIGNATURE`.)

## 8. Framing & Verification Rules

1. **Public key validation**: `publicKeyPem` must parse as an Ed25519 SPKI public key (`INVALID_PUBLIC_KEY`).
2. **Non-empty input**: Empty or whitespace-only `audit.jsonl` fails with `EMPTY_AUDIT_LOG`.
3. **Line splitting**: Accepts LF or CRLF line endings and permits at most one trailing newline at EOF. Empty interior lines or extra trailing blank lines fail with `EMPTY_LINE`.
4. **Per-line checks** (executed for every line):
   - Strict RFC 8259 parsing rejecting duplicate keys (`DUPLICATE_KEY`) and malformed JSON / trailing garbage (`INVALID_JSON`).
   - Strict schema validation (`SCHEMA_ERROR`).
   - Sequence equality `seq === lineNumber` (`SEQ_MISMATCH`).
   - Chain linkage `prev_hash === expectedPrevHash` (`PREV_HASH_MISMATCH`).
   - Recomputed hash `computedHash === event_hash` (`EVENT_HASH_MISMATCH`).
   - Canonical base64 encoding + 64-byte length + Ed25519 signature check (`INVALID_SIGNATURE`).
5. **Diff binding** (when `diffText !== undefined`): compares `sha256Hex(diffText)` to the final event's `diff_sha256` (`DIFF_HASH_MISMATCH`).
6. **Head hash output**: `headHash` is returned only when `ok === true`; on any failure `headHash` is `null` so callers never consume an unverified chain tip.

## 9. Deterministic Error Codes

| Code | Meaning |
| --- | --- |
| `INVALID_PUBLIC_KEY` | Supplied key is missing, malformed, or not an Ed25519 public key. |
| `EMPTY_AUDIT_LOG` | `audit.jsonl` is empty or contains only whitespace. |
| `EMPTY_LINE` | Blank interior line or extra trailing blank line in JSONL. |
| `DUPLICATE_KEY` | Duplicate object key detected within a JSON line. |
| `INVALID_JSON` | Malformed JSON syntax or trailing content after the object. |
| `SCHEMA_ERROR` | Missing required field, extra unexpected field, or invalid type/constraint. |
| `SEQ_MISMATCH` | Event `seq` does not match expected 1-based line position. |
| `PREV_HASH_MISMATCH` | Event `prev_hash` does not match genesis hash (`seq=1`) or previous `event_hash`. |
| `EVENT_HASH_MISMATCH` | Recomputed `event_hash` does not match recorded `event_hash`. |
| `INVALID_SIGNATURE` | Malformed base64 encoding, wrong signature length, or failed Ed25519 verification. |
| `DIFF_HASH_MISMATCH` | `sha256Hex(diffText)` does not match final event's `diff_sha256`. |

## 10. CLI Contract & Exit Codes

```text
ssanj-verify --audit <path> --pubkey <path> [--diff <path>] [--json]
```

- `0`: Valid Proof Bundle.
- `1`: Verification failure (any error code above).
- `2`: Usage error or I/O error.

## 11. Threat Model & Trust Anchor

- **Guarantees:** Tamper-evidence of event fields, ordering, omissions, insertions, duplicate-key confusion, key substitution (against a pinned `public.pem`), and Git diff divergence.
- **Trust Anchor Requirement:** Verification proves integrity *relative to the supplied `public.pem`*. Auditors and CI pipelines must obtain `public.pem` via an out-of-band trusted channel (e.g., pinned CI secret/variable or signed release manifest) rather than blindly trusting an unpinned key shipped alongside a modified bundle.
