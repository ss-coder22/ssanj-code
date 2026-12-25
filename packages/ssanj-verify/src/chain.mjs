import crypto from 'node:crypto';
import { canonicalizeJson, computeKeyId, sha256Hex } from './canonical.mjs';
import { GENESIS_PREV_HASH, validateEventFields } from './verify.mjs';

/**
 * Create a mutable append-only Ed25519-signed SHA-256 hash-chained audit log.
 *
 * @param {{ privateKeyPem: string | Buffer, keyId?: string }} options
 */
export function createAuditChain({ privateKeyPem, keyId } = {}) {
  if (typeof privateKeyPem !== 'string' && !Buffer.isBuffer(privateKeyPem)) {
    throw new TypeError('privateKeyPem must be a PEM string or Buffer');
  }

  const privateKeyObj = crypto.createPrivateKey(privateKeyPem);
  if (privateKeyObj.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`Expected Ed25519 private key, got "${privateKeyObj.asymmetricKeyType ?? 'unknown'}"`);
  }

  const resolvedKeyId = keyId === undefined ? computeKeyId(privateKeyObj) : keyId;
  if (
    typeof resolvedKeyId !== 'string' ||
    resolvedKeyId.length < 1 ||
    resolvedKeyId.length > 128 ||
    resolvedKeyId.trim().length === 0
  ) {
    throw new TypeError('keyId must be a non-empty string (1..128 chars)');
  }

  /** @type {Array<Record<string, unknown>>} */
  const events = [];
  let headHash = GENESIS_PREV_HASH;
  let finalized = false;

  /**
   * Append a validated, hash-linked, Ed25519-signed event to the chain.
   * @param {{ action: string, ast_verdict: object, egress_log: Array<object>, diff_sha256: string, timestamp?: string }} eventPayload
   * @returns {Readonly<Record<string, unknown>>}
   */
  function append(eventPayload) {
    if (finalized) {
      throw new Error('Cannot append to a finalized audit chain');
    }

    const issues = validateEventFields(eventPayload, {
      requireTimestamp: false,
      allowEnvelopeFields: false,
    });
    if (issues.length > 0) {
      throw new TypeError(`Invalid audit event payload: ${issues.join('; ')}`);
    }

    const timestamp =
      eventPayload.timestamp === undefined ? new Date().toISOString() : eventPayload.timestamp;
    const seq = events.length + 1;
    const prevHash = events.length === 0 ? GENESIS_PREV_HASH : headHash;

    // Normalize via canonicalizeJson + JSON.parse to drop `undefined` optional fields
    // and guarantee an isolated snapshot disconnected from caller-owned references.
    const cleanPayload = JSON.parse(
      canonicalizeJson({
        seq,
        timestamp,
        action: eventPayload.action,
        ast_verdict: eventPayload.ast_verdict,
        egress_log: eventPayload.egress_log,
        diff_sha256: eventPayload.diff_sha256,
        prev_hash: prevHash,
        key_id: resolvedKeyId,
      })
    );

    const eventHash = sha256Hex(prevHash + canonicalizeJson(cleanPayload));
    const signature = crypto
      .sign(null, Buffer.from(eventHash, 'utf8'), privateKeyObj)
      .toString('base64');

    const event = {
      ...cleanPayload,
      event_hash: eventHash,
      signature,
    };

    events.push(event);
    headHash = eventHash;

    return Object.freeze(JSON.parse(JSON.stringify(event)));
  }

  /**
   * Finalize the audit chain, preventing further appends.
   */
  function finalize() {
    finalized = true;
    return {
      finalized: true,
      eventCount: events.length,
      headHash: events.length > 0 ? headHash : null,
      keyId: resolvedKeyId,
    };
  }

  /**
   * Serialize the audit chain as canonical newline-delimited JSON (JSONL).
   * @returns {string}
   */
  function toJsonl() {
    if (events.length === 0) {
      return '';
    }
    return `${events.map((ev) => canonicalizeJson(ev)).join('\n')}\n`;
  }

  /**
   * Return the current chain head hash, or null if no events have been appended.
   * @returns {string | null}
   */
  function getHeadHash() {
    return events.length > 0 ? headHash : null;
  }

  /**
   * Return a deep-cloned array of all recorded audit events.
   * @returns {Array<Record<string, unknown>>}
   */
  function getEvents() {
    return events.map((ev) => JSON.parse(JSON.stringify(ev)));
  }

  return {
    append,
    finalize,
    toJsonl,
    getHeadHash,
    getEvents,
  };
}
