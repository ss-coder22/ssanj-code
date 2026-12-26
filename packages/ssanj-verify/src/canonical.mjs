import crypto from 'node:crypto';

/**
 * Checks whether a value is a plain JavaScript object (Object.prototype or null prototype).
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Compare two strings by UTF-16 code units (RFC 8785 Section 3.2.3).
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function compareCodeUnits(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Serialize a value into canonical sorted-key JSON.
 * @param {unknown} value
 * @param {Set<object>} seen
 * @param {boolean} isArrayItem
 * @returns {string}
 */
function serializeCanonical(value, seen, isArrayItem) {
  if (value === null || value === undefined) {
    return 'null';
  }

  const type = typeof value;

  if (type === 'boolean') {
    return value ? 'true' : 'false';
  }

  if (type === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Cannot canonicalize non-finite number: ${String(value)}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }

  if (type === 'string') {
    return JSON.stringify(value);
  }

  if (type === 'bigint' || type === 'symbol' || type === 'function') {
    throw new TypeError(
      `Cannot canonicalize value of unsupported type "${type}"${isArrayItem ? ' inside array' : ''}`
    );
  }

  if (seen.has(value)) {
    throw new TypeError('Cannot canonicalize circular reference');
  }

  if (Array.isArray(value)) {
    seen.add(value);
    try {
      const parts = new Array(value.length);
      for (let i = 0; i < value.length; i += 1) {
        parts[i] = serializeCanonical(value[i], seen, true);
      }
      return `[${parts.join(',')}]`;
    } finally {
      seen.delete(value);
    }
  }

  if (typeof value.toJSON === 'function') {
    seen.add(value);
    try {
      return serializeCanonical(value.toJSON(), seen, isArrayItem);
    } finally {
      seen.delete(value);
    }
  }

  if (!isPlainObject(value)) {
    const tag = Object.prototype.toString.call(value);
    throw new TypeError(`Cannot canonicalize non-plain object: ${tag}`);
  }

  seen.add(value);
  try {
    const keys = Object.keys(value).sort(compareCodeUnits);
    const entries = [];
    for (const key of keys) {
      const propVal = value[key];
      if (propVal === undefined) {
        continue;
      }
      entries.push(`${JSON.stringify(key)}:${serializeCanonical(propVal, seen, false)}`);
    }
    return `{${entries.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

/**
 * Deterministic RFC 8785-style sorted-key JSON serialization.
 *
 * Rules:
 * - Object keys are sorted lexicographically by UTF-16 code units.
 * - No insignificant whitespace is emitted.
 * - Non-finite numbers (NaN, Infinity, -Infinity) throw TypeError.
 * - -0 is normalized to 0.
 * - Object properties with value `undefined` are omitted.
 * - Array elements and top-level `undefined` serialize as `null`.
 * - Non-plain objects without `toJSON()`, circular refs, bigint, symbol, and function throw TypeError.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJson(value) {
  return serializeCanonical(value, new Set(), false);
}

/**
 * Compute lowercase 64-character hex SHA-256 digest of a UTF-8 string or binary buffer.
 *
 * @param {string | Buffer | Uint8Array} input
 * @returns {string}
 */
export function sha256Hex(input) {
  let buf;
  if (typeof input === 'string') {
    buf = Buffer.from(input, 'utf8');
  } else if (Buffer.isBuffer(input) || input instanceof Uint8Array) {
    buf = input;
  } else {
    throw new TypeError('sha256Hex input must be a UTF-8 string, Buffer, or Uint8Array');
  }
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * Derive the deterministic key identifier for an Ed25519 key object or PEM string.
 * Defined as the first 16 lowercase hex chars of SHA-256(SPKI DER public key).
 *
 * @param {string | Buffer | crypto.KeyObject} keyInput
 * @returns {string}
 */
export function computeKeyId(keyInput) {
  let keyObj;
  if (keyInput instanceof crypto.KeyObject) {
    keyObj = keyInput;
  } else {
    try {
      keyObj = crypto.createPublicKey(keyInput);
    } catch {
      keyObj = crypto.createPublicKey(crypto.createPrivateKey(keyInput));
    }
  }
  if (keyObj.type === 'private') {
    keyObj = crypto.createPublicKey(keyObj);
  }
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`Expected Ed25519 key, got "${keyObj.asymmetricKeyType ?? 'unknown'}"`);
  }
  const spkiDer = keyObj.export({ type: 'spki', format: 'der' });
  return sha256Hex(spkiDer).slice(0, 16);
}

/**
 * Generate an Ed25519 signing key pair in PEM format with its derived keyId.
 *
 * @returns {{ publicKeyPem: string, privateKeyPem: string, keyId: string }}
 */
export function generateSigningKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyId = computeKeyId(publicKey);
  return {
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    keyId,
  };
}
