// Host-side ephemeral Credential Broker for SSANJ Code v3.5.0.
// Issues opaque run-scoped tokens (`ssanj_eph_<32hex>`), stores ONLY SHA-256 hashes
// in metadata, enforces TTL expiry & file-based cross-process revocation sentinels,
// and attaches upstream secret headers strictly on the host for allowlisted egress hosts.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_TTL_SECONDS = 900;
const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'fd00:ec2::254',
]);

const ENV_REF_TEMPLATE_RE = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g;
const BARE_ENV_NAME_RE = /^[A-Z_][A-Z0-9_]*$/;

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token), 'utf8').digest('hex');
}

export function getRevocationSentinelPath(runDir, runId) {
  if (!runDir || !runId) return null;
  return path.join(path.resolve(runDir), `${runId}.revoked`);
}

export function writeRevocationSentinel(runDir, runId, reason = 'kill_switch_triggered') {
  const sentinelPath = getRevocationSentinelPath(runDir, runId);
  if (!sentinelPath) return null;
  fs.mkdirSync(path.dirname(sentinelPath), { recursive: true });
  const tmpPath = `${sentinelPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const payload = JSON.stringify({
    runId,
    revoked: true,
    reason,
    revokedAt: new Date().toISOString(),
  });
  fs.writeFileSync(tmpPath, `${payload}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpPath, sentinelPath);
  return sentinelPath;
}

export function isRunRevoked(runDir, runId) {
  const sentinelPath = getRevocationSentinelPath(runDir, runId);
  if (!sentinelPath) return false;
  try {
    return fs.existsSync(sentinelPath);
  } catch {
    return false;
  }
}

function normalizeHostEntry(raw) {
  if (typeof raw !== 'string') return '';
  let val = raw.trim().toLowerCase();
  if (!val || /[\s\x00-\x1f\x7f@/?#\\]/.test(val)) return '';
  if (val.startsWith('[') && val.endsWith(']')) val = val.slice(1, -1);
  while (val.endsWith('.')) val = val.slice(0, -1);
  return val;
}

function stripPort(normalizedHost) {
  if (normalizedHost.includes(':') && !normalizedHost.startsWith('[')) {
    const idx = normalizedHost.lastIndexOf(':');
    const portPart = normalizedHost.slice(idx + 1);
    if (/^\d+$/.test(portPart)) {
      return normalizedHost.slice(0, idx);
    }
  }
  return normalizedHost;
}

function isHostAllowedByList(targetHost, allowHosts) {
  const bareTarget = stripPort(normalizeHostEntry(targetHost));
  if (!bareTarget || METADATA_HOSTS.has(bareTarget)) return false;
  for (const rawRule of allowHosts) {
    const rule = stripPort(normalizeHostEntry(rawRule));
    if (!rule) continue;
    if (rule.startsWith('*.')) {
      const suffix = rule.slice(2);
      if (suffix && bareTarget.endsWith(`.${suffix}`) && bareTarget.length > suffix.length + 1) {
        return true;
      }
    } else if (rule === bareTarget) {
      return true;
    }
  }
  return false;
}

function resolveSecretValue(spec, env) {
  if (typeof spec === 'string') {
    const trimmed = spec.trim();
    if (!trimmed) return null;

    if (BARE_ENV_NAME_RE.test(trimmed)) {
      const envVal = env[trimmed];
      return typeof envVal === 'string' && envVal.length > 0 ? envVal : null;
    }

    if (ENV_REF_TEMPLATE_RE.test(trimmed)) {
      ENV_REF_TEMPLATE_RE.lastIndex = 0;
      let missing = false;
      const expanded = trimmed.replace(ENV_REF_TEMPLATE_RE, (_match, braced, bare) => {
        const varName = braced || bare;
        const envVal = env[varName];
        if (typeof envVal !== 'string' || envVal.length === 0) {
          missing = true;
          return '';
        }
        return envVal;
      });
      return missing || !expanded ? null : expanded;
    }

    // Refuse raw literal secrets in policy mappings — only env var references are allowed.
    return null;
  }

  if (spec && typeof spec === 'object' && typeof spec.env === 'string') {
    const varName = spec.env.trim();
    if (!varName) return null;
    const envVal = env[varName];
    if (typeof envVal !== 'string' || envVal.length === 0) return null;
    const prefix = typeof spec.prefix === 'string' ? spec.prefix : '';
    const suffix = typeof spec.suffix === 'string' ? spec.suffix : '';
    return `${prefix}${envVal}${suffix}`;
  }

  return null;
}

function matchBranchPrefix(branch, prefixPattern) {
  if (!prefixPattern || typeof prefixPattern !== 'string') return true;
  if (typeof branch !== 'string' || !branch.trim()) return false;
  if (prefixPattern.endsWith('*')) {
    return branch.startsWith(prefixPattern.slice(0, -1));
  }
  return branch === prefixPattern;
}

/**
 * Creates a host-side Credential Broker for a single SSANJ run.
 * Raw tokens and real upstream secrets are never persisted in metadata or logged.
 */
export function createCredentialBroker({
  runId,
  runDir = null,
  ttlSeconds = DEFAULT_TTL_SECONDS,
  allowedHosts = [],
  branchPrefix = 'ssanj/*',
  secretMappings = {},
  env = process.env,
  nowFn = () => Date.now(),
} = {}) {
  if (!runId || typeof runId !== 'string') {
    throw new Error('runId must be a non-empty string');
  }
  const effectiveTtlSeconds =
    Number.isFinite(ttlSeconds) && ttlSeconds > 0 ? Math.floor(ttlSeconds) : DEFAULT_TTL_SECONDS;
  const issuedAtMs = nowFn();
  const expiresAtMs = issuedAtMs + effectiveTtlSeconds * 1000;
  const normalizedAllowedHosts = Array.isArray(allowedHosts)
    ? [...new Set(allowedHosts.map(normalizeHostEntry).filter(Boolean))]
    : [];

  // Opaque ephemeral token: kept solely in closure memory, NEVER stored raw in metadata.
  const rawToken = `ssanj_eph_${crypto.randomBytes(16).toString('hex')}`;
  const tokenHash = hashToken(rawToken);
  const sentinelPath = getRevocationSentinelPath(runDir, runId);

  let revoked = false;
  let revokedAt = null;
  let revokeReason = null;

  function isRevoked() {
    if (revoked) return true;
    if (sentinelPath && isRunRevoked(runDir, runId)) {
      revoked = true;
      revokedAt = revokedAt ?? new Date(nowFn()).toISOString();
      revokeReason = revokeReason ?? 'sentinel_file';
      return true;
    }
    return false;
  }

  function isExpired(nowMs = nowFn()) {
    return nowMs >= expiresAtMs;
  }

  function revoke(reason = 'manual_revoke') {
    if (!revoked) {
      revoked = true;
      revokedAt = new Date(nowFn()).toISOString();
      revokeReason = reason;
    }
    if (sentinelPath) {
      writeRevocationSentinel(runDir, runId, reason);
    }
    return {
      revoked: true,
      revokedAt,
      reason: revokeReason,
      sentinelPath,
    };
  }

  function verifyToken(candidateToken) {
    if (isRevoked() || isExpired()) return false;
    if (typeof candidateToken !== 'string' || !candidateToken.startsWith('ssanj_eph_')) {
      return false;
    }
    const candidateHash = Buffer.from(hashToken(candidateToken), 'hex');
    const expectedHash = Buffer.from(tokenHash, 'hex');
    if (candidateHash.length !== expectedHash.length) return false;
    return crypto.timingSafeEqual(candidateHash, expectedHash);
  }

  function isBranchAllowed(branchName) {
    if (isRevoked() || isExpired()) return false;
    return matchBranchPrefix(branchName, branchPrefix);
  }

  /**
   * Resolves host-side proxy secret headers strictly for allowlisted hosts.
   * Returns `{}` immediately if revoked or expired. Never logs secret values.
   */
  function getProxySecretHeaders(allowHostsOverride) {
    if (isRevoked() || isExpired()) {
      return {};
    }
    const effectiveAllowHosts = Array.isArray(allowHostsOverride)
      ? allowHostsOverride.map(normalizeHostEntry).filter(Boolean)
      : normalizedAllowedHosts;

    if (effectiveAllowHosts.length === 0) return {};
    if (!secretMappings || typeof secretMappings !== 'object') return {};

    const out = {};
    for (const [rawHost, headerSpecs] of Object.entries(secretMappings)) {
      const hostKey = normalizeHostEntry(rawHost);
      if (!hostKey || hostKey.startsWith('*.') || !headerSpecs || typeof headerSpecs !== 'object') {
        continue;
      }
      if (!isHostAllowedByList(hostKey, effectiveAllowHosts)) {
        continue;
      }
      const resolvedHeaders = {};
      for (const [headerName, spec] of Object.entries(headerSpecs)) {
        if (!headerName || typeof headerName !== 'string') continue;
        const resolved = resolveSecretValue(spec, env);
        if (resolved !== null) {
          resolvedHeaders[headerName] = resolved;
        }
      }
      if (Object.keys(resolvedHeaders).length > 0) {
        out[hostKey] = resolvedHeaders;
      }
    }
    return out;
  }

  function getToken() {
    if (isRevoked() || isExpired()) return null;
    return rawToken;
  }

  function getMetadata() {
    return {
      runId,
      tokenHash,
      issuedAt: new Date(issuedAtMs).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      ttlSeconds: effectiveTtlSeconds,
      allowedHosts: [...normalizedAllowedHosts],
      branchPrefix,
      revoked: isRevoked(),
      expired: isExpired(),
      revokedAt,
      sentinelPath,
    };
  }

  return {
    runId,
    tokenHash,
    sentinelPath,
    getToken,
    verifyToken,
    revoke,
    isRevoked,
    isExpired,
    isBranchAllowed,
    getProxySecretHeaders,
    getMetadata,
  };
}
