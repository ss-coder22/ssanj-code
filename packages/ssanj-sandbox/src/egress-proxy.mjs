import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'fd00:ec2::254',
]);

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/**
 * Normalizes a hostname for exact comparison: trims, lowercases, removes IPv6 brackets and trailing dot.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeHostname(raw) {
  if (typeof raw !== 'string') return '';
  let value = raw.trim().toLowerCase();
  if (!value) return '';
  // Reject whitespace, control chars, or URL structural/userinfo confusion characters.
  if (/[\s\x00-\x1f\x7f@/?#\\]/.test(value)) return '';
  if (value.startsWith('[') && value.endsWith(']')) {
    value = value.slice(1, -1);
  }
  while (value.endsWith('.')) {
    value = value.slice(0, -1);
  }
  return value;
}

/**
 * Attempts to parse non-canonical IPv4 literals (decimal integer, hex, octal, shortened dotted)
 * so cloud metadata SSRF tricks like 2852039166 or 0xa9fea9fe or ::ffff:169.254.169.254 are caught.
 * @param {string} host
 * @returns {string | null}
 */
function canonicalizeIpv4Literal(host) {
  let candidate = host;
  if (candidate.startsWith('::ffff:')) {
    candidate = candidate.slice(7);
  }

  // Pure integer form (decimal or 0x hex or 0 octal)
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

/**
 * Checks whether a hostname resolves to a known cloud metadata endpoint.
 * @param {string} normalizedHost
 * @returns {boolean}
 */
export function isCloudMetadataHost(normalizedHost) {
  if (!normalizedHost) return false;
  if (METADATA_HOSTS.has(normalizedHost)) return true;
  const ipv4 = canonicalizeIpv4Literal(normalizedHost);
  if (ipv4 && METADATA_HOSTS.has(ipv4)) return true;
  return false;
}

/**
 * Parses an allowlist entry into { host, port, isWildcard, suffix }.
 * @param {string} entry
 */
function parseAllowRule(entry) {
  if (typeof entry !== 'string') return null;
  const trimmed = entry.trim().toLowerCase();
  if (!trimmed) return null;

  let hostPart = trimmed;
  let portPart = null;

  // Handle bracketed IPv6 with optional :port.
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1) return null;
    hostPart = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    if (rest) {
      if (!/^:\d+$/.test(rest)) return null;
      portPart = Number(rest.slice(1));
    }
  } else {
    const colonCount = (trimmed.match(/:/g) || []).length;
    if (colonCount === 1) {
      const idx = trimmed.indexOf(':');
      const maybePort = trimmed.slice(idx + 1);
      if (/^\d+$/.test(maybePort)) {
        hostPart = trimmed.slice(0, idx);
        portPart = Number(maybePort);
      }
    }
  }

  while (hostPart.endsWith('.')) {
    hostPart = hostPart.slice(0, -1);
  }
  if (!hostPart) return null;

  if (hostPart.startsWith('*.')) {
    const suffix = hostPart.slice(2);
    if (!suffix || suffix.includes('*') || suffix.startsWith('.')) return null;
    return { host: hostPart, port: portPart, isWildcard: true, suffix };
  }

  // Reject bare "*" or arbitrary globbing inside hostname.
  if (hostPart.includes('*')) return null;
  const normalized = normalizeHostname(hostPart);
  if (!normalized) return null;
  return { host: normalized, port: portPart, isWildcard: false, suffix: null };
}

/**
 * Strict domain allowlist matcher.
 * - Matches exact lowercase hostname (ignoring port unless allowlist entry specifies a port)
 * - Matches `*.domain` strictly as subdomains (`host.endsWith('.' + domain)`)
 * - Rejects `evil-npmjs.org` and `npmjs.org.evil.example` for `npmjs.org` / `*.npmjs.org`
 * - Unconditionally denies cloud metadata `169.254.169.254` (and related metadata IPs/forms)
 *   unless explicitly listed verbatim (never matched by wildcard).
 * @param {string} rawHost
 * @param {number | null | undefined} port
 * @param {string[]} allowHosts
 * @returns {{ allowed: boolean, host: string, reason: string }}
 */
export function evaluateHostAllowlist(rawHost, port, allowHosts = []) {
  const host = normalizeHostname(rawHost);
  if (!host) {
    return { allowed: false, host: String(rawHost || ''), reason: 'invalid_hostname' };
  }

  const ipv4Canonical = canonicalizeIpv4Literal(host);
  const metadata = isCloudMetadataHost(host);
  const parsedRules = allowHosts.map(parseAllowRule).filter(Boolean);

  if (metadata) {
    const exactMetadataMatch = parsedRules.some((rule) => {
      if (rule.isWildcard) return false;
      if (rule.port !== null && port !== undefined && port !== null && rule.port !== Number(port)) {
        return false;
      }
      return rule.host === host || (ipv4Canonical !== null && rule.host === ipv4Canonical);
    });
    if (!exactMetadataMatch) {
      return { allowed: false, host, reason: 'cloud_metadata_blocked' };
    }
    return { allowed: true, host, reason: 'explicit_metadata_allowlist' };
  }

  for (const rule of parsedRules) {
    if (rule.port !== null && port !== undefined && port !== null && rule.port !== Number(port)) {
      continue;
    }
    if (!rule.isWildcard && rule.host === host) {
      return { allowed: true, host, reason: 'exact_allowlist_match' };
    }
    if (rule.isWildcard && host.endsWith(`.${rule.suffix}`) && host.length > rule.suffix.length + 1) {
      return { allowed: true, host, reason: 'wildcard_allowlist_match' };
    }
  }

  return { allowed: false, host, reason: 'host_not_allowlisted' };
}

/**
 * Convenience boolean wrapper around evaluateHostAllowlist.
 */
export function isHostAllowed(rawHost, allowHosts = [], port = null) {
  return evaluateHostAllowlist(rawHost, port, allowHosts).allowed;
}

/**
 * Parses authority-form target from HTTP CONNECT (`host:port` or `[ipv6]:port`).
 * @param {string} authority
 */
function parseConnectAuthority(authority) {
  if (typeof authority !== 'string' || !authority.trim()) return null;
  const trimmed = authority.trim();
  if (/[\s\x00-\x1f\x7f@/?#\\]/.test(trimmed)) return null;

  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1) return null;
    const host = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    if (!rest.startsWith(':')) return null;
    const port = Number(rest.slice(1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host, port };
  }

  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon === -1) {
    return { host: trimmed, port: 443 };
  }
  const host = trimmed.slice(0, lastColon);
  const port = Number(trimmed.slice(lastColon + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

/**
 * Builds normalized lookup map for proxy-layer secret header injection.
 * @param {Record<string, Record<string, string>>} secretHeaders
 */
function normalizeSecretHeadersMap(secretHeaders = {}) {
  const map = new Map();
  if (!secretHeaders || typeof secretHeaders !== 'object') return map;
  for (const [rawKey, headers] of Object.entries(secretHeaders)) {
    if (!headers || typeof headers !== 'object') continue;
    const parsed = parseAllowRule(rawKey);
    if (!parsed || parsed.isWildcard) continue;
    const key = parsed.port !== null ? `${parsed.host}:${parsed.port}` : parsed.host;
    map.set(key, { ...headers });
  }
  return map;
}

/**
 * Starts a strict local HTTP forward-proxy + HTTPS CONNECT tunneling server.
 * Disallowed hosts return HTTP 403 JSON and are recorded in getLog().
 */
export async function startEgressProxy({
  allowHosts = [],
  bindHost = '127.0.0.1',
  port = 0,
  secretHeaders = {},
} = {}) {
  const log = [];
  const activeSockets = new Set();
  const normalizedSecrets = normalizeSecretHeadersMap(secretHeaders);
  const allowListSnapshot = Array.isArray(allowHosts) ? [...allowHosts] : [];

  function record(entry) {
    log.push(entry);
  }

  function sendJsonError(res, status, payload) {
    const body = JSON.stringify(payload);
    if (!res.headersSent) {
      res.writeHead(status, {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        Connection: 'close',
      });
    }
    res.end(body);
  }

  function sendSocketJsonError(socket, status, statusText, payload) {
    const body = JSON.stringify(payload);
    const response =
      `HTTP/1.1 ${status} ${statusText}\r\n` +
      `Content-Type: application/json\r\n` +
      `Content-Length: ${Buffer.byteLength(body)}\r\n` +
      `Connection: close\r\n\r\n${body}`;
    try {
      socket.end(response);
    } catch {
      socket.destroy();
    }
  }

  function buildUpstreamHeaders(incomingHeaders, targetUrl, normalizedHost, targetPort) {
    const out = {};
    for (const [k, v] of Object.entries(incomingHeaders)) {
      if (v === undefined) continue;
      if (HOP_BY_HOP_HEADERS.has(k.toLowerCase())) continue;
      out[k] = v;
    }
    out.host = targetUrl.host;

    // Inject proxy-layer credentials strictly for allowed HTTP forward requests.
    // Never log injected secret header values.
    const hostPortKey = `${normalizedHost}:${targetPort}`;
    const injected = normalizedSecrets.get(hostPortKey) || normalizedSecrets.get(normalizedHost);
    if (injected) {
      const injectedLower = new Set(Object.keys(injected).map((h) => h.toLowerCase()));
      for (const existingKey of Object.keys(out)) {
        if (injectedLower.has(existingKey.toLowerCase())) {
          delete out[existingKey];
        }
      }
      for (const [hk, hv] of Object.entries(injected)) {
        if (hv !== undefined && hv !== null) {
          out[hk] = String(hv);
        }
      }
    }
    return out;
  }

  const server = http.createServer((req, res) => {
    let targetUrl;
    try {
      targetUrl = new URL(req.url || '');
    } catch {
      record({
        host: req.headers.host || '',
        port: null,
        method: req.method,
        allowed: false,
        status: 400,
        reason: 'invalid_proxy_url',
        timestamp: new Date().toISOString(),
      });
      sendJsonError(res, 400, { error: 'invalid_proxy_url', message: 'Expected absolute HTTP(S) proxy URL.' });
      return;
    }

    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      record({
        host: targetUrl.hostname || '',
        port: null,
        method: req.method,
        allowed: false,
        status: 403,
        reason: 'unsupported_protocol',
        timestamp: new Date().toISOString(),
      });
      sendJsonError(res, 403, { error: 'unsupported_protocol', protocol: targetUrl.protocol });
      return;
    }

    const isHttps = targetUrl.protocol === 'https:';
    const targetPort = targetUrl.port ? Number(targetUrl.port) : isHttps ? 443 : 80;
    const verdict = evaluateHostAllowlist(targetUrl.hostname, targetPort, allowListSnapshot);

    if (!verdict.allowed) {
      record({
        host: verdict.host,
        port: targetPort,
        method: req.method,
        allowed: false,
        status: 403,
        reason: verdict.reason,
        timestamp: new Date().toISOString(),
      });
      sendJsonError(res, 403, {
        error: 'egress_denied',
        host: verdict.host,
        port: targetPort,
        reason: verdict.reason,
      });
      return;
    }

    const transport = isHttps ? https : http;
    const upstreamHeaders = buildUpstreamHeaders(req.headers, targetUrl, verdict.host, targetPort);

    const upstreamReq = transport.request(
      {
        protocol: targetUrl.protocol,
        hostname: verdict.host,
        port: targetPort,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method: req.method,
        headers: upstreamHeaders,
      },
      (upstreamRes) => {
        const status = upstreamRes.statusCode || 502;
        record({
          host: verdict.host,
          port: targetPort,
          method: req.method,
          allowed: true,
          status,
          timestamp: new Date().toISOString(),
        });
        const responseHeaders = { ...upstreamRes.headers };
        for (const h of HOP_BY_HOP_HEADERS) {
          delete responseHeaders[h];
        }
        res.writeHead(status, responseHeaders);
        upstreamRes.pipe(res);
      }
    );

    upstreamReq.on('error', (err) => {
      record({
        host: verdict.host,
        port: targetPort,
        method: req.method,
        allowed: true,
        status: 502,
        reason: `upstream_error:${err.code || 'unknown'}`,
        timestamp: new Date().toISOString(),
      });
      sendJsonError(res, 502, {
        error: 'upstream_error',
        host: verdict.host,
        port: targetPort,
        message: String(err.message || err),
      });
    });

    req.pipe(upstreamReq);
  });

  server.on('connect', (req, clientSocket, head) => {
    activeSockets.add(clientSocket);
    clientSocket.on('close', () => activeSockets.delete(clientSocket));

    const parsed = parseConnectAuthority(req.url || '');
    if (!parsed) {
      record({
        host: req.url || '',
        port: null,
        method: 'CONNECT',
        allowed: false,
        status: 400,
        reason: 'invalid_connect_authority',
        timestamp: new Date().toISOString(),
      });
      sendSocketJsonError(clientSocket, 400, 'Bad Request', { error: 'invalid_connect_authority' });
      return;
    }

    const verdict = evaluateHostAllowlist(parsed.host, parsed.port, allowListSnapshot);
    if (!verdict.allowed) {
      record({
        host: verdict.host,
        port: parsed.port,
        method: 'CONNECT',
        allowed: false,
        status: 403,
        reason: verdict.reason,
        timestamp: new Date().toISOString(),
      });
      sendSocketJsonError(clientSocket, 403, 'Forbidden', {
        error: 'egress_denied',
        host: verdict.host,
        port: parsed.port,
        reason: verdict.reason,
      });
      return;
    }

    const upstreamSocket = net.connect(parsed.port, verdict.host, () => {
      record({
        host: verdict.host,
        port: parsed.port,
        method: 'CONNECT',
        allowed: true,
        status: 200,
        timestamp: new Date().toISOString(),
      });
      clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: ssanj-egress-proxy\r\n\r\n');
      if (head && head.length > 0) {
        upstreamSocket.write(head);
      }
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });

    activeSockets.add(upstreamSocket);
    upstreamSocket.on('close', () => activeSockets.delete(upstreamSocket));

    upstreamSocket.on('error', (err) => {
      record({
        host: verdict.host,
        port: parsed.port,
        method: 'CONNECT',
        allowed: true,
        status: 502,
        reason: `upstream_error:${err.code || 'unknown'}`,
        timestamp: new Date().toISOString(),
      });
      sendSocketJsonError(clientSocket, 502, 'Bad Gateway', {
        error: 'upstream_connect_failed',
        host: verdict.host,
        port: parsed.port,
      });
      clientSocket.destroy();
    });

    clientSocket.on('error', () => {
      upstreamSocket.destroy();
    });
  });

  server.on('connection', (socket) => {
    activeSockets.add(socket);
    socket.on('error', () => {
      try { socket.destroy(); } catch {}
    });
    socket.on('close', () => activeSockets.delete(socket));
  });

  server.on('clientError', (_err, socket) => {
    try { socket.destroy(); } catch {}
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, bindHost, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualHost = typeof addr === 'object' && addr ? addr.address : bindHost;
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const formattedHost = actualHost.includes(':') ? `[${actualHost}]` : actualHost;

  async function close() {
    for (const sock of activeSockets) {
      try {
        sock.destroy();
      } catch {
        // Ignore already-closed sockets.
      }
    }
    activeSockets.clear();
    await new Promise((resolve) => {
      server.close(() => resolve());
    });
  }

  return {
    url: `http://${formattedHost}:${actualPort}`,
    host: actualHost,
    port: actualPort,
    getLog: () => log.map((entry) => ({ ...entry })),
    close,
  };
}
