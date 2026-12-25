/**
 * Drop-in CORS origin validator and header helper for SSANJ Code Pilot Intake
 * endpoint (`POST /v1/pilot/request` and `OPTIONS` preflight) in `ss-coder22/orbzz`.
 * Zero external dependencies. Compatible with Cloudflare Pages Workers,
 * Pages Functions, and Node.js / Fastify route handlers.
 */

export const ALLOWED_EXACT_ORIGINS = Object.freeze([
  'https://orbzz.tech',
  'https://www.orbzz.tech',
  'https://ss-coder22.github.io',
  'http://127.0.0.1:4173',
  'http://localhost:4173',
]);

const ALLOWED_EXACT_SET = new Set(ALLOWED_EXACT_ORIGINS);
export const PAGES_DEV_ORIGIN_RE = /^https:\/\/[a-z0-9-]+\.pages\.dev$/;

/**
 * Extracts the Origin header from either a Web Fetch `Request`, a `Headers` object,
 * a plain Node/Fastify headers map, or a raw origin string.
 */
export function extractOrigin(input) {
  if (!input) return '';
  if (typeof input === 'string') return input.trim();
  if (typeof input.headers?.get === 'function') {
    return String(input.headers.get('origin') ?? input.headers.get('Origin') ?? '').trim();
  }
  if (input.headers && typeof input.headers === 'object') {
    return String(input.headers.origin ?? input.headers.Origin ?? '').trim();
  }
  return '';
}

/**
 * Returns true if the supplied Origin matches the exact allowlist or a single-label
 * `https://<project>.pages.dev` preview domain.
 */
export function isAllowedPilotOrigin(origin) {
  const value = String(origin || '').trim();
  if (!value) return false;
  return ALLOWED_EXACT_SET.has(value) || PAGES_DEV_ORIGIN_RE.test(value);
}

/**
 * Computes strict CORS response headers for `/v1/pilot/request`.
 * Always sets `Vary: Origin` so caches never mix origin responses.
 */
export function getPilotCorsHeaders(requestOrOrigin) {
  const origin = extractOrigin(requestOrOrigin);
  if (!isAllowedPilotOrigin(origin)) {
    return {
      Vary: 'Origin',
    };
  }
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}

/**
 * Handles `OPTIONS /v1/pilot/request` preflight requests for Cloudflare Workers / Functions.
 * Returns HTTP 204 for allowed origins and HTTP 403 for disallowed origins.
 */
export function handlePilotOptionsPreflight(request) {
  const origin = extractOrigin(request);
  const headers = getPilotCorsHeaders(origin);
  if (!isAllowedPilotOrigin(origin)) {
    return new Response(
      JSON.stringify({ ok: false, error: 'origin_not_allowed' }),
      {
        status: 403,
        headers: {
          'Content-Type': 'application/json',
          ...headers,
        },
      }
    );
  }
  return new Response(null, { status: 204, headers });
}
