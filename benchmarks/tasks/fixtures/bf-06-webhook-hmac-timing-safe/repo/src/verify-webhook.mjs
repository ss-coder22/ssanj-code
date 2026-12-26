import { computeWebhookDigest } from './hmac.mjs';

export function verifyWebhookSignature(rawBody, headerValue, secret) {
  if (typeof headerValue !== 'string' || !headerValue.startsWith('sha256=')) {
    return false;
  }
  const providedHex = headerValue.slice('sha256='.length);
  const expectedHex = computeWebhookDigest(rawBody, secret);
  // BUG: non-constant-time string equality and no hex/length validation.
  return providedHex === expectedHex;
}
