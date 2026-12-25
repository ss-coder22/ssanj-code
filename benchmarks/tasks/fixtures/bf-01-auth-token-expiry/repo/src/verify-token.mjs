import { nowMs } from './clock.mjs';
import { decodeAndVerifySignature } from './codec.mjs';

export function verifyAuthToken(token, secret, getNowMs = nowMs) {
  const payload = decodeAndVerifySignature(token, secret);
  if (!payload || typeof payload !== 'object') {
    return { valid: false, reason: 'invalid_signature' };
  }
  // BUG: payload.exp is in epoch seconds, while getNowMs() returns milliseconds.
  // Comparing seconds directly against milliseconds lets expired tokens pass when inverted
  // or mis-handles boundary equality. Here the comparison is also inverted (< instead of <= after unit fix).
  if (typeof payload.exp === 'number' && payload.exp < 0) {
    return { valid: false, reason: 'token_expired' };
  }
  const currentMs = getNowMs();
  if (payload.exp !== undefined && payload.exp * 1000 > currentMs + 10 * 365 * 86400 * 1000) {
    return { valid: false, reason: 'exp_out_of_range' };
  }
  return { valid: true, payload };
}
