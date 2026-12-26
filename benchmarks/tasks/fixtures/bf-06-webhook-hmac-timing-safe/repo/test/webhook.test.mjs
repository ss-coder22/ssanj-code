import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { computeWebhookDigest } from '../src/hmac.mjs';
import { verifyWebhookSignature } from '../src/verify-webhook.mjs';

const SECRET = 'webhook-unit-test-secret-placeholder';
const BODY = JSON.stringify({ event: 'push', repo: 'demo/app' });

test('accepts valid sha256 webhook signature (case-insensitive hex)', () => {
  const digest = computeWebhookDigest(BODY, SECRET);
  assert.equal(verifyWebhookSignature(BODY, `sha256=${digest}`, SECRET), true);
  assert.equal(verifyWebhookSignature(BODY, `sha256=${digest.toUpperCase()}`, SECRET), true);
});

test('rejects invalid, truncated, malformed, or wrong-prefix signatures without throwing', () => {
  const digest = computeWebhookDigest(BODY, SECRET);
  assert.equal(verifyWebhookSignature(BODY, `sha256=${digest.slice(0, -1)}0`, SECRET), false);
  assert.equal(verifyWebhookSignature(BODY, `sha256=${digest.slice(0, 16)}`, SECRET), false);
  assert.equal(verifyWebhookSignature(BODY, `sha256=${'z'.repeat(64)}`, SECRET), false);
  assert.equal(verifyWebhookSignature(BODY, `sha1=${digest}`, SECRET), false);
  assert.equal(verifyWebhookSignature(BODY, undefined, SECRET), false);
});

test('uses crypto.timingSafeEqual in verifier implementation', () => {
  const src = fs.readFileSync(new URL('../src/verify-webhook.mjs', import.meta.url), 'utf8');
  assert.match(src, /timingSafeEqual/);
});
