import test from 'node:test';
import assert from 'node:assert/strict';
import { createRateLimiter } from '../src/limiter.mjs';

test('enforces limit within active sliding window', () => {
  const rl = createRateLimiter({ limit: 2, windowMs: 1000 });
  assert.equal(rl.allow('client-a', 100).allowed, true);
  assert.equal(rl.allow('client-a', 200).allowed, true);
  assert.equal(rl.allow('client-a', 300).allowed, false);
});

test('resets capacity after hits slide outside window', () => {
  const rl = createRateLimiter({ limit: 2, windowMs: 1000 });
  assert.equal(rl.allow('client-a', 0).allowed, true);
  assert.equal(rl.allow('client-a', 500).allowed, true);
  assert.equal(rl.allow('client-a', 999).allowed, false);
  // Timestamp 0 has expired at t=1000 (1000 - 0 >= 1000), leaving 1 active hit (500).
  const res = rl.allow('client-a', 1000);
  assert.equal(res.allowed, true);
  assert.equal(res.remaining, 0);
  assert.equal(rl.allow('client-a', 1100).allowed, false);
});

test('isolates rate limit buckets per client key', () => {
  const rl = createRateLimiter({ limit: 1, windowMs: 1000 });
  assert.equal(rl.allow('client-a', 100).allowed, true);
  assert.equal(rl.allow('client-b', 100).allowed, true);
  assert.equal(rl.allow('client-a', 200).allowed, false);
  // Advancing client-b past window must not wipe client-a active hit.
  assert.equal(rl.allow('client-b', 1500).allowed, true);
  assert.equal(rl.allow('client-a', 900).allowed, false);
});
