import test from 'node:test';
import assert from 'node:assert/strict';
import { TtlCache } from '../src/cache.mjs';

test('returns live entry before TTL and evicts at or after expiry', () => {
  let t = 1000;
  const cache = new TtlCache({ maxEntries: 5, defaultTtlMs: 500, now: () => t });
  cache.set('session', 'active');
  assert.equal(cache.get('session'), 'active');

  t = 1499;
  assert.equal(cache.get('session'), 'active');
  assert.equal(cache.size(), 1);

  t = 1500;
  assert.equal(cache.size(), 0);
  assert.equal(cache.get('session'), undefined);
});

test('evicts oldest entry when maxEntries capacity is reached', () => {
  let t = 0;
  const cache = new TtlCache({ maxEntries: 2, defaultTtlMs: 1000, now: () => t });
  cache.set('first', 1);
  t = 10;
  cache.set('second', 2);
  t = 20;
  cache.set('third', 3);

  assert.equal(cache.get('first'), undefined);
  assert.equal(cache.get('second'), 2);
  assert.equal(cache.get('third'), 3);
});
