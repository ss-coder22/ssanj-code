import test from 'node:test';
import assert from 'node:assert/strict';
import { signPayload } from '../src/codec.mjs';
import { verifyAuthToken } from '../src/verify-token.mjs';

const SECRET = 'unit-test-hmac-secret-placeholder';
const NOW_MS = 1_700_000_000_000;
const NOW_SEC = NOW_MS / 1000;

test('accepts unexpired token', () => {
  const tok = signPayload({ sub: 'alice', exp: NOW_SEC + 60 }, SECRET);
  const res = verifyAuthToken(tok, SECRET, () => NOW_MS);
  assert.equal(res.valid, true);
  assert.equal(res.payload.sub, 'alice');
});

test('rejects expired token', () => {
  const tok = signPayload({ sub: 'alice', exp: NOW_SEC - 1 }, SECRET);
  const res = verifyAuthToken(tok, SECRET, () => NOW_MS);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'token_expired');
});

test('rejects token expiring at exact current instant', () => {
  const tok = signPayload({ sub: 'alice', exp: NOW_SEC }, SECRET);
  const res = verifyAuthToken(tok, SECRET, () => NOW_MS);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'token_expired');
});

test('rejects token with missing or non-finite exp claim', () => {
  const tokMissing = signPayload({ sub: 'alice' }, SECRET);
  assert.equal(verifyAuthToken(tokMissing, SECRET, () => NOW_MS).valid, false);

  const tokString = signPayload({ sub: 'alice', exp: '2099-01-01' }, SECRET);
  assert.equal(verifyAuthToken(tokString, SECRET, () => NOW_MS).valid, false);
});

test('rejects tampered signature', () => {
  const tok = signPayload({ sub: 'alice', exp: NOW_SEC + 60 }, SECRET);
  const res = verifyAuthToken(`${tok}x`, SECRET, () => NOW_MS);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'invalid_signature');
});
