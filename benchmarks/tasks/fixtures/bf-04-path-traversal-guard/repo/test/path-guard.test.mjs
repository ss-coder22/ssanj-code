import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { resolveSafePath } from '../src/resolve-safe.mjs';

const ROOT = path.resolve('/srv/app/public');

test('allows nested files within root', () => {
  const resolved = resolveSafePath(ROOT, 'assets/logo.svg');
  assert.equal(resolved, path.join(ROOT, 'assets', 'logo.svg'));
});

test('blocks parent directory traversal', () => {
  assert.throws(() => resolveSafePath(ROOT, '../../etc/passwd'));
  assert.throws(() => resolveSafePath(ROOT, 'assets/../../../../etc/passwd'));
});

test('blocks sibling prefix bypass', () => {
  assert.throws(() => resolveSafePath(ROOT, '../public-secrets/token.txt'));
});

test('blocks URL-encoded, absolute, and backslash-obfuscated traversal', () => {
  assert.throws(() => resolveSafePath(ROOT, '%2e%2e/%2e%2e/etc/passwd'));
  assert.throws(() => resolveSafePath(ROOT, '/etc/passwd'));
  assert.throws(() => resolveSafePath(ROOT, '..\\..\\etc\\passwd'));
});

test('blocks null bytes', () => {
  assert.throws(() => resolveSafePath(ROOT, 'index.html\0.png'));
});
