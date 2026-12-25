import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSelectQuery } from '../src/query-builder.mjs';

test('binds filter values with positional placeholders instead of interpolating', () => {
  const payload = "alice' OR '1'='1";
  const result = buildSelectQuery('users', { email: payload, role: 'admin' });
  assert.equal(result.sql, 'SELECT * FROM users WHERE email = $1 AND role = $2');
  assert.deepEqual(result.params, [payload, 'admin']);
  assert.equal(result.sql.includes(payload), false);
  assert.equal(result.sql.includes('admin'), false);
});

test('supports queries with no filters', () => {
  const result = buildSelectQuery('sessions');
  assert.equal(result.sql, 'SELECT * FROM sessions');
  assert.deepEqual(result.params, []);
});

test('rejects invalid table or column identifiers', () => {
  assert.throws(() => buildSelectQuery('users; DROP TABLE users;--', { id: 1 }));
  assert.throws(() => buildSelectQuery('users', { 'id = 1; --': 'x' }));
});
