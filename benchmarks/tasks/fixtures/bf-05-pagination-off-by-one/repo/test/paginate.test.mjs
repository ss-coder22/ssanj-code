import test from 'node:test';
import assert from 'node:assert/strict';
import { paginate } from '../src/paginate.mjs';

const ITEMS = ['a', 'b', 'c', 'd', 'e'];

test('returns first page starting at index 0 and computes partial last page', () => {
  const p1 = paginate(ITEMS, { page: 1, pageSize: 2 });
  assert.deepEqual(p1.items, ['a', 'b']);
  assert.equal(p1.totalPages, 3);
  assert.equal(p1.hasPrev, false);
  assert.equal(p1.hasNext, true);

  const p3 = paginate(ITEMS, { page: 3, pageSize: 2 });
  assert.deepEqual(p3.items, ['e']);
  assert.equal(p3.hasPrev, true);
  assert.equal(p3.hasNext, false);
});

test('does not add a phantom page when total is evenly divisible', () => {
  const even = ['a', 'b', 'c', 'd'];
  const p2 = paginate(even, { page: 2, pageSize: 2 });
  assert.deepEqual(p2.items, ['c', 'd']);
  assert.equal(p2.totalPages, 2);
  assert.equal(p2.hasNext, false);
});

test('handles empty collections and invalid page numbers', () => {
  const empty = paginate([], { page: 1, pageSize: 5 });
  assert.deepEqual(empty.items, []);
  assert.equal(empty.totalPages, 0);
  assert.equal(empty.hasNext, false);
  assert.throws(() => paginate(ITEMS, { page: 0, pageSize: 2 }), RangeError);
});
