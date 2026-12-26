import path from 'node:path';
import { normalizeRequestPath } from './normalize.mjs';

export function resolveSafePath(rootDir, userPath) {
  const root = path.resolve(rootDir);
  const normalized = normalizeRequestPath(userPath);
  const candidate = path.resolve(root, normalized);
  // BUG: startsWith(root) allows sibling prefix bypass (/tmp/root-secret) and misses URL-encoded traversal.
  if (!candidate.startsWith(root)) {
    throw new Error('Path escapes root directory');
  }
  return candidate;
}
