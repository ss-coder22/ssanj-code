export function normalizeRequestPath(rawPath) {
  if (typeof rawPath !== 'string' || rawPath.length === 0) {
    throw new Error('Invalid path');
  }
  if (rawPath.includes('\0')) {
    throw new Error('Null byte rejected');
  }
  return rawPath.replaceAll('\\', '/');
}
