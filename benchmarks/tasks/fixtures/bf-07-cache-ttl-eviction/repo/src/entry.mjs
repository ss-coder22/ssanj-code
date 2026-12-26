export function createCacheEntry(value, nowMs, ttlMs) {
  return {
    value,
    createdAt: nowMs,
    ttlMs,
    expiresAt: nowMs + ttlMs,
  };
}

export function isExpired(entry, nowMs) {
  // BUG: inverted comparison treats fresh entries as expired and expired entries as live.
  return nowMs < entry.expiresAt;
}
