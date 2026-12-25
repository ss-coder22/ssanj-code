import { createCacheEntry, isExpired } from './entry.mjs';

export class TtlCache {
  constructor({ maxEntries = 100, defaultTtlMs = 1000, now = () => Date.now() } = {}) {
    this.maxEntries = maxEntries;
    this.defaultTtlMs = defaultTtlMs;
    this.now = now;
    this.entries = new Map();
  }

  set(key, value, ttlMs = this.defaultTtlMs) {
    if (this.entries.has(key)) {
      this.entries.delete(key);
    } else if (this.entries.size >= this.maxEntries) {
      // BUG: evicts newest inserted key instead of oldest/LRU key.
      const keys = Array.from(this.entries.keys());
      this.entries.delete(keys[keys.length - 1]);
    }
    this.entries.set(key, createCacheEntry(value, this.now(), ttlMs));
  }

  get(key) {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (isExpired(entry, this.now())) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  size() {
    return this.entries.size;
  }
}
