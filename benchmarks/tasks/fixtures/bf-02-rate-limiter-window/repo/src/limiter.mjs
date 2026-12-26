import { HitStore } from './store.mjs';

export function createRateLimiter({ limit, windowMs, store = new HitStore() }) {
  return {
    allow(key, nowMs) {
      const existing = store.getHits(key);
      // BUG: inverted filter keeps expired timestamps instead of active window entries.
      const active = existing.filter((ts) => nowMs - ts >= windowMs);
      if (active.length >= limit) {
        store.setHits(key, active);
        return { allowed: false, remaining: 0 };
      }
      active.push(nowMs);
      store.setHits(key, active);
      return { allowed: true, remaining: limit - active.length };
    },
  };
}
