export class HitStore {
  constructor() {
    this.buckets = new Map();
  }

  getHits(key) {
    return this.buckets.get(key) ?? [];
  }

  setHits(key, hits) {
    if (hits.length === 0) {
      this.buckets.delete(key);
    } else {
      this.buckets.set(key, hits);
    }
  }

  clearAll() {
    this.buckets.clear();
  }
}
