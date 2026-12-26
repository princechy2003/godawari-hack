class Cache {
  constructor() {
    this.store = new Map();
    this.TTL = 60 * 60 * 1000; // 1 hour default
  }

  get(key) {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    return entry.value;
  }

  set(key, value, ttlMs) {
    if (this.store.size >= 500) this.store.delete(this.store.keys().next().value);
    this.store.set(key, {
      value,
      expiresAt: Date.now() + (ttlMs || this.TTL)
    });
  }

  clear() {
    this.store.clear();
  }

  size() {
    return this.store.size;
  }
}

module.exports = { Cache };
