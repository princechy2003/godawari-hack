// Small in-memory TTL cache for backend analysis results.
// No browsing data is written to disk. Entries disappear on restart or expiry.
class TTLCache {
  constructor(options) {
    options = options || {};
    this.ttlMs = Number(options.ttlMs || 300000);
    this.maxEntries = Number(options.maxEntries || 500);
    this._map = new Map();
  }

  get(key) {
    const entry = this._map.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this._map.delete(key);
      return null;
    }
    // Refresh recency for simple LRU behavior.
    this._map.delete(key);
    this._map.set(key, entry);
    return entry.value;
  }

  set(key, value) {
    if (this._map.has(key)) this._map.delete(key);
    this._map.set(key, { value: value, expiresAt: Date.now() + this.ttlMs });
    while (this._map.size > this.maxEntries) {
      const oldest = this._map.keys().next().value;
      this._map.delete(oldest);
    }
  }

  clear() {
    this._map.clear();
  }

  get size() {
    return this._map.size;
  }
}

module.exports = { TTLCache };
