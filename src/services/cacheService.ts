/**
 * Generic Least-Recently-Used (LRU) in-memory cache with optional TTL eviction.
 */
export class LRUCache<K, V> {
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly store = new Map<K, { value: V; expiresAt: number }>();

  constructor(maxEntries = 50, ttlMs = 10 * 60 * 1000) {
    if (maxEntries < 1) {
      throw new Error('LRUCache maxEntries must be at least 1.');
    }
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
  }

  /** Retrieve an entry and promote it to most-recently-used if valid. */
  get(key: K): V | undefined {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return undefined;
    }
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value;
  }

  /** Insert or update an entry, evicting the oldest entry if at capacity. */
  set(key: K, value: V): void {
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, { value, expiresAt: Date.now() + this.ttlMs });
  }

  has(key: K): boolean {
    return this.get(key) !== undefined;
  }

  clear(): void {
    this.store.clear();
  }

  get size(): number {
    return this.store.size;
  }
}
