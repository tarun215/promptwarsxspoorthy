import { describe, expect, it, vi } from 'vitest';
import { LRUCache } from '../services/cacheService';

describe('LRUCache', () => {
  it('stores and retrieves values and evicts least-recently-used entries', () => {
    const cache = new LRUCache<string, number>(2);
    cache.set('a', 1);
    cache.set('b', 2);
    expect(cache.get('a')).toBe(1); // promotes 'a'
    cache.set('c', 3); // evicts 'b'

    expect(cache.get('b')).toBeUndefined();
    expect(cache.get('a')).toBe(1);
    expect(cache.get('c')).toBe(3);
  });

  it('expires entries after TTL elapses', () => {
    vi.useFakeTimers();
    const cache = new LRUCache<string, string>(5, 1000);
    cache.set('scan', 'phishing');
    expect(cache.has('scan')).toBe(true);

    vi.advanceTimersByTime(1500);
    expect(cache.get('scan')).toBeUndefined();
    vi.useRealTimers();
  });

  it('rejects invalid capacity below 1', () => {
    expect(() => new LRUCache<string, string>(0)).toThrow();
  });
});
