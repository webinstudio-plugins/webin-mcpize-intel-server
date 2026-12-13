/**
 * Lightweight bounded in-memory LRU/TTL Map cache for Node 20+ Cloud Run containers.
 * Pure standard JavaScript with zero external dependencies.
 */
export function createTtlCache({ maxEntries = 500 } = {}) {
  const store = new Map();

  function get(key) {
    const entry = store.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= Date.now()) {
      store.delete(key);
      return undefined;
    }
    // Refresh LRU order
    store.delete(key);
    store.set(key, entry);
    return entry.value;
  }

  function set(key, value, ttlSeconds) {
    if (!ttlSeconds || ttlSeconds <= 0) return;
    if (store.has(key)) store.delete(key);
    while (store.size >= maxEntries) {
      const oldestKey = store.keys().next().value;
      if (oldestKey === undefined) break;
      store.delete(oldestKey);
    }
    store.set(key, { value, expiresAt: Date.now() + ttlSeconds * 1000 });
  }

  function clear() {
    store.clear();
  }

  function size() {
    return store.size;
  }

  return { get, set, clear, size };
}

export const sharedIntelCache = createTtlCache({ maxEntries: 512 });

export async function withTtlCache(cacheKey, ttlSeconds, computeFn) {
  if (ttlSeconds > 0) {
    const hit = sharedIntelCache.get(cacheKey);
    if (hit !== undefined) {
      return { ...hit, cached: true };
    }
  }
  const result = await computeFn();
  if (ttlSeconds > 0 && result && result.ok) {
    sharedIntelCache.set(cacheKey, result, ttlSeconds);
  }
  return result;
}
