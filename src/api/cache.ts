/**
 * A small in-memory cache for parsed Cloud responses, bounded three ways: how many
 * entries, how many bytes they stand for in all, and how long one may be served
 * without asking the Cloud again.
 *
 * An entry is in one of two states. FRESH (younger than `ttlMs`): served as is. STALE
 * (older, but carrying an entity tag): not served, but kept so the next request can
 * ask the Cloud "has this changed?" with `If-None-Match` and, on a 304, serve it
 * again at no cost. A stale entry with no tag cannot be revalidated, so it is dropped.
 * Nothing is kept longer than `maxAgeMs`, tag or not.
 *
 * Eviction is least-recently-used, by map insertion order.
 */

export interface CacheLimits {
  maxEntries: number;
  /** Sum of the `bytes` given at `set`. A single entry over this is not stored. */
  maxBytes: number;
  ttlMs: number;
  /** The longest a stale entry is kept for revalidation. */
  maxAgeMs: number;
}

interface Entry<V> {
  value: V;
  etag: string | null;
  bytes: number;
  storedAt: number;
}

export interface CacheHit<V> {
  value: V;
  etag: string | null;
  /** True when it can be served without asking the Cloud; false when it can only be revalidated. */
  fresh: boolean;
}

export class BoundedCache<V> {
  private readonly entries = new Map<string, Entry<V>>();
  private totalBytes = 0;

  constructor(
    private readonly limits: CacheLimits,
    private readonly now: () => number = Date.now,
  ) {}

  get(key: string): CacheHit<V> | undefined {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    const age = this.now() - entry.storedAt;
    const fresh = age < this.limits.ttlMs;
    if (!fresh && (entry.etag === null || age >= this.limits.maxAgeMs)) {
      this.remove(key);
      return undefined;
    }
    // Re-insert so the most recently used entry is the last to be evicted.
    this.entries.delete(key);
    this.entries.set(key, entry);
    return { value: entry.value, etag: entry.etag, fresh };
  }

  set(key: string, value: V, etag: string | null, bytes: number): void {
    this.remove(key);
    if (bytes > this.limits.maxBytes) return;
    this.entries.set(key, { value, etag, bytes, storedAt: this.now() });
    this.totalBytes += bytes;
    for (const oldest of this.entries.keys()) {
      if (this.entries.size <= this.limits.maxEntries && this.totalBytes <= this.limits.maxBytes) break;
      this.remove(oldest);
    }
  }

  /** The Cloud confirmed the entry is current (a 304): it is fresh again. */
  renew(key: string): void {
    const entry = this.entries.get(key);
    if (entry) entry.storedAt = this.now();
  }

  private remove(key: string): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    this.entries.delete(key);
    this.totalBytes -= entry.bytes;
  }
}
