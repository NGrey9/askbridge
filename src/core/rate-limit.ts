export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  limit: number;
  retryAfterSeconds: number;
}

/**
 * Bounded in-memory sliding-window rate limiter (protects public Web Intake Forms from spam/abuse).
 */
export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxKeys: number;

  constructor(options: { maxRequests: number; windowMs: number; maxKeys?: number }) {
    this.maxRequests = Math.max(1, options.maxRequests);
    this.windowMs = Math.max(1_000, options.windowMs);
    this.maxKeys = options.maxKeys ?? 10_000;
  }

  check(key: string, nowMs = Date.now()): RateLimitResult {
    const cutoff = nowMs - this.windowMs;
    const existing = this.buckets.get(key) ?? [];
    const active = existing.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? nowMs;
      const retryAfterMs = Math.max(1_000, oldest + this.windowMs - nowMs);
      this.buckets.set(key, active);
      return {
        allowed: false,
        remaining: 0,
        limit: this.maxRequests,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1_000),
      };
    }

    // Prevent unbounded memory growth under randomized IP floods
    if (!this.buckets.has(key) && this.buckets.size >= this.maxKeys) {
      this.evictExpired(cutoff);
      if (this.buckets.size >= this.maxKeys) {
        const firstKey = this.buckets.keys().next().value;
        if (firstKey !== undefined) {
          this.buckets.delete(firstKey);
        }
      }
    }

    active.push(nowMs);
    this.buckets.set(key, active);

    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - active.length),
      limit: this.maxRequests,
      retryAfterSeconds: 0,
    };
  }

  reset(): void {
    this.buckets.clear();
  }

  private evictExpired(cutoff: number): void {
    for (const [k, timestamps] of this.buckets.entries()) {
      const active = timestamps.filter((ts) => ts > cutoff);
      if (active.length === 0) {
        this.buckets.delete(k);
      } else {
        this.buckets.set(k, active);
      }
    }
  }
}
