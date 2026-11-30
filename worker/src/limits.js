// In-memory token buckets. State lives in one Worker isolate, so these are approximate across
// Cloudflare's network but exact and instant within an isolate: they stop a burst in the same
// millisecond it arrives, which the eventually consistent rate-limit binding cannot.

export class TokenBuckets {
  /** capacity: burst size. refillPerSec: sustained rate. maxKeys: memory bound. */
  constructor({ capacity, refillPerSec, maxKeys = 5000 }) {
    this.capacity = capacity;
    this.refillPerSec = refillPerSec;
    this.maxKeys = maxKeys;
    this.buckets = new Map(); // key -> [tokens, lastMs]
  }

  /** Take one token for key. Returns false when the bucket is empty. */
  take(key, nowMs = Date.now()) {
    let b = this.buckets.get(key);
    if (!b) {
      if (this.buckets.size >= this.maxKeys) this.buckets.clear(); // bounded memory beats perfect memory
      b = [this.capacity, nowMs];
      this.buckets.set(key, b);
    }
    b[0] = Math.min(this.capacity, b[0] + (Math.max(0, nowMs - b[1]) / 1000) * this.refillPerSec);
    b[1] = nowMs;
    if (b[0] < 1) return false;
    b[0] -= 1;
    return true;
  }
}

/**
 * Daily budget for storage operations, split so demo traffic can never starve revocation:
 * "demo" operations may use at most half; "orks" operations (revoke, introspect) may use all of it.
 */
export class DailyBudget {
  constructor(limit, day = 0, used = { orks: 0, demo: 0 }) {
    this.limit = limit;
    this.day = day;
    this.used = { orks: used.orks ?? 0, demo: used.demo ?? 0 };
  }

  /** Returns 0 if the operation is admitted, else the seconds until the budget resets (00:00 UTC). */
  spend(cls, nowSec) {
    const day = Math.floor(nowSec / 86400);
    if (day !== this.day) {
      this.day = day;
      this.used = { orks: 0, demo: 0 };
    }
    const total = this.used.orks + this.used.demo;
    if (total >= this.limit || (cls === "demo" && this.used.demo >= Math.floor(this.limit / 2))) {
      return (day + 1) * 86400 - nowSec;
    }
    this.used[cls] += 1;
    return 0;
  }
}
