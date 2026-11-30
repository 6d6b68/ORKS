import assert from "node:assert/strict";
import { test } from "node:test";
import { DailyBudget, TokenBuckets } from "../src/limits.js";

test("token bucket: burst up to capacity, then refuses, then refills at the set rate", () => {
  const b = new TokenBuckets({ capacity: 3, refillPerSec: 1 });
  const t = 1_000_000;
  assert.deepEqual([1, 2, 3, 4].map(() => b.take("a", t)), [true, true, true, false]);
  assert.equal(b.take("b", t), true, "other keys are independent");
  assert.equal(b.take("a", t + 999), false);
  assert.equal(b.take("a", t + 1000), true);
  assert.equal(b.take("a", t + 1000), false);
  // A long idle period refills to capacity, not beyond it.
  assert.deepEqual([1, 2, 3, 4].map(() => b.take("a", t + 3_600_000)), [true, true, true, false]);
});

test("token bucket: a clock that goes backwards never mints tokens", () => {
  const b = new TokenBuckets({ capacity: 1, refillPerSec: 1000 });
  assert.equal(b.take("a", 5000), true);
  assert.equal(b.take("a", 4000), false);
});

test("token bucket: memory is bounded", () => {
  const b = new TokenBuckets({ capacity: 1, refillPerSec: 0, maxKeys: 100 });
  for (let i = 0; i < 1000; i++) b.take("k" + i, 0);
  assert.ok(b.buckets.size <= 100);
});

test("daily budget: demo is capped at half, orks can use the rest, both reset at 00:00 UTC", () => {
  const day = 20_000;
  const now = day * 86400 + 3600; // 01:00 UTC
  const b = new DailyBudget(10);
  for (let i = 0; i < 5; i++) assert.equal(b.spend("demo", now), 0);
  assert.equal(b.spend("demo", now), 82800, "demo refused with seconds until midnight UTC");
  for (let i = 0; i < 5; i++) assert.equal(b.spend("orks", now), 0, "revocation still served");
  assert.equal(b.spend("orks", now), 82800);
  assert.equal(b.spend("demo", now), 82800);
  assert.deepEqual(b.used, { orks: 5, demo: 5 });
  assert.equal(b.spend("demo", (day + 1) * 86400), 0, "new day, new budget");
  assert.deepEqual(b.used, { orks: 0, demo: 1 });
});

test("daily budget: orks alone can use the whole budget; restored counts are honoured", () => {
  const now = 20_000 * 86400 + 1;
  const b = new DailyBudget(4);
  for (let i = 0; i < 4; i++) assert.equal(b.spend("orks", now), 0);
  assert.ok(b.spend("orks", now) > 0);
  const restored = new DailyBudget(10, 20_000, { day: 20_000, orks: 6, demo: 4 });
  assert.ok(restored.spend("orks", now) > 0);
});
