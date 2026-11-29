import assert from "node:assert/strict";
import { test } from "node:test";
import { checksum, mint, parse, randomBase62 } from "../src/orks.js";
import { instructions } from "../src/instructions.js";

test("ASF reference vector", () => assert.equal(checksum("0".repeat(27)), "2MvMGi"));

test("ORKS reference vector", () => {
  const body = "orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE";
  assert.equal(checksum(body), "15KzgI");
  assert.deepEqual(parse(`${body}_15KzgI`), {
    key: `${body}_15KzgI`, tag: null, issuer: "api.example.com", secret: "4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE", check: "15KzgI",
  });
});

test("largest CRC-32 encodes as 4gfFC3 (first check char is 0-4)", () => {
  // zlib.crc32(b"\xff\xff\xff\xff") == 0xFFFFFFFF
  assert.equal(checksum("\xff\xff\xff\xff"), "4gfFC3");
});

test("mint round-trips and secret-token: is stripped", () => {
  const key = mint("api.example.com", "test");
  const k = parse(key);
  assert.equal(k.issuer, "api.example.com");
  assert.equal(k.tag, "test");
  assert.equal(k.secret.length, 27);
  assert.equal(parse("Secret-Token:" + key).key, key);
});

test("rejects malformed keys", () => {
  const key = mint("api.example.com", "test");
  const body = key.slice(0, key.lastIndexOf("_"));
  const check = key.slice(-6);
  const bad = {
    "partial key": key.slice(0, -8),
    "wrong checksum": `${body}_${check.slice(0, 5)}${check[5] === "1" ? "2" : "1"}`,
    "uppercase prefix": "ORKS" + key.slice(4),
    "uppercase issuer": key.replace("api.example.com", "API.example.com"),
    "trailing data": key + "x",
    "label starts with hyphen": key.replace("api.example", "-api.example"),
    "not a string": 42,
    "oversized": "orks_a.io_" + "A".repeat(5000) + "_000000",
  };
  for (const [name, value] of Object.entries(bad)) assert.equal(parse(value), null, name);
});

test("secret length bounds", () => {
  for (const n of [22, 86]) assert.ok(parse(mint("a.io", null, n)));
  for (const n of [21, 87]) assert.throws(() => mint("a.io", null, n));
});

test("random characters cover the whole alphabet without bias toward low digits", () => {
  const sample = randomBase62(62 * 400);
  const counts = new Map();
  for (const ch of sample) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  assert.equal(counts.size, 62);
  for (const [ch, n] of counts) assert.ok(n > 280 && n < 520, `${ch} appeared ${n} times (expected ~400)`);
});

test("walkthrough names every endpoint and uses the configured base URL", () => {
  const text = instructions({ base: "https://issuer.example", delay: 600, ttl: 86400 });
  for (const path of ["/.well-known/api-key-config", "/orks/revoke", "/orks/introspect", "/demo/keys",
    "/demo/resource", "/demo/owner/cancel", "/demo/owner/expedite"]) {
    assert.ok(text.includes(path), path);
  }
  assert.ok(text.includes("B=https://issuer.example\n"));
  assert.ok(text.includes("10 minutes") && text.includes("24 hours"));
});
