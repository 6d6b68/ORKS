// ORKS v0.2 key format: mint, parse, checksum (README §3, §11.6, §11.12, §11.14).
// No dependencies; runs unchanged in Workers, Node and browsers.

export const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const KEY_RE = new RegExp(
  `^orks(?:-([0-9a-z]{1,8}))?_(${LABEL}(?:\\.${LABEL})*)_([0-9A-Za-z]{22,86})_([0-4][0-9A-Za-z]{5})$`,
);
export const MAX_KEY_LEN = "orks-".length + 8 + 1 + 253 + 1 + 86 + 1 + 6;
const URI_SCHEME = "secret-token:";

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/** CRC-32 (IEEE 802.3) of the ASCII body, base62, most significant digit first, zero-padded to 6. */
export function checksum(body) {
  let c = 0xffffffff;
  for (let i = 0; i < body.length; i++) c = CRC_TABLE[(c ^ body.charCodeAt(i)) & 0xff] ^ (c >>> 8);
  let n = (c ^ 0xffffffff) >>> 0;
  let out = "";
  for (let i = 0; i < 6; i++) {
    out = BASE62[n % 62] + out;
    n = Math.floor(n / 62);
  }
  return out;
}

/** Returns { key, tag, issuer, secret, check } for a complete, checksum-valid ORKS key, else null. */
export function parse(value) {
  if (typeof value !== "string") return null;
  if (value.slice(0, URI_SCHEME.length).toLowerCase() === URI_SCHEME) value = value.slice(URI_SCHEME.length);
  if (value.length > MAX_KEY_LEN) return null;
  const m = KEY_RE.exec(value);
  if (!m || m[2].length > 253) return null;
  if (checksum(value.slice(0, value.lastIndexOf("_"))) !== m[4]) return null;
  return { key: value, tag: m[1] ?? null, issuer: m[2], secret: m[3], check: m[4] };
}

/** n characters, each drawn independently and uniformly from base62 using a CSPRNG. */
export function randomBase62(n) {
  let out = "";
  while (out.length < n) {
    for (const b of crypto.getRandomValues(new Uint8Array(64))) {
      if (b < 248 && out.length < n) out += BASE62[b % 62]; // 248 = 4 * 62: no modulo bias
    }
  }
  return out;
}

/** Mint a key with a per-character random secret (§11.14). */
export function mint(issuer, tag = null, length = 27) {
  const body = `orks${tag ? "-" + tag : ""}_${issuer}_${randomBase62(length)}`;
  const key = `${body}_${checksum(body)}`;
  if (!parse(key)) throw new Error("refusing to mint an invalid key");
  return key;
}
