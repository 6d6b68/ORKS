// ORKS v0.2 demo issuer on Cloudflare Workers.
//
// Spec endpoints
//   GET  /.well-known/api-key-config   discovery (§4)
//   POST /orks/revoke                  unauthenticated revocation (§5, §6)
//   POST /orks/introspect              key state (§7)
//   GET  /                             plain-text walkthrough (JSON index with Accept: application/json)
//
// Demo scaffolding (not part of ORKS)
//   POST /demo/keys                    mint a throwaway key; returns the key and its owner token once
//   GET|POST /demo/resource            a "protected API" so each key state is observable
//   POST /demo/owner/{cancel,expedite} owner controls (§6.3), authenticated with the key's owner token
//
// The Worker validates and hashes every key at the edge; the Durable Object that holds state only
// ever sees SHA-256 digests. Nothing here needs a secret.

import { DurableObject } from "cloudflare:workers";
import { mint, parse, randomBase62 } from "./orks.js";
import { instructions } from "./instructions.js";

const MAX_BODY = 4096;
const ACTIVE = "active", QUARANTINED = "quarantined", REVOKED = "revoked";

const HEADERS = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000",
  // No cookies or ambient credentials exist here, so any origin may call the API.
  "Access-Control-Allow-Origin": "*",
};

const json = (status, body, extra = {}) =>
  new Response(JSON.stringify(body, null, 2) + "\n", { status, headers: { ...HEADERS, ...extra } });

const iso = (seconds) => new Date(seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

const clampInt = (value, fallback, min, max) => {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
};

async function sha256(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Read a JSON object body of at most MAX_BODY bytes, without trusting Content-Length. */
async function readJson(request) {
  if (!request.body) return null;
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  try {
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const c of chunks) (bytes.set(c, offset), (offset += c.byteLength));
    const body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return body && typeof body === "object" && !Array.isArray(body) ? body : null;
  } catch {
    return null;
  }
}

function bearer(request) {
  const m = /^Bearer\s+(\S{1,512})$/i.exec(request.headers.get("Authorization") ?? "");
  return m ? m[1] : "";
}

/** Keep only well-formed, bounded report fields (§5.1); they are stored and shown to the key owner. */
function cleanReport(body) {
  const out = {};
  if (typeof body.reason === "string" && /^[a-z0-9_-]{1,64}$/.test(body.reason)) out.reason = body.reason;
  for (const [field, schemes] of [["evidence_url", ["https:", "http:"]], ["reporter_contact", ["mailto:", "https:"]]]) {
    const v = body[field];
    if (typeof v !== "string" || v.length > 500) continue;
    try {
      if (schemes.includes(new URL(v).protocol)) out[field] = v;
    } catch {}
  }
  return out;
}

function config(request, env) {
  const url = new URL(request.url);
  const issuer = env.ISSUER || url.hostname;
  return {
    issuer,
    base: env.ISSUER ? `https://${issuer}` : url.origin,
    delay: clampInt(env.QUARANTINE_DELAY_SECONDS, 600, 1, 72 * 3600), // §6.2: MUST NOT exceed 72h
    ttl: clampInt(env.KEY_TTL_SECONDS, 86400, 60, 30 * 86400),
  };
}

function discovery(cfg) {
  return {
    orks_version: "0.2",
    issuer: cfg.issuer,
    revocation_endpoint: `${cfg.base}/orks/revoke`,
    introspection_endpoint: `${cfg.base}/orks/introspect`,
    security_contact: "https://github.com/6d6b68/ORKS/issues",
    revocation_modes: ["immediate", "quarantine"],
    quarantine_delay_seconds: cfg.delay,
    quarantine_restrictions: ["read_only"],
    supported_constraints: ["expiry"],
    issuance_policies: ["self_revoke_immediate"],
    accepted_key_formats: ["orks"],
    documentation: "https://github.com/6d6b68/ORKS",
  };
}

async function limited(limiter, key) {
  if (!limiter) return false;
  const { success } = await limiter.limit({ key });
  return !success;
}

async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;
  const cfg = config(request, env);

  if (method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Access-Control-Max-Age": "86400",
      },
    });
  }

  if (method === "GET" || method === "HEAD") {
    if (path === "/.well-known/api-key-config") {
      return json(200, discovery(cfg), { "Cache-Control": "public, max-age=3600" });
    }
    if (path === "/") {
      if ((request.headers.get("Accept") ?? "").includes("application/json")) {
        return json(200, {
          service: "ORKS v0.2 demo issuer. Keys minted here guard nothing and expire on their own.",
          spec: "https://github.com/6d6b68/ORKS",
          instructions: `${cfg.base}/`,
          discovery: `${cfg.base}/.well-known/api-key-config`,
          endpoints: [
            "GET /.well-known/api-key-config", "POST /orks/revoke", "POST /orks/introspect",
            "POST /demo/keys", "GET /demo/resource", "POST /demo/resource",
            "POST /demo/owner/cancel", "POST /demo/owner/expedite",
          ],
        });
      }
      return new Response(instructions(cfg), {
        headers: { ...HEADERS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=300" },
      });
    }
    if (path !== "/demo/resource") return json(404, { error: "not_found", instructions: `${cfg.base}/` });
  } else if (method !== "POST") {
    return json(405, { error: "method_not_allowed" }, { Allow: "GET, HEAD, POST, OPTIONS" });
  }

  // Everything below reaches storage, so it is rate-limited per client first (§5.2).
  const client = request.headers.get("CF-Connecting-IP") ?? "unknown";
  if (await limited(env.RL_API, client)) return json(429, { error: "rate_limited" }, { "Retry-After": "60" });

  const issuer = env.ISSUER_DO.get(env.ISSUER_DO.idFromName("issuer"));
  const now = Math.floor(Date.now() / 1000);

  if (path === "/demo/resource") {
    const key = parse(bearer(request));
    if (!key) return json(401, { error: "unauthorized" });
    const state = await issuer.stateOf(await sha256(key.key), now);
    if (state !== ACTIVE && state !== QUARANTINED) return json(401, { error: "unauthorized" });
    if (state === QUARANTINED && method === "POST") return json(403, { error: "key_quarantined", restriction: "read_only" });
    return json(200, { ok: true, key_state: state, operation: method === "POST" ? "write" : "read" });
  }
  if (method !== "POST") return json(405, { error: "method_not_allowed" }, { Allow: "POST" });

  const routes = ["/orks/revoke", "/orks/introspect", "/demo/keys", "/demo/owner/cancel", "/demo/owner/expedite"];
  if (!routes.includes(path)) return json(404, { error: "not_found", instructions: `${cfg.base}/` });

  const body = await readJson(request);
  if (!body) return json(400, { error: "invalid_request", detail: `JSON object body required (max ${MAX_BODY} bytes)` });

  if (path === "/demo/keys") {
    if (await limited(env.RL_MINT, client)) return json(429, { error: "rate_limited" }, { "Retry-After": "60" });
    if (body.self_revoke !== undefined && body.self_revoke !== null && body.self_revoke !== "immediate") {
      return json(400, { error: "invalid_self_revoke" });
    }
    const key = mint(cfg.issuer, "test");
    const ownerToken = randomBase62(43); // ~256 bits
    const selfRevoke = body.self_revoke === "immediate";
    const expiresAt = now + cfg.ttl;
    const ok = await issuer.mint(await sha256(key), await sha256(ownerToken), selfRevoke, now, expiresAt);
    if (!ok) return json(503, { error: "demo_mint_budget_exhausted", detail: "try again later" }, { "Retry-After": "600" });
    return json(201, {
      key,
      owner_token: ownerToken,
      self_revoke: selfRevoke ? "immediate" : null,
      expires_at: iso(expiresAt),
      note: "Demo key: guards nothing. The owner token is shown once.",
    });
  }

  const key = parse(body.key);
  if (!key) {
    // Not a validity oracle: format and checksum can be checked offline by anyone (§5.2).
    return json(400, { error: "invalid_key", detail: "a complete, checksum-valid ORKS key is required" });
  }
  const fp = await sha256(key.key);

  if (path === "/orks/introspect") return json(200, await issuer.introspect(fp, now));

  if (path === "/orks/revoke") {
    if (body.mode !== undefined && body.mode !== "immediate" && body.mode !== "quarantine") {
      return json(400, { error: "invalid_mode" });
    }
    return json(200, await issuer.revoke(fp, body.mode ?? null, cleanReport(body), now, cfg.delay));
  }

  // Owner controls. An unknown key and a wrong token are indistinguishable.
  const token = bearer(request);
  const action = path.endsWith("/cancel") ? "cancel" : "expedite";
  const result = await issuer.owner(fp, token ? await sha256(token) : "", action, body.acknowledge_leak === true, now);
  return json(result.status, result.body);
}

export default {
  async fetch(request, env) {
    try {
      const response = await handle(request, env);
      return request.method === "HEAD" ? new Response(null, response) : response;
    } catch (err) {
      console.error(JSON.stringify({ error: "unhandled", message: String(err?.message ?? err) }));
      return json(500, { error: "internal_error" });
    }
  },
};

/**
 * All issuer state, in one SQLite-backed Durable Object so every transition is serialized.
 * Rows are keyed by SHA-256(key); neither keys nor owner tokens are ever stored.
 */
export class Issuer extends DurableObject {
  static MAX_KEYS = 5000; // hard caps the per-IP limiter cannot be talked around
  static MAX_MINTS_PER_HOUR = 300;
  static RETAIN_AFTER_EXPIRY = 86400;

  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS keys (
      fp TEXT PRIMARY KEY, owner_hash TEXT NOT NULL, state TEXT NOT NULL, self_revoke INTEGER NOT NULL,
      created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, hard_revoke_at INTEGER, report TEXT)`);
    this.sql.exec("CREATE INDEX IF NOT EXISTS keys_created ON keys (created_at)");
  }

  notify(fp, event, fields = {}) {
    // Stand-in for §6.2 owner notification (email / webhook / dashboard).
    console.log(JSON.stringify({ notify_owner: event, key_sha256: fp.slice(0, 16), ...fields }));
  }

  /** Load a row, applying the hard-revoke timer and key expiry before anyone sees its state. */
  load(fp, now) {
    const [row] = this.sql.exec("SELECT * FROM keys WHERE fp = ?", fp).toArray();
    if (!row || row.state === REVOKED) return row ?? null;
    const cause =
      now >= row.expires_at ? "key_expired"
      : row.state === QUARANTINED && now >= row.hard_revoke_at ? "quarantine_timer_expired"
      : null;
    if (cause) {
      this.sql.exec("UPDATE keys SET state = ? WHERE fp = ?", REVOKED, fp);
      row.state = REVOKED;
      this.notify(fp, "revoked", { cause });
    }
    return row;
  }

  async mint(fp, ownerHash, selfRevoke, now, expiresAt) {
    const [{ total, recent }] = this.sql
      .exec("SELECT COUNT(*) AS total, COALESCE(SUM(created_at > ?), 0) AS recent FROM keys", now - 3600)
      .toArray();
    if (total >= Issuer.MAX_KEYS || recent >= Issuer.MAX_MINTS_PER_HOUR) return false;
    this.sql.exec(
      "INSERT INTO keys (fp, owner_hash, state, self_revoke, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
      fp, ownerHash, ACTIVE, selfRevoke ? 1 : 0, now, expiresAt,
    );
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now() + 3600_000);
    return true;
  }

  stateOf(fp, now) {
    return this.load(fp, now)?.state ?? "unknown";
  }

  introspect(fp, now) {
    const row = this.load(fp, now);
    if (!row) return { state: "unknown" };
    return row.state === QUARANTINED ? { state: row.state, hard_revoke_at: iso(row.hard_revoke_at) } : { state: row.state };
  }

  revoke(fp, requestedMode, report, now, delay) {
    const row = this.load(fp, now);
    if (!row || row.state === REVOKED) {
      // Unknown and already-revoked keys get the same synthesized answer (§5.2).
      return { status: "accepted", mode_applied: "quarantine", hard_revoke_at: iso(now + delay) };
    }
    if (row.state === ACTIVE) {
      if (row.self_revoke) {
        // The owner opted in at issuance (§6.5): any possession-based request revokes at once.
        this.sql.exec("UPDATE keys SET state = ?, report = ? WHERE fp = ?", REVOKED, JSON.stringify(report), fp);
        this.notify(fp, "revoked", { cause: "self_revoke_immediate", ...report });
        return { status: "accepted", mode_applied: "immediate" };
      }
      // Unauthenticated callers get quarantine whatever they asked for (§5.1, §6.4).
      row.hard_revoke_at = Math.min(now + delay, row.expires_at);
      this.sql.exec(
        "UPDATE keys SET state = ?, hard_revoke_at = ?, report = ? WHERE fp = ?",
        QUARANTINED, row.hard_revoke_at, JSON.stringify(report), fp,
      );
      this.notify(fp, "quarantined", {
        hard_revoke_at: iso(row.hard_revoke_at), restrictions: ["read_only"], requested_mode: requestedMode, ...report,
      });
    }
    return { status: "accepted", mode_applied: "quarantine", hard_revoke_at: iso(row.hard_revoke_at) };
  }

  owner(fp, ownerHash, action, acknowledged, now) {
    const row = this.load(fp, now);
    // Compare digests in constant time; a missing row is compared against a dummy.
    const expected = row?.owner_hash ?? "0".repeat(64);
    let diff = ownerHash.length === 64 ? 0 : 1;
    for (let i = 0; i < 64; i++) diff |= expected.charCodeAt(i) ^ (ownerHash.charCodeAt(i) || 0);
    if (!row || diff !== 0) return { status: 401, body: { error: "unauthorized" } };
    if (row.state !== QUARANTINED) return { status: 409, body: { error: "not_quarantined", state: row.state } };
    if (action === "expedite") {
      this.sql.exec("UPDATE keys SET state = ? WHERE fp = ?", REVOKED, fp);
      this.notify(fp, "revoked", { cause: "owner_expedited" });
      return { status: 200, body: { state: REVOKED } };
    }
    if (!acknowledged) {
      // §6.3: cancellation requires explicit acknowledgment of the leak evidence.
      return {
        status: 400,
        body: {
          error: "acknowledgment_required",
          evidence: JSON.parse(row.report ?? "{}"),
          warning: "Cancelling quarantine on a leaked key is almost always wrong; rotate instead.",
        },
      };
    }
    this.sql.exec("UPDATE keys SET state = ?, hard_revoke_at = NULL WHERE fp = ?", ACTIVE, fp);
    this.notify(fp, "quarantine_cancelled", { cause: "owner_acknowledged" });
    return { status: 200, body: { state: ACTIVE } };
  }

  async alarm() {
    const now = Math.floor(Date.now() / 1000);
    this.sql.exec("DELETE FROM keys WHERE expires_at < ?", now - Issuer.RETAIN_AFTER_EXPIRY);
    const [{ total }] = this.sql.exec("SELECT COUNT(*) AS total FROM keys").toArray();
    if (total > 0) await this.ctx.storage.setAlarm(Date.now() + 3600_000);
  }
}
