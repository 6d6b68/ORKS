# ORKS demo issuer on Cloudflare Workers

The always-on version of the proof of concept in [`../poc`](../poc): the same API, on a Worker with a SQLite-backed Durable Object for state. It fits the Workers free plan.

**Live: https://orks-demo.6d6b68.workers.dev**

## Deploy

Cloudflare's GitHub integration (Workers Builds) deploys this folder on every push to `main`. No API token is stored in GitHub.

Settings on the Cloudflare side (Worker → Settings → Builds): repository `6d6b68/ORKS`, branch `main`, root directory `worker`, no build command, deploy command `npx wrangler deploy`, non-production branch builds off. The Worker's name there must match `name` in `wrangler.jsonc` (`orks-demo`).

After each push that touches `worker/`, the **Verify live ORKS demo** workflow waits for that deploy and runs `poc/demo.py` against the live URL.

The issuer hostname is whatever the request arrived on, so `workers.dev` needs no configuration. For a custom domain, add the route in `wrangler.jsonc`, set `ISSUER` to that hostname, and set the repository variable `ORKS_DEMO_URL`.

## Try it

The same walkthrough is served by the demo itself: open <https://orks-demo.6d6b68.workers.dev> in a browser, or `curl` it. Commands need `curl` and `jq`. Keys minted here guard nothing and expire after 24 hours.

**1. Set up**

```sh
B=https://orks-demo.6d6b68.workers.dev

# What a scanner fetches after reading the issuer out of a leaked key
curl -s $B/.well-known/api-key-config

# Mint a throwaway key. The owner token is shown once; keep it for step 4.
RESP=$(curl -s -X POST $B/demo/keys -d '{}')
KEY=$(echo "$RESP" | jq -r .key); OWNER=$(echo "$RESP" | jq -r .owner_token)
echo $KEY

# The key works: read and write both return 200
curl -s $B/demo/resource -H "Authorization: Bearer $KEY"
curl -s -X POST $B/demo/resource -H "Authorization: Bearer $KEY"
```

**2. Report the leak.** No authentication: holding the key is the authorization.

```sh
# Ask for immediate revocation. An unauthenticated caller is downgraded to quarantine.
curl -s -X POST $B/orks/revoke \
  -d "{\"key\":\"$KEY\",\"mode\":\"immediate\",\"reason\":\"found_in_public_repository\"}"

# State is "quarantined", with hard_revoke_at 10 minutes out
curl -s -X POST $B/orks/introspect -d "{\"key\":\"$KEY\"}"
```

**3. See what quarantine does**

```sh
# Reads still work (200); writes are refused (403 read_only)
curl -s $B/demo/resource -H "Authorization: Bearer $KEY"
curl -s -X POST $B/demo/resource -H "Authorization: Bearer $KEY"
```

Wait 10 minutes and introspect again: the key is `revoked` and gets `401` everywhere. Quarantine always ends in revocation unless the owner cancels it.

**4. Owner controls**, using the owner token from step 1

```sh
# Cancel without acknowledging the leak: 400, with the evidence from the report
curl -s -X POST $B/demo/owner/cancel -H "Authorization: Bearer $OWNER" -d "{\"key\":\"$KEY\"}"

# Cancel for real: add "acknowledge_leak": true. Or revoke now instead of waiting:
curl -s -X POST $B/demo/owner/expedite -H "Authorization: Bearer $OWNER" -d "{\"key\":\"$KEY\"}"
```

**5. Task-scoped keys for agents**

```sh
# A key minted with self_revoke: immediate is revoked at once by whoever holds it
TASK=$(curl -s -X POST $B/demo/keys -d '{"self_revoke":"immediate"}' | jq -r .key)
curl -s -X POST $B/orks/revoke -d "{\"key\":\"$TASK\",\"reason\":\"task_complete\"}"
```

**6. Things that should not work**

```sh
# A partial key is rejected: 400
curl -s -X POST $B/orks/revoke -d "{\"key\":\"${KEY:0:40}\"}"

# A well-formed key this issuer never issued gets the same 200 "accepted" as a real
# one, so the endpoint cannot be used to test whether a key is valid
curl -s -X POST $B/orks/revoke \
  -d '{"key":"orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE_15KzgI"}'

# Minting is limited to 5 a minute per client, so this loop ends in 429s.
# Run it last: it uses up your mint budget for the next minute.
for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w '%{http_code} ' -X POST $B/demo/keys -d '{}'; done; echo
```

### Endpoints

| | Endpoint | Body | Auth |
|---|---|---|---|
| ORKS | `GET /.well-known/api-key-config` | | none |
| ORKS | `POST /orks/revoke` | `key`, optional `mode`, `reason`, `evidence_url`, `reporter_contact` | none (the key itself) |
| ORKS | `POST /orks/introspect` | `key` | none (the key itself) |
| Demo | `GET /` | | none; plain-text walkthrough, or a JSON index with `Accept: application/json` |
| Demo | `POST /demo/keys` | optional `self_revoke: "immediate"` | none; returns `key` and `owner_token` |
| Demo | `GET` / `POST /demo/resource` | | `Authorization: Bearer <key>`; a read / a write on a stand-in API |
| Demo | `POST /demo/owner/cancel` | `key`, `acknowledge_leak: true` | `Authorization: Bearer <owner_token>` |
| Demo | `POST /demo/owner/expedite` | `key` | `Authorization: Bearer <owner_token>` |

Limits: 60 requests and 5 mints per minute per client; request bodies up to 4 KB.

To run the whole flow as one pass/fail check: `python3 ../poc/demo.py https://orks-demo.6d6b68.workers.dev`.

Local: `npm ci && npm test && npx wrangler dev`, then `python3 ../poc/demo.py http://127.0.0.1:8787`.

## Security design

| Concern | Handling |
|---|---|
| Secrets | None. The Worker has no credentials to leak, and deploys run through Cloudflare's GitHub integration, so no deploy token exists. |
| Key storage | Keys and owner tokens are validated and hashed in the Worker. The Durable Object stores SHA-256 digests only. Nothing logs a key. |
| Owner controls (§6.3) | Each key gets its own 256-bit owner token, shown once at mint. Wrong token and unknown key return the same `401`. |
| Enumeration (§5.2) | Full key and valid checksum required before any lookup; unknown and already-revoked keys get an identical `200 accepted`. |
| Abuse of open endpoints | Three layers. (1) In-memory limits in the Worker stop bursts the instant they arrive: 60 requests and 5 mints per client per minute, and 50 requests a second across all clients. (2) Cloudflare's rate limiter applies the same per-client limits across its network. (3) Hard caps in the Durable Object hold even if both are evaded: 300 mints per clock hour, 5,000 keys, and a daily budget of 80,000 storage operations. |
| Revocation under attack | Demo routes (mint, resource, owner) may use at most half the daily storage budget; `/orks/revoke` and `/orks/introspect` may use all of it, so demo abuse cannot shut off revocation. |
| Stale state | Demo keys expire after 24h and are purged a day later. Quarantine always ends in hard revoke (10 minutes here so visitors can watch it; the spec recommends 24h). |
| Input | 4 KB body cap enforced on the stream, strict JSON, strict method and path matching, report fields validated and bounded. |
| Browser surface | JSON only, `nosniff`, `default-src 'none'`, HSTS. CORS is open because there are no cookies or ambient credentials. |
| Supply chain | No runtime dependencies. `wrangler` is pinned in `package-lock.json`; GitHub Actions are pinned by commit. |

## Known limits

- Minting is deliberately open, so a distributed client can exhaust the hourly mint budget and stop new keys being issued until it refills. Existing keys and the revocation endpoints are unaffected.
- The in-memory limits are per Worker instance and Cloudflare's rate limiter is eventually consistent, so the per-client numbers are approximate under distributed load. The Durable Object caps are exact.
- When the daily storage budget is spent, stateful routes answer `429 daily_budget_exhausted` until 00:00 UTC. Discovery keeps working.
- Nothing inside a Worker can cap how many requests reach it. A large enough flood can still use up the plan's daily Worker request quota; preventing that needs edge rate-limiting rules, which require a custom domain.
- Owner notification is a log line. Constraints other than expiry (§8), the report tier (§11.7), CAEP events (§11.8) and opaque tokens (§11.13) are not implemented.
