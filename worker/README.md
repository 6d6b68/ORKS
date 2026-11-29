# ORKS demo issuer on Cloudflare Workers

The always-on version of the proof of concept in [`../poc`](../poc): the same API, on a Worker with a SQLite-backed Durable Object for state. It fits the Workers free plan.

**Live: https://orks-demo.6d6b68.workers.dev**

## Deploy

Cloudflare's GitHub integration (Workers Builds) deploys this folder on every push to `main`. No API token is stored in GitHub.

Settings on the Cloudflare side (Worker → Settings → Builds): repository `6d6b68/ORKS`, branch `main`, root directory `worker`, no build command, deploy command `npx wrangler deploy`, non-production branch builds off. The Worker's name there must match `name` in `wrangler.jsonc` (`orks-demo`).

After each push that touches `worker/`, the **Verify live ORKS demo** workflow waits for that deploy and runs `poc/demo.py` against the live URL.

The issuer hostname is whatever the request arrived on, so `workers.dev` needs no configuration. For a custom domain, add the route in `wrangler.jsonc`, set `ISSUER` to that hostname, and set the repository variable `ORKS_DEMO_URL`.

## Try it

```sh
B=https://orks-demo.6d6b68.workers.dev
curl -s $B/.well-known/api-key-config
KEY=$(curl -s -X POST $B/demo/keys -d '{}' | jq -r .key)
curl -s -X POST $B/orks/revoke -d "{\"key\":\"$KEY\",\"reason\":\"found_in_public_repository\"}"
curl -s -X POST $B/orks/introspect -d "{\"key\":\"$KEY\"}"
```

Local: `npm ci && npm test && npx wrangler dev`, then `python3 ../poc/demo.py http://127.0.0.1:8787`.

## Security design

| Concern | Handling |
|---|---|
| Secrets | None. The Worker has no credentials to leak, and deploys run through Cloudflare's GitHub integration, so no deploy token exists. |
| Key storage | Keys and owner tokens are validated and hashed in the Worker. The Durable Object stores SHA-256 digests only. Nothing logs a key. |
| Owner controls (§6.3) | Each key gets its own 256-bit owner token, shown once at mint. Wrong token and unknown key return the same `401`. |
| Enumeration (§5.2) | Full key and valid checksum required before any lookup; unknown and already-revoked keys get an identical `200 accepted`. |
| Abuse of open endpoints | Per-client limits (60 requests/min, 5 mints/min) on Cloudflare's rate limiter, plus hard caps in the Durable Object (300 mints/hour, 5,000 keys) that hold even if the per-client limiter is evaded. |
| Stale state | Demo keys expire after 24h and are purged a day later. Quarantine always ends in hard revoke (10 minutes here so visitors can watch it; the spec recommends 24h). |
| Input | 4 KB body cap enforced on the stream, strict JSON, strict method and path matching, report fields validated and bounded. |
| Browser surface | JSON only, `nosniff`, `default-src 'none'`, HSTS. CORS is open because there are no cookies or ambient credentials. |
| Supply chain | No runtime dependencies. `wrangler` is pinned in `package-lock.json`; GitHub Actions are pinned by commit. |

## Known limits

- Minting is deliberately open, so a distributed client can exhaust the hourly mint budget and stop new keys being issued until it refills. Existing keys and the revocation endpoints are unaffected.
- Cloudflare's rate limiter counts per location and is eventually consistent; treat the per-client numbers as approximate.
- Owner notification is a log line. Constraints other than expiry (§8), the report tier (§11.7), CAEP events (§11.8) and opaque tokens (§11.13) are not implemented.
