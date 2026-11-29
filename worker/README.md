# ORKS demo issuer on Cloudflare Workers

The always-on version of the proof of concept in [`../poc`](../poc): the same API, on a Worker with a SQLite-backed Durable Object for state. It fits the Workers free plan.

## Deploy

1. In Cloudflare, create an API token from the **Edit Cloudflare Workers** template, limited to the one account. Open **Workers & Pages** once so the account has a `workers.dev` subdomain.
2. In this repository: **Settings → Environments → New environment** named `cloudflare-demo`. Limit it to the `main` branch, then add the secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`.
3. Merge to `main`, or run **Actions → Deploy ORKS demo Worker**. The workflow tests, deploys, then runs `poc/demo.py` against the live URL and reports it in the run summary.

The issuer hostname is whatever the request arrived on, so it works at `orks-demo.<subdomain>.workers.dev` with no configuration. For a custom domain, add the route in `wrangler.jsonc`, set `ISSUER` to that hostname, and set the repository variable `ORKS_DEMO_URL`.

Local: `npm ci && npm test && npx wrangler dev`, then `python3 ../poc/demo.py http://127.0.0.1:8787`.

## Security design

| Concern | Handling |
|---|---|
| Secrets | None. The Worker has no credentials to leak; the deploy token lives in a branch-restricted GitHub environment. |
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
