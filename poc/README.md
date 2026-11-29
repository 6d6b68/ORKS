# ORKS proof of concept

A minimal, readable reference issuer for the ORKS v0.2 endpoints. Python standard library only; no dependencies, no secrets, state in memory, listens on localhost. The hosted, always-on demo is the Cloudflare Worker in [`../worker`](../worker), which implements the same API; `demo.py` here tests both.

| File | What it is |
|---|---|
| `orks.py` | Key format: mint, parse, CRC-32 check (§3, §11.6, §11.12, §11.14). Vendorable validator. |
| `server.py` | The issuer: discovery (§4), `/orks/revoke` (§5, §6), `/orks/introspect` (§7), plus `/demo/*` scaffolding. |
| `demo.py` | Walks the flow end to end and fails if any response differs from the spec. |
| `test_orks.py` | Unit tests, including the ASF and ORKS checksum vectors. |

## Run it locally

```sh
ORKS_QUARANTINE_DELAY_SECONDS=5 python3 poc/server.py &
python3 poc/demo.py http://127.0.0.1:8080
```

## CI

`.github/workflows/orks-poc.yml` runs the unit tests and `demo.py` against both this server and the Worker (under `wrangler dev`) on a GitHub-hosted runner for every change. Results are in the run summary.

## What it demonstrates

- Self-identifying keys with an offline-checkable checksum; `secret-token:` URIs accepted.
- Unauthenticated revocation that requires the full key and answers `200 accepted` identically for unknown and already-revoked keys.
- `immediate` from an unauthenticated caller downgraded to `quarantine`; read-only restriction while quarantined; mandatory hard revoke when the timer expires.
- `self_revoke: immediate` keys for task-scoped agents (§6.5).
- Owner cancel (requires the key's owner token and explicit acknowledgment) and expedite (§6.3).
- Per-client and global rate limiting on the open endpoints.

## Limits

For local use and reading, not for exposure to a network: it uses Python's built-in HTTP server and forgets everything on exit. Owner notification is a log line, and constraints (§8), the report tier (§11.7), CAEP events (§11.8) and opaque tokens (§11.13) are not implemented.
