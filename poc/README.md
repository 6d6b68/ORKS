# ORKS proof of concept

A minimal issuer that implements the ORKS v0.2 endpoints, plus a GitHub Actions workflow that runs it on a GitHub-hosted runner. Python standard library only; no dependencies, no secrets, state in memory.

| File | What it is |
|---|---|
| `orks.py` | Key format: mint, parse, CRC-32 check (§3, §11.6, §11.12, §11.14). Vendorable validator. |
| `server.py` | The issuer: discovery (§4), `/orks/revoke` (§5, §6), `/orks/introspect` (§7), plus `/demo/*` scaffolding. |
| `demo.py` | Walks the flow end to end and fails if any response differs from the spec. |
| `test_orks.py` | Unit tests, including the ASF and ORKS checksum vectors. |
| `live.sh` | Puts the issuer behind an HTTPS quick tunnel for a bounded time. |

## Run it locally

```sh
ORKS_QUARANTINE_DELAY_SECONDS=5 python3 poc/server.py &
python3 poc/demo.py http://127.0.0.1:8080
```

## Run it on GitHub

The workflow is `.github/workflows/orks-poc.yml`.

- **Every push or PR touching `poc/`** runs the unit tests and the end-to-end demo against an issuer on the runner, then brings the issuer up behind a public HTTPS URL just long enough to confirm discovery is served over TLS at `https://{issuer}/.well-known/api-key-config`. Results are in the run's summary.
- **Actions → ORKS PoC → Run workflow** does the same and then keeps the public endpoint up for the number of minutes you choose (default 15, maximum 60). The URL and ready-to-paste `curl` commands appear in the run summary. Cancel the run to take it down early.

In a live run the issuer hostname is the tunnel's random `*.trycloudflare.com` name, so keys minted there carry a real, resolvable issuer and the full scanner flow (decode issuer from key → fetch discovery → POST to `revocation_endpoint`) works from anywhere.

## What it demonstrates

- Self-identifying keys with an offline-checkable checksum; `secret-token:` URIs accepted.
- Unauthenticated revocation that requires the full key and answers `200 accepted` identically for unknown and already-revoked keys.
- `immediate` from an unauthenticated caller downgraded to `quarantine`; read-only restriction while quarantined; mandatory hard revoke when the timer expires.
- `self_revoke: immediate` keys for task-scoped agents (§6.5).
- Owner cancel (requires explicit acknowledgment) and expedite (§6.3).
- Per-client and global rate limiting on the open endpoints.

## Limits

This is a demonstration, not a service. A runner is ephemeral: the hostname changes every run, all keys vanish when the job ends, and a job cannot outlive GitHub's 6-hour cap. GitHub's terms restrict Actions to work related to the repository's own software, so the live endpoint is deliberately time-boxed; an always-on reference issuer belongs on real hosting. Owner notification is a log line, the "owner channel" is one shared token printed in the job log, and constraints (§8), the report tier (§11.7), CAEP events (§11.8) and opaque tokens (§11.13) are not implemented.
