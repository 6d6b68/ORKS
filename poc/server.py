#!/usr/bin/env python3
"""ORKS v0.2 proof-of-concept issuer. Standard library only; state is in memory.

Spec endpoints
  GET  /.well-known/api-key-config   discovery (§4)
  POST /orks/revoke                  unauthenticated revocation (§5, §6)
  POST /orks/introspect              key state (§7)

Demo-only scaffolding (not part of ORKS)
  POST /demo/keys                    mint a throwaway key; returns the key and its owner token once
  GET|POST /demo/resource            a "protected API" so the effect of each state is visible
  POST /demo/owner/{cancel,expedite} owner controls (§6.3), authenticated with the key's owner token

This is the readable reference for local use; it listens on 127.0.0.1 only. The hosted demo is
the Cloudflare Worker in ../worker, which implements the same API.

Configuration (environment)
  PORT                            default 8080
  ORKS_ISSUER                     hostname placed in minted keys (default "localhost")
  ORKS_BASE_URL                   public origin (default http://127.0.0.1:$PORT)
  ORKS_QUARANTINE_DELAY_SECONDS   default 86400, capped at 259200 (72h, §6.2)
  ORKS_RATE_PER_MIN               per-client budget for /orks/* and /demo/keys (default 30)
"""
import hashlib
import json
import os
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import orks  # noqa: E402

PORT = int(os.environ.get("PORT", "8080"))
ISSUER = os.environ.get("ORKS_ISSUER", "localhost")
BASE_URL = os.environ.get("ORKS_BASE_URL", f"http://127.0.0.1:{PORT}").rstrip("/")
DELAY = max(1, min(int(os.environ.get("ORKS_QUARANTINE_DELAY_SECONDS", "86400")), 72 * 3600))
RATE_PER_MIN = int(os.environ.get("ORKS_RATE_PER_MIN", "30"))
GLOBAL_PER_MIN = RATE_PER_MIN * 20
MAX_BODY = 8192
MAX_KEYS = 500

ACTIVE, QUARANTINED, REVOKED = "active", "quarantined", "revoked"

_lock = threading.Lock()
_keys = {}  # sha256(key) -> record; keys and owner tokens are never stored or logged
_buckets = {}  # client -> [tokens, last_refill]


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fingerprint(key):
    return hashlib.sha256(key.encode()).hexdigest()


def notify(fp, event, **fields):
    """Stand-in for §6.2 owner notification (email / webhook / dashboard): one JSON log line."""
    print(json.dumps({"notify_owner": event, "key_sha256": fp[:16], "at": iso(time.time()), **fields}), flush=True)


def lookup(key):
    """Return the record for a key, applying the hard-revoke timer lazily. Caller holds _lock."""
    fp = fingerprint(key)
    rec = _keys.get(fp)
    if rec and rec["state"] == QUARANTINED and time.time() >= rec["hard_revoke_at"]:
        rec["state"] = REVOKED
        notify(fp, "revoked", cause="quarantine_timer_expired")
    return fp, rec


def allow(client, per_min):
    """Token bucket, per client and global. Caller holds _lock."""
    now = time.time()
    for name, limit in ((client, per_min), ("*", GLOBAL_PER_MIN)):
        tokens, last = _buckets.get(name, (limit, now))
        tokens = min(limit, tokens + (now - last) * limit / 60)
        if tokens < 1:
            _buckets[name] = (tokens, now)
            return False
        _buckets[name] = (tokens - 1, now)
    if len(_buckets) > 10000:
        _buckets.clear()
    return True


def discovery():
    return {
        "orks_version": "0.2",
        "issuer": ISSUER,
        "revocation_endpoint": f"{BASE_URL}/orks/revoke",
        "introspection_endpoint": f"{BASE_URL}/orks/introspect",
        "security_contact": "https://github.com/6d6b68/ORKS/issues",
        "revocation_modes": ["immediate", "quarantine"],
        "quarantine_delay_seconds": DELAY,
        "quarantine_restrictions": ["read_only"],
        "supported_constraints": [],
        "issuance_policies": ["self_revoke_immediate"],
        "accepted_key_formats": ["orks"],
        "documentation": "https://github.com/6d6b68/ORKS",
    }


def revoke(body):
    try:
        key = orks.parse(body.get("key"))
    except ValueError:
        # Not an oracle: format and checksum are checkable offline by anyone (§5.2).
        return 400, {"error": "invalid_key", "detail": "a complete, checksum-valid ORKS key is required"}
    mode = body.get("mode")
    if mode not in (None, "immediate", "quarantine"):
        return 400, {"error": "invalid_mode"}
    report = {k: str(body[k])[:500] for k in ("reason", "evidence_url", "reporter_contact") if body.get(k)}
    now = time.time()
    with _lock:
        fp, rec = lookup(key.key)
        if rec is None or rec["state"] == REVOKED:
            # Unknown and already-revoked keys get the same synthesized answer (§5.2).
            return 200, {"status": "accepted", "mode_applied": "quarantine", "hard_revoke_at": iso(now + DELAY)}
        if rec["state"] == ACTIVE:
            if rec["self_revoke"] == "immediate":  # owner opted in at issuance (§6.5)
                rec["state"] = REVOKED
                notify(fp, "revoked", cause="self_revoke_immediate", **report)
                return 200, {"status": "accepted", "mode_applied": "immediate"}
            # Unauthenticated callers are downgraded to quarantine whatever they asked for (§5.1, §6.4).
            rec.update(state=QUARANTINED, hard_revoke_at=now + DELAY, report=report)
            notify(fp, "quarantined", hard_revoke_at=iso(rec["hard_revoke_at"]),
                   restrictions=["read_only"], requested_mode=mode, **report)
        return 200, {"status": "accepted", "mode_applied": "quarantine", "hard_revoke_at": iso(rec["hard_revoke_at"])}


def introspect(body):
    try:
        key = orks.parse(body.get("key"))
    except ValueError:
        return 400, {"error": "invalid_key"}
    with _lock:
        _, rec = lookup(key.key)
        if rec is None:
            return 200, {"state": "unknown"}
        out = {"state": rec["state"]}
        if rec["state"] == QUARANTINED:
            out["hard_revoke_at"] = iso(rec["hard_revoke_at"])
        return 200, out


def demo_mint(body):
    policy = body.get("self_revoke")
    if policy not in (None, "immediate"):
        return 400, {"error": "invalid_self_revoke"}
    key = orks.mint(ISSUER, tag="test")
    owner_token = secrets.token_urlsafe(32)
    with _lock:
        if len(_keys) >= MAX_KEYS:
            return 503, {"error": "demo_mint_budget_exhausted"}
        _keys[fingerprint(key)] = {"state": ACTIVE, "self_revoke": policy, "hard_revoke_at": None, "report": {},
                                   "owner_hash": fingerprint(owner_token)}
    return 201, {"key": key, "owner_token": owner_token, "self_revoke": policy,
                 "note": "Demo key: guards nothing. The owner token is shown once."}


def demo_resource(method, bearer):
    try:
        key = orks.parse(bearer)
    except ValueError:
        return 401, {"error": "unauthorized"}
    with _lock:
        _, rec = lookup(key.key)
        state = rec["state"] if rec else None
    if state not in (ACTIVE, QUARANTINED):
        return 401, {"error": "unauthorized"}
    if state == QUARANTINED and method != "GET":
        return 403, {"error": "key_quarantined", "restriction": "read_only"}
    return 200, {"ok": True, "key_state": state, "operation": "read" if method == "GET" else "write"}


def demo_owner(action, body, bearer):
    try:
        key = orks.parse(body.get("key"))
    except ValueError:
        return 400, {"error": "invalid_key"}
    with _lock:
        fp, rec = lookup(key.key)
        # An unknown key and a wrong token are indistinguishable.
        expected = rec["owner_hash"] if rec else "0" * 64
        if not secrets.compare_digest(fingerprint(bearer or ""), expected) or rec is None:
            return 401, {"error": "unauthorized"}
        if rec["state"] != QUARANTINED:
            return 409, {"error": "not_quarantined", "state": rec["state"]}
        if action == "expedite":
            rec["state"] = REVOKED
            notify(fp, "revoked", cause="owner_expedited")
        else:
            if body.get("acknowledge_leak") is not True:  # §6.3: cancel requires explicit acknowledgment
                return 400, {"error": "acknowledgment_required", "evidence": rec["report"],
                             "warning": "cancelling quarantine on a leaked key is almost always wrong; rotate instead"}
            rec.update(state=ACTIVE, hard_revoke_at=None)
            notify(fp, "quarantine_cancelled", cause="owner_acknowledged")
        return 200, {"state": rec["state"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "orks-poc/0.2"

    def log_message(self, fmt, *args):  # request line only; bodies and Authorization are never logged
        print(f"{self.client()} {self.command} {self.path.split('?')[0]} -> {args[1] if len(args) > 1 else ''}", flush=True)

    def client(self):
        return self.client_address[0]

    def bearer(self):
        scheme, _, value = self.headers.get("Authorization", "").partition(" ")
        return value.strip() if scheme.lower() == "bearer" else ""

    def send_json(self, status, payload, **headers):
        data = (json.dumps(payload, indent=2) + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", headers.pop("cache", "no-store"))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if not 0 < length <= MAX_BODY:
            return None
        try:
            body = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeDecodeError):
            return None
        return body if isinstance(body, dict) else None

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/.well-known/api-key-config":
            return self.send_json(200, discovery(), cache="public, max-age=3600")
        if path == "/demo/resource":
            return self.send_json(*demo_resource("GET", self.bearer()))
        if path == "/":
            return self.send_json(200, {
                "service": "ORKS v0.2 proof-of-concept issuer (ephemeral, in-memory)",
                "spec": "https://github.com/6d6b68/ORKS",
                "discovery": f"{BASE_URL}/.well-known/api-key-config",
                "try": ["POST /demo/keys", "GET /demo/resource", "POST /orks/revoke", "POST /orks/introspect"],
            })
        self.send_json(404, {"error": "not_found"})

    do_HEAD = do_GET

    def do_POST(self):
        path = self.path.split("?")[0]
        limited = path.startswith("/orks/") or path == "/demo/keys"
        if limited:
            with _lock:
                ok = allow(self.client(), RATE_PER_MIN)
            if not ok:
                return self.send_json(429, {"error": "rate_limited"}, **{"Retry-After": "60"})
        if path == "/demo/resource":
            return self.send_json(*demo_resource("POST", self.bearer()))
        body = self.read_json()
        if body is None:
            return self.send_json(400, {"error": "invalid_request", "detail": f"JSON object body required (max {MAX_BODY} bytes)"})
        if path == "/orks/revoke":
            return self.send_json(*revoke(body))
        if path == "/orks/introspect":
            return self.send_json(*introspect(body))
        if path == "/demo/keys":
            return self.send_json(*demo_mint(body))
        if path in ("/demo/owner/cancel", "/demo/owner/expedite"):
            return self.send_json(*demo_owner(path.rsplit("/", 1)[1], body, self.bearer()))
        self.send_json(404, {"error": "not_found"})


def main():
    if not orks.KEY_RE.fullmatch(f"orks_{ISSUER}_{'0' * 22}_000000"):
        sys.exit(f"ORKS_ISSUER {ISSUER!r} is not a lowercase RFC 1123 hostname")
    httpd = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"ORKS PoC issuer={ISSUER} base={BASE_URL} quarantine_delay={DELAY}s", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
