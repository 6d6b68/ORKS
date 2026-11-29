#!/usr/bin/env python3
"""Walk the ORKS flow end to end against a running issuer and report each step.

usage: demo.py BASE_URL        e.g. demo.py http://127.0.0.1:8080

Exits non-zero if any step's result differs from what the spec requires. Writes
a Markdown table to stdout and, inside GitHub Actions, to the job summary.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import orks  # noqa: E402

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8080"
rows, failures = [], 0


def call(method, path, body=None, bearer=None):
    req = urllib.request.Request(BASE + path, method=method, headers={"User-Agent": "orks-demo/0.2"})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    if bearer:
        req.add_header("Authorization", f"Bearer {bearer}")
    try:
        with urllib.request.urlopen(req, data, timeout=15) as r:
            return r.status, json.load(r), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.load(e), e.headers


def step(what, expect, got, ok):
    global failures
    failures += not ok
    rows.append((len(rows) + 1, what, expect, got, "pass" if ok else "FAIL"))


def mask(key):
    head, secret, check = key.rsplit("_", 2)
    return f"{head}_{secret[:4]}…_{check}"


# 1. Discovery
s, doc, h = call("GET", "/.well-known/api-key-config")
step("Fetch `/.well-known/api-key-config`", "200, JSON, cacheable ≥ 1h, v0.2",
     f"{s}, {h.get('Content-Type')}, `{h.get('Cache-Control')}`, v{doc.get('orks_version')}",
     s == 200 and h.get("Content-Type") == "application/json" and "max-age=3600" in h.get("Cache-Control", "")
     and doc.get("orks_version") == "0.2" and doc.get("quarantine_delay_seconds", 10**9) <= 259200)
delay = doc["quarantine_delay_seconds"]

# 2. A key exists and works
s, minted, _ = call("POST", "/demo/keys", {})
key = minted["key"]
parsed = orks.parse(key)
step("Mint a key; validate it offline", f"checksum valid, issuer `{doc['issuer']}`",
     f"`{mask(key)}` → issuer `{parsed.issuer}`", s == 201 and parsed.issuer == doc["issuer"])
s, body, _ = call("POST", "/demo/resource", bearer=key)
step("Use the key (write)", "200", f"{s} `{body.get('key_state')}`", s == 200)

# 3. Abuse resistance
s, body, _ = call("POST", "/orks/revoke", {"key": key[:-10]})
step("Revoke with a partial key", "400 rejected", f"{s} `{body.get('error')}`", s == 400)
s, unknown, _ = call("POST", "/orks/revoke", {"key": orks.mint(doc["issuer"], tag="test")})
step("Revoke a well-formed key the issuer never issued", "200 `accepted` (no validity oracle)",
     f"{s} `{unknown.get('status')}`", s == 200 and unknown.get("status") == "accepted")

# 4. A stranger reports the leak
s, rev, _ = call("POST", "/orks/revoke", {
    "key": key, "mode": "immediate", "reason": "found_in_public_repository",
    "evidence_url": "https://github.com/acme/app/blob/main/config.js#L14"})
step("Stranger revokes the real key, asking for `immediate`", "200 `accepted`, downgraded to `quarantine`",
     f"{s} `{rev.get('status')}`, `{rev.get('mode_applied')}`, hard revoke {rev.get('hard_revoke_at')}",
     s == 200 and rev.get("mode_applied") == "quarantine" and set(rev) == set(unknown))
s, body, _ = call("POST", "/orks/introspect", {"key": key})
step("Introspect", "`quarantined` + `hard_revoke_at`", f"`{body.get('state')}`",
     body.get("state") == "quarantined" and "hard_revoke_at" in body)
sr, _, _ = call("GET", "/demo/resource", bearer=key)
sw, body, _ = call("POST", "/demo/resource", bearer=key)
step("Use the quarantined key", "read 200, write 403 (`read_only`)", f"read {sr}, write {sw} `{body.get('error')}`",
     sr == 200 and sw == 403)

# 5. Timer expiry
if delay <= 30:
    time.sleep(delay + 1)
    s, body, _ = call("POST", "/orks/introspect", {"key": key})
    su, _, _ = call("GET", "/demo/resource", bearer=key)
    step(f"Wait out the {delay}s quarantine", "`revoked`; key refused with 401", f"`{body.get('state')}`; {su}",
         body.get("state") == "revoked" and su == 401)
else:
    rows.append((len(rows) + 1, f"Wait out the {delay}s quarantine", "`revoked`", "skipped (delay > 30s)", "skip"))

# 6. Task-scoped key: self-revocation is immediate
s, minted, _ = call("POST", "/demo/keys", {"self_revoke": "immediate"})
task_key = minted["key"]
s, rev, _ = call("POST", "/orks/revoke", {"key": "secret-token:" + task_key, "reason": "task_complete"})
s2, body, _ = call("POST", "/orks/introspect", {"key": task_key})
step("Agent self-revokes a `self_revoke: immediate` key (sent as a `secret-token:` URI)", "`immediate`; `revoked`",
     f"`{rev.get('mode_applied')}`; `{body.get('state')}`",
     rev.get("mode_applied") == "immediate" and body.get("state") == "revoked")

# 7. Owner controls: cancel needs the owner's token and an explicit acknowledgment; expedite revokes now
s, minted, _ = call("POST", "/demo/keys", {})
owned, owner_token = minted["key"], minted["owner_token"]
call("POST", "/orks/revoke", {"key": owned, "reason": "found_in_public_repository"})
s_bad, _, _ = call("POST", "/demo/owner/cancel", {"key": owned, "acknowledge_leak": True}, bearer="not-the-owner")
s_noack, body, _ = call("POST", "/demo/owner/cancel", {"key": owned}, bearer=owner_token)
s_ok, cancelled, _ = call("POST", "/demo/owner/cancel", {"key": owned, "acknowledge_leak": True}, bearer=owner_token)
step("Owner cancels quarantine", "wrong token 401; no acknowledgment 400; then `active`",
     f"{s_bad}; {s_noack} `{body.get('error')}`; `{cancelled.get('state')}`",
     (s_bad, s_noack, s_ok) == (401, 400, 200) and cancelled.get("state") == "active")
call("POST", "/orks/revoke", {"key": owned})
s, body, _ = call("POST", "/demo/owner/expedite", {"key": owned}, bearer=owner_token)
su, _, _ = call("GET", "/demo/resource", bearer=owned)
step("Key is reported again; owner expedites", "`revoked`; key refused with 401", f"`{body.get('state')}`; {su}",
     body.get("state") == "revoked" and su == 401)

out = [f"### ORKS end-to-end demo against `{BASE}`", "",
       "| # | Step | Spec requires | Observed | Result |", "|---|---|---|---|---|"]
out += [f"| {n} | {a} | {b} | {c} | {d} |" for n, a, b, c, d in rows]
skipped = sum(1 for r in rows if r[4] == "skip")
verdict = f"**{len(rows) - failures - skipped} passed, {failures} failed, {skipped} skipped.**"
out += ["", verdict, ""]
text = "\n".join(out)
print(text)
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
        f.write(text + "\n")
sys.exit(1 if failures else 0)
