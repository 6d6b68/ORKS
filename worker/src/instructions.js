// The walkthrough served at GET /. Plain text so it reads the same in a browser and in curl,
// and so nothing on this origin ever renders markup.

export function instructions(cfg) {
  const minutes = Math.round(cfg.delay / 60);
  const delay = cfg.delay >= 120 ? `${minutes} minutes` : `${cfg.delay} seconds`;
  const hours = Math.round(cfg.ttl / 3600);
  return `ORKS demo issuer
================

A live implementation of ORKS (Open Revocable Key Standard) v0.2: API keys that say who
issued them, and that anyone holding one can get shut off.

  Spec and source   https://github.com/6d6b68/ORKS
  Discovery         ${cfg.base}/.well-known/api-key-config

Keys minted here guard nothing and expire after ${hours} hours. Commands below need curl and jq.


1. Set up
---------

  B=${cfg.base}

  # What a scanner fetches after reading the issuer out of a leaked key
  curl -s $B/.well-known/api-key-config

  # Mint a throwaway key. The owner token is shown once; keep it for step 4.
  RESP=$(curl -s -X POST $B/demo/keys -d '{}')
  KEY=$(echo "$RESP" | jq -r .key); OWNER=$(echo "$RESP" | jq -r .owner_token)
  echo $KEY

  # The key works: read and write both return 200
  curl -s $B/demo/resource -H "Authorization: Bearer $KEY"
  curl -s -X POST $B/demo/resource -H "Authorization: Bearer $KEY"


2. Report the leak (no authentication: holding the key is the authorization)
---------------------------------------------------------------------------

  # Ask for immediate revocation. An unauthenticated caller is downgraded to quarantine.
  curl -s -X POST $B/orks/revoke \\
    -d "{\\"key\\":\\"$KEY\\",\\"mode\\":\\"immediate\\",\\"reason\\":\\"found_in_public_repository\\"}"

  # State is "quarantined", with hard_revoke_at ${delay} out
  curl -s -X POST $B/orks/introspect -d "{\\"key\\":\\"$KEY\\"}"


3. See what quarantine does
---------------------------

  # Reads still work (200); writes are refused (403 read_only)
  curl -s $B/demo/resource -H "Authorization: Bearer $KEY"
  curl -s -X POST $B/demo/resource -H "Authorization: Bearer $KEY"

  # Wait ${delay} and introspect again: the key is "revoked" and gets 401 everywhere.
  # Quarantine always ends in revocation unless the owner cancels it.


4. Owner controls (uses the owner token from step 1)
----------------------------------------------------

  # Cancel without acknowledging the leak: 400, with the evidence from the report
  curl -s -X POST $B/demo/owner/cancel -H "Authorization: Bearer $OWNER" -d "{\\"key\\":\\"$KEY\\"}"

  # Cancel for real: add "acknowledge_leak": true. Or revoke now instead of waiting:
  curl -s -X POST $B/demo/owner/expedite -H "Authorization: Bearer $OWNER" -d "{\\"key\\":\\"$KEY\\"}"


5. Task-scoped keys for agents
------------------------------

  # A key minted with self_revoke: immediate is revoked at once by whoever holds it
  TASK=$(curl -s -X POST $B/demo/keys -d '{"self_revoke":"immediate"}' | jq -r .key)
  curl -s -X POST $B/orks/revoke -d "{\\"key\\":\\"$TASK\\",\\"reason\\":\\"task_complete\\"}"


6. Things that should not work
------------------------------

  # A partial key is rejected: 400
  curl -s -X POST $B/orks/revoke -d "{\\"key\\":\\"\${KEY:0:40}\\"}"

  # A well-formed key this issuer never issued gets the same 200 "accepted" as a real
  # one, so the endpoint cannot be used to test whether a key is valid
  curl -s -X POST $B/orks/revoke \\
    -d '{"key":"orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE_15KzgI"}'

  # Minting is limited to 5 a minute per client, so this loop ends in 429s.
  # Run it last: it uses up your mint budget for the next minute.
  for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w '%{http_code} ' -X POST $B/demo/keys -d '{}'; done; echo


Endpoints
---------

  ORKS   GET  /.well-known/api-key-config    discovery document
         POST /orks/revoke                   { key, mode?, reason?, evidence_url?, reporter_contact? }
         POST /orks/introspect               { key }

  Demo   POST /demo/keys                     { self_revoke?: "immediate" }  ->  key, owner_token
         GET  /demo/resource                 a read on a "protected API"   (Authorization: Bearer <key>)
         POST /demo/resource                 a write on the same
         POST /demo/owner/cancel             { key, acknowledge_leak: true }  (Authorization: Bearer <owner_token>)
         POST /demo/owner/expedite           { key }                          (Authorization: Bearer <owner_token>)

Limits: 60 requests and 5 mints per minute per client; 300 mints per hour and a daily
storage budget across all clients (429 or 503 when reached); request bodies up to 4 KB.
Send "Accept: application/json" to this URL for a machine-readable index.
`;
}
