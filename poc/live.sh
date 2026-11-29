#!/usr/bin/env bash
# Expose the PoC issuer from a GitHub-hosted runner over HTTPS for a bounded time.
#
# Opens a Cloudflare quick tunnel (no account, random *.trycloudflare.com hostname),
# starts the issuer with that hostname as its ORKS issuer, checks discovery through the
# public URL, then holds the job open for HOLD_MINUTES (0-60). With HOLD_MINUTES=0 it is
# a smoke test of the public path only.
set -euo pipefail

CLOUDFLARED_VERSION=2026.11.1
CLOUDFLARED_SHA256=97bb3b02d23a5980fc9c15a1a270e692da1923f103f920d5b16d4931d5ab55e7
PORT=${PORT:-8080}
SUMMARY=${GITHUB_STEP_SUMMARY:-/dev/stdout}

minutes=${HOLD_MINUTES:-0}
[[ $minutes =~ ^[0-9]{1,3}$ ]] || minutes=0
(( minutes > 60 )) && minutes=60
delay=${QUARANTINE_SECONDS:-120}
[[ $delay =~ ^[0-9]{1,6}$ ]] || delay=120

cd "$(dirname "$0")"
work=$(mktemp -d)
cleanup() { kill "${server_pid:-}" "${tunnel_pid:-}" 2>/dev/null || true; }
trap cleanup EXIT

curl -fsSL --retry 3 -o "$work/cloudflared" \
  "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-amd64"
echo "${CLOUDFLARED_SHA256}  $work/cloudflared" | sha256sum -c -
chmod +x "$work/cloudflared"

"$work/cloudflared" tunnel --no-autoupdate --url "http://127.0.0.1:${PORT}" >"$work/tunnel.log" 2>&1 &
tunnel_pid=$!
url=
for _ in $(seq 1 45); do
  url=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$work/tunnel.log" | grep -v '//api\.' | head -n1 || true)
  [[ -n $url ]] && break
  sleep 1
done
if [[ -z $url ]]; then
  echo "::error::no tunnel URL after 45s"; tail -n 20 "$work/tunnel.log"; exit 1
fi
host=${url#https://}

PORT=$PORT ORKS_ISSUER=$host ORKS_BASE_URL=$url ORKS_TRUST_PROXY=1 \
  ORKS_QUARANTINE_DELAY_SECONDS=$delay python3 server.py &
server_pid=$!

ok=
for _ in $(seq 1 30); do
  if doc=$(curl -fsS --max-time 10 "$url/.well-known/api-key-config" 2>/dev/null) &&
     [[ $(python3 -c 'import json,sys; print(json.load(sys.stdin)["issuer"])' <<<"$doc") == "$host" ]]; then
    ok=1; break
  fi
  sleep 2
done
if [[ -z $ok ]]; then
  echo "::error::discovery not reachable through $url"; tail -n 20 "$work/tunnel.log"; exit 1
fi

until=$(date -u -d "+${minutes} minutes" '+%H:%M UTC')
{
  echo "### Public endpoint"
  echo
  if (( minutes > 0 )); then
    echo "Live at **$url** until about **$until** ($minutes min), then it is gone along with every key it issued."
  else
    echo "Smoke test only: discovery was served over TLS at \`$url\` and the endpoint was torn down."
    echo "Run this workflow manually (**Run workflow**) to keep it up for up to 60 minutes."
  fi
  echo
  echo '```sh'
  echo "B=$url"
  echo 'curl -s $B/.well-known/api-key-config'
  echo 'KEY=$(curl -s -X POST $B/demo/keys -d "{}" | jq -r .key); echo $KEY'
  echo 'curl -s $B/demo/resource -H "Authorization: Bearer $KEY"'
  echo 'curl -s -X POST $B/orks/revoke -d "{\"key\":\"$KEY\",\"reason\":\"found_in_public_repository\"}"'
  echo 'curl -s -X POST $B/orks/introspect -d "{\"key\":\"$KEY\"}"'
  echo 'curl -s -X POST $B/demo/resource -H "Authorization: Bearer $KEY"   # 403 while quarantined'
  echo '```'
  echo
  echo "Quarantine delay on this instance: ${delay}s. Owner token for \`/demo/owner/*\` is in the job log."
} >>"$SUMMARY"
echo "::notice title=ORKS PoC::${url} (up for ${minutes} min)"

end=$(( $(date +%s) + minutes * 60 ))
while (( $(date +%s) < end )); do
  kill -0 "$server_pid" 2>/dev/null || { echo "::error::issuer exited early"; exit 1; }
  kill -0 "$tunnel_pid" 2>/dev/null || { echo "::error::tunnel exited early"; tail -n 20 "$work/tunnel.log"; exit 1; }
  sleep 15
done
