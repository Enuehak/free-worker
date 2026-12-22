#!/bin/sh
# astra-fleet worker container entrypoint.
# Token sources (first match):
#   1) FLEET_WORKER_TOKEN env (persistent platform env var)
#   2) token file at FLEET_TOKEN_FILE (e.g. on a mounted volume)
#   3) one-time FLEET_ENROLL_CODE (enrolls on boot and stores the token file)
set -eu

TOKEN_FILE="${FLEET_TOKEN_FILE:-/tmp/astra-fleet/worker.token}"
TOKEN_DIR="$(dirname "$TOKEN_FILE")"
mkdir -p "$TOKEN_DIR"
chmod 700 "$TOKEN_DIR" 2>/dev/null || true

if [ -n "${FLEET_WORKER_TOKEN:-}" ] && [ ! -s "$TOKEN_FILE" ]; then
  (umask 077; printf '%s\n' "$FLEET_WORKER_TOKEN" > "$TOKEN_FILE")
fi

if [ ! -s "$TOKEN_FILE" ] && [ -n "${FLEET_ENROLL_CODE:-}" ]; then
  python3 worker_agent.py --enroll-only \
    --enroll-code "$FLEET_ENROLL_CODE" \
    --token-file "$TOKEN_FILE" \
    --slots "${SLOTS:-4}" \
    --caps "${CAPS:-light,crawl}" || true
fi

export FLEET_TOKEN_FILE="$TOKEN_FILE"
exec python3 serve.py
