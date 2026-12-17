#!/usr/bin/env bash
# Non-destructive Clash/mihomo node sweeper to find Google-clean exits.
# Tests each candidate node with dual criteria:
#   1) Reachability to daily-cloudcode-pa.googleapis.com (HTTP status != 000)
#   2) Native HTTP 200 on aicode:fetchConfig via direct mixed-port (bypassing MITM)
# Automatically restores the original group selection on exit or interrupt.
#
# Usage:
#   CLASH_API=http://127.0.0.1:9090 \
#   MIXED_PORT=7890 \
#   TARGET_GROUP="Google-Overseas" \
#   FETCHCONFIG_REQ=/path/to/fetchconfig_req.json \
#   bash sweep_clash_nodes.sh
set -u

API="${CLASH_API:-http://127.0.0.1:9090}"
MIXED="${MIXED_PORT:-7890}"
GROUP="${TARGET_GROUP:-GLOBAL}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PROBE="${PROBE:-$HERE/probe_google_exit.py}"
REQ="${FETCHCONFIG_REQ:-}"
TOKEN_FILE="${TOKEN_FILE:-}"
SKIP_RE="${SKIP_NODE_RE:-DIRECT|REJECT|COMPATIBLE|PASS|自动|Auto|HK|香港|RU|俄罗斯}"

if [ -z "$REQ" ] && [ -z "$TOKEN_FILE" ]; then
  echo "Error: set FETCHCONFIG_REQ or TOKEN_FILE before running." >&2
  exit 2
fi

ENC_GROUP="$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$GROUP")"
ORIG_NODE="$(curl -s --noproxy "*" -m 6 "$API/proxies/$ENC_GROUP" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("now",""))' 2>/dev/null)"

restore_node() {
  if [ -n "${ORIG_NODE:-}" ]; then
    payload="$(python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1]}))' "$ORIG_NODE")"
    curl -s --noproxy "*" -m 6 -X PUT "$API/proxies/$ENC_GROUP" \
      -H "Content-Type: application/json" -d "$payload" >/dev/null 2>&1 || true
    echo "--- Restored [$GROUP] -> $ORIG_NODE ---" >&2
  fi
}
trap restore_node EXIT INT TERM

if [ -n "${NODES:-}" ]; then
  mapfile -t node_list <<<"$NODES"
else
  mapfile -t node_list < <(
    curl -s --noproxy "*" -m 8 "$API/proxies/$ENC_GROUP" | python3 -c '
import json, re, sys
d = json.load(sys.stdin)
skip = re.compile(sys.argv[1])
for n in d.get("all") or []:
    if not skip.search(n):
        print(n)
' "$SKIP_RE"
  )
fi

echo "node,cloudcode_http,fetchconfig_result"
for n in "${node_list[@]}"; do
  [ -z "$n" ] && continue
  payload="$(python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1]}))' "$n")"
  curl -s --noproxy "*" -m 6 -X PUT "$API/proxies/$ENC_GROUP" \
    -H "Content-Type: application/json" -d "$payload" >/dev/null 2>&1
  sleep 1.2

  conn="$(curl -s -o /dev/null -w '%{http_code}' -m 8 -x "http://127.0.0.1:$MIXED" https://daily-cloudcode-pa.googleapis.com/ 2>/dev/null || echo "000")"
  if [ "$conn" = "000" ]; then
    echo "$n,FAIL,-"
    continue
  fi

  if [ -n "$REQ" ]; then
    res="$(python3 "$PROBE" --proxy "127.0.0.1:$MIXED" --req "$REQ" 2>/dev/null | tail -1)"
  else
    res="$(python3 "$PROBE" --proxy "127.0.0.1:$MIXED" --token-file "$TOKEN_FILE" 2>/dev/null | tail -1)"
  fi
  echo "$n,$conn,$res"
done
