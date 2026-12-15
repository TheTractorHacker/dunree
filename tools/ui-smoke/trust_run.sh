#!/usr/bin/env bash
# "Make this app installable" card: build Dunree, start a throw-away -noauth -webui_tls auto instance (https, local CA) in a
# temp dir and run trust_smoke.py (1366 and 390 wide, light and dark). PY must be a python with playwright + chromium.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-28786}"
tmp="$(mktemp -d)"
pid=""
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
(cd "$tmp" && exec ./dunree -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -webui_tls auto -default_inbound_port "$((PORT+1))" -port ":$PORT" -conf ./conf -dbpath ./sys.db >dunree.log 2>&1) &
pid=$!
for _ in $(seq 60); do curl -fsk "https://127.0.0.1:$PORT/" >/dev/null && break; sleep 0.5; done
"$PY" "$here/trust_smoke.py" --url "https://127.0.0.1:$PORT" ${OUT:+--out "$OUT"} "$@"
