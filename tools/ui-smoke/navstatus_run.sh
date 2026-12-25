#!/usr/bin/env bash
# Side menu smoke: builds Dunree, starts one throw-away -noauth instance and runs navstatus_smoke.py.
# Env: PY (python with playwright), PORT (default 18860), OUT (screenshots).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-18860}"
tmp="$(mktemp -d)"
pid=""
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
mkdir -p "$tmp/i"; ln -s "$root/src/web" "$tmp/i/web"
(cd "$tmp/i" && exec ../dunree -webui_tls=off -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev -default_inbound_port "$((PORT+1))" -port ":$PORT" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
pid=$!
for _ in $(seq 60); do curl -s -o /dev/null "http://127.0.0.1:$PORT/login.html" && break; sleep 0.5; done
"$PY" "$here/navstatus_smoke.py" --url "http://127.0.0.1:$PORT" ${OUT:+--out "$OUT"} "$@"
