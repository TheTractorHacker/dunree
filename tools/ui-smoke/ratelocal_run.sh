#!/usr/bin/env bash
# "Own network skips the rate limits" scenario: builds Dunree, starts ONE throw-away -noauth instance (an EXISTING install) and runs ratelocal_smoke.py
# Needs PORT, PORT+1 (proxy) and PORT+2 (a throw-away upstream) free. Env: PY (python with playwright), PORT (default 24991), OUT (screenshots).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-24991}"
tmp="$(mktemp -d)"
pid=""
trap 'rc=$?; [ -n "$pid" ] && { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; if [ "$rc" -ne 0 ] && [ -f "$tmp/dunree.log" ]; then keep="${OUT:-${TMPDIR:-/tmp}}/ratelocal-run-dunree.log"; cp "$tmp/dunree.log" "$keep" 2>/dev/null && echo "instance log kept: $keep" >&2; fi; rm -rf "$tmp" 2>/dev/null || { sleep 1; rm -rf "$tmp" 2>/dev/null || true; }; exit $rc' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
ln -s "$root/src/web" "$tmp/web"
mkdir -p "$tmp/conf" && echo "seeded by ratelocal_run.sh" >"$tmp/conf/existing-install.txt"
(cd "$tmp" && exec ./dunree -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev -default_inbound_port "$((PORT+1))" -port ":$PORT" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
pid=$!
for _ in $(seq 60); do curl -fs "http://127.0.0.1:$PORT/" >/dev/null && break; sleep 0.5; done
"$PY" "$here/ratelocal_smoke.py" --url "http://127.0.0.1:$PORT" ${OUT:+--out "$OUT"} "$@"
