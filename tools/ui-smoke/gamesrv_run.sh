#!/usr/bin/env bash
# Game servers scenario: builds Dunree, starts ONE throw-away -noauth instance in a temp dir and runs gamesrv_smoke.py, which starts a fake TCP
# echo server, a fake UDP echo server and a fake Minecraft status server on 127.0.0.1 (nothing leaves this machine).
# Env: PY (python with playwright), PORT (default 24981; pick one below 32768, PORT+1 .. PORT+8 must be free), OUT (screenshots).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-24981}"
tmp="$(mktemp -d)"
pid=""
trap 'rc=$?; [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; if [ "$rc" -ne 0 ] && [ -f "$tmp/dunree.log" ]; then keep="${OUT:-${TMPDIR:-/tmp}}/gamesrv-run-dunree.log"; cp "$tmp/dunree.log" "$keep" 2>/dev/null && echo "instance log kept: $keep" >&2; fi; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
ln -s "$root/src/web" "$tmp/web"
mkdir -p "$tmp/conf" && echo "seeded by gamesrv_run.sh" >"$tmp/conf/existing-install.txt"
(cd "$tmp" && exec ./dunree -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev -default_inbound_port "$((PORT+1))" -port ":$PORT" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
pid=$!
for _ in $(seq 60); do curl -fs "http://127.0.0.1:$PORT/" >/dev/null && break; sleep 0.5; done
"$PY" "$here/gamesrv_smoke.py" --url "http://127.0.0.1:$PORT" --base-port "$((PORT+2))" ${OUT:+--out "$OUT"} "$@"
