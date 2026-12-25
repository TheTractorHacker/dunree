#!/usr/bin/env bash
# Two-step sign-in and HTTPS for the admin interface: builds Dunree and starts two throw-away instances in temp
# dirs, a NEW installation (HTTPS by default) and an EXISTING one (plain HTTP), then runs twofactor_smoke.py.
# Env: PY (python with playwright), PORT (default 18860, uses PORT..PORT+11), OUT (screenshot directory).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-18860}"
tmp="$(mktemp -d)"
pids=""
# shellcheck disable=SC2086
trap 'for p in $pids; do kill "$p" 2>/dev/null || true; done; wait $pids 2>/dev/null || true; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
mkdir -p "$tmp/new" "$tmp/old/conf"
ln -s "$root/src/web" "$tmp/new/web"; ln -s "$root/src/web" "$tmp/old/web"
echo "seeded by twofactor_run.sh: marks this throw-away instance as an existing installation" >"$tmp/old/conf/existing-install.txt"
start() { # dir port
  (cd "$tmp/$1" && exec ../dunree -dev -offline -mdns=false -default_inbound_enabled=false -plugin_isolate_new_installs=false -default_inbound_port "$(($2+1))" -port "127.0.0.1:$2" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
  pids="$pids $!"
}
start new "$PORT"
start old "$((PORT+10))"
for _ in $(seq 60); do curl -fsk "https://127.0.0.1:$PORT/login.html" >/dev/null 2>&1 && curl -fs "http://127.0.0.1:$((PORT+10))/login.html" >/dev/null 2>&1 && break; sleep 0.5; done
"$PY" "$here/twofactor_smoke.py" --new "127.0.0.1:$PORT" --old "127.0.0.1:$((PORT+10))" ${OUT:+--out "$OUT"} "$@"
