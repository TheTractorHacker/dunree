#!/usr/bin/env bash
# App install / service worker / offline scenario. Builds Dunree and starts THREE throw-away instances in temp dirs:
#   1. -noauth -dev                (port PORT)      the checks that work on any instance (the worker is switched on by the test)
#   2. authentication, embedded files, no -dev (PORT+10)   registers by default; log out empties the cache; /sw.js public
#   3. -noauth -webui_tls auto     (PORT+20, https)  the "certificate your phone does not trust" message
# then runs smoke.py --pwa-only. Env: PY (python with playwright), PORT (default 18860), OUT (screenshot directory).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-18860}"
tmp="$(mktemp -d)"
pids=""
trap 'for p in $pids; do kill "$p" 2>/dev/null || true; done; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
start() { # dir port args...
  local d="$1" port="$2"; shift 2
  mkdir -p "$d/conf" && echo "seeded by pwa_run.sh" >"$d/conf/existing-install.txt"
  (cd "$d" && exec "$tmp/dunree" -default_inbound_port "$((port+1))" -port ":$port" -conf ./conf -dbpath ./sys.db "$@" >>dunree.log 2>&1) &
  pids="$pids $!"
}
mkdir -p "$tmp/dev" && ln -s "$root/src/web" "$tmp/dev/web"
start "$tmp/dev" "$PORT" -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev
start "$tmp/auth" "$((PORT+10))"
start "$tmp/tls" "$((PORT+20))" -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -webui_tls auto
for _ in $(seq 80); do curl -fs "http://127.0.0.1:$PORT/" >/dev/null && curl -fs "http://127.0.0.1:$((PORT+10))/login.html" >/dev/null && curl -fsk "https://127.0.0.1:$((PORT+20))/" >/dev/null && break; sleep 0.5; done
"$PY" "$here/smoke.py" --url "http://127.0.0.1:$PORT" --pwa-only --pwa-auth-url "http://127.0.0.1:$((PORT+10))" --pwa-tls-url "https://127.0.0.1:$((PORT+20))" ${OUT:+--out "$OUT"} "$@"
