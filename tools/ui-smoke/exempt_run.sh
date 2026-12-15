#!/usr/bin/env bash
# Never rate limit these visitors scenario: builds Dunree, starts ONE throw-away -noauth instance in a temp dir and runs smoke.py --exempt-only
# (exempt_smoke.py: refused visitors list, one click exemptions, exemption list, NetBird paths, secret header, NetBird preset, light and dark at 1366 and 390).
# Needs PORT, PORT+1 (proxy) and PORT+2 (a throw-away upstream) free. Env: PY (python with playwright), PORT (default 24986), OUT (screenshots).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-24986}"
tmp="$(mktemp -d)"
pid=""
trap 'rc=$?; [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; if [ "$rc" -ne 0 ] && [ -f "$tmp/dunree.log" ]; then keep="${OUT:-${TMPDIR:-/tmp}}/exempt-run-dunree.log"; cp "$tmp/dunree.log" "$keep" 2>/dev/null && echo "instance log kept: $keep" >&2; fi; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
ln -s "$root/src/web" "$tmp/web"
mkdir -p "$tmp/conf" && echo "seeded by exempt_run.sh" >"$tmp/conf/existing-install.txt"
(cd "$tmp" && exec ./dunree -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev -default_inbound_port "$((PORT+1))" -port ":$PORT" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
pid=$!
for _ in $(seq 60); do curl -fs "http://127.0.0.1:$PORT/" >/dev/null && break; sleep 0.5; done
"$PY" "$here/smoke.py" --url "http://127.0.0.1:$PORT" --exempt-only ${OUT:+--out "$OUT"} "$@"
