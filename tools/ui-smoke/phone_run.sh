#!/usr/bin/env bash
# Phone mode scenario: builds Dunree, starts ONE throw-away -noauth instance in a temp dir and runs smoke.py --phone-only
# (phone_smoke.py: Phone home, bottom bar, More sheet, cards, site editor as a sheet, safe areas, on emulated phones, light and dark).
# The scenario makes and removes its own sites. Env: PY (python with playwright), PORT (default 18850), OUT (screenshot directory).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-18850}"
tmp="$(mktemp -d)"
pid=""
# on a failure the instance log is kept (next to the screenshots, or in the temp folder) so a stopped server can be explained
trap 'rc=$?; [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; if [ "$rc" -ne 0 ] && [ -f "$tmp/dunree.log" ]; then keep="${OUT:-${TMPDIR:-/tmp}}/phone-run-dunree.log"; cp "$tmp/dunree.log" "$keep" 2>/dev/null && echo "instance log kept: $keep" >&2; fi; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
ln -s "$root/src/web" "$tmp/web"
mkdir -p "$tmp/conf" && echo "seeded by phone_run.sh" >"$tmp/conf/existing-install.txt"
(cd "$tmp" && exec ./dunree -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev -default_inbound_port "$((PORT+1))" -port ":$PORT" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
pid=$!
for _ in $(seq 60); do curl -fs "http://127.0.0.1:$PORT/" >/dev/null && break; sleep 0.5; done
"$PY" "$here/smoke.py" --url "http://127.0.0.1:$PORT" --phone-only ${OUT:+--out "$OUT"} "$@"
