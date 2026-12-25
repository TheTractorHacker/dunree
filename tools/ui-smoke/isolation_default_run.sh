#!/usr/bin/env bash
# Isolated plugin pages are the default for a NEW installation: builds Dunree, starts a throw-away -noauth instance on an
# empty folder and checks through the admin API that the setting is on and the listener of the plugin pages answers on the
# next port; then restarts it (second start of the same install: still on) and
# starts a second instance that was marked as an existing installation (stays off). Env: PORT (default 18860).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$here/../.."
PORT="${PORT:-18860}"
tmp="$(mktemp -d)"; pid=""
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null || true; sleep 1; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
ln -s "$root/src/web" "$tmp/web"
fail=0
ok()   { echo "  ok   $*"; }
bad()  { echo "  FAIL $*"; fail=1; }
start() { # start DIR PORT
  (cd "$1" && exec ./dunree -webui_tls=off -noauth -noauth_unsafe_ok -dev -default_inbound_port "$(($2+5))" -port ":$2" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
  pid=$!
  for _ in $(seq 80); do curl -fs "http://127.0.0.1:$2/api/plugins/settings" >/dev/null 2>&1 && break; sleep 0.5; done
}
stop() { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=""; }
field() { curl -fs "http://127.0.0.1:$1/api/plugins/settings" | python3 -c "import sys,json; d=json.load(sys.stdin); print(json.dumps(eval(sys.argv[1])))" "$2"; }

mkdir -p "$tmp/new"; cp "$tmp/dunree" "$tmp/new/"; ln -s "$root/src/web" "$tmp/new/web"
start "$tmp/new" "$PORT"
[ "$(field "$PORT" "d['IsolatePluginUI']")" = "true" ] && ok "new install: isolated plugin pages are on" || bad "new install: setting is not on"
[ "$(field "$PORT" "d['UIIsolation']['Listening']")" = "true" ] && ok "the listener of the plugin pages is up" || bad "the listener is not up: $(field "$PORT" "d['UIIsolation']['Error']")"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$((PORT+1))/" || true)
[ "$code" != "000" ] && ok "next port answers ($code)" || bad "nothing listens on $((PORT+1))"
stop; start "$tmp/new" "$PORT"
[ "$(field "$PORT" "d['IsolatePluginUI']")" = "true" ] && ok "second start: still on" || bad "second start: lost"
stop

mkdir -p "$tmp/old/conf"; cp "$tmp/dunree" "$tmp/old/"; ln -s "$root/src/web" "$tmp/old/web"
echo "marks this throw-away instance as an existing installation" >"$tmp/old/conf/existing-install.txt"
start "$tmp/old" "$((PORT+20))"
[ "$(field "$((PORT+20))" "d['IsolatePluginUI']")" = "false" ] && ok "existing install: unchanged (off)" || bad "existing install was switched"
stop
[ "$fail" = 0 ] && echo "OK" || { echo "FAILED"; exit 1; }
