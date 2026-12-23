#!/usr/bin/env bash
# Integration test: the Uptime Monitor history survives a restart.
# Builds Dunree, starts a throw-away -noauth instance (own conf/db, PORT default 24941), adds a site that points at a
# local upstream, waits for the monitor to record checks, stops the instance gracefully (SIGTERM), starts it again on
# the same database and checks the history is still there (same checks, same times). It also checks that the retention
# setting is saved, refused when invalid and kept across a restart. Prints "OK: ..." at the end.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PORT="${PORT:-24941}"
UP="$((PORT+2))"
tmp="$(mktemp -d)"
pid=""; upid=""
trap '[ -n "$pid" ] && { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; [ -n "$upid" ] && { kill "$upid" 2>/dev/null; wait "$upid" 2>/dev/null; } || true; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
ln -s "$root/src/web" "$tmp/web"
mkdir -p "$tmp/conf" "$tmp/up"
echo ok >"$tmp/up/index.html"
echo "seeded: an existing install" >"$tmp/conf/existing-install.txt"
(cd "$tmp/up" && exec python3 -m http.server "$UP" --bind 127.0.0.1 >/dev/null 2>&1) &
upid=$!

start() {
  (cd "$tmp" && exec ./dunree -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev -default_inbound_port "$((PORT+1))" -port ":$PORT" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
  pid=$!
  for _ in $(seq 60); do curl -fs "http://127.0.0.1:$PORT/" >/dev/null && return 0; sleep 0.5; done
  echo "FAIL: instance did not start"; tail -20 "$tmp/dunree.log"; exit 1
}
stop() { kill -TERM "$pid"; local p="$pid"; for _ in $(seq 40); do kill -0 "$p" 2>/dev/null || { wait "$p" 2>/dev/null || true; pid=""; return 0; }; sleep 0.5; done; echo "FAIL: no graceful stop"; exit 1; }
records() { curl -fs "http://127.0.0.1:$PORT/api/utm/list" | python3 -c '
import json,sys
d=json.load(sys.stdin)
out=[r["Timestamp"] for recs in d.values() for r in recs]
print(json.dumps(sorted(out)))'; }

start
# first start applies config upgrades; restart once so the rule is added on a settled instance
# state-changing requests need the CSRF token the page carries in its meta tag
TOKEN="$(curl -fs -c "$tmp/cj" -b "$tmp/cj" "http://127.0.0.1:$PORT/" | sed -n 's/.*zoraxy.csrf.Token" content="\([^"]*\)".*/\1/p' | head -1)"
[ -n "$TOKEN" ] || { echo "FAIL: no CSRF token on the index page"; exit 1; }
post() { curl -s -b "$tmp/cj" -c "$tmp/cj" -H "X-CSRF-Token: $TOKEN" -X POST "$@"; }
post "http://127.0.0.1:$PORT/api/proxy/add" \
  -d "type=host" -d "rootname=uptime-history.example.test" -d "ep=127.0.0.1:$UP" -d "tls=false" -d "tlsval=false" -d "bypassGlobalTLS=false" >"$tmp/add.json"; grep -q error "$tmp/add.json" && { echo "FAIL: add rule"; cat "$tmp/add.json"; exit 1; }
# the monitor starts in the background (the API answers 500 until it is up) and checks a new rule right away; run one more check so there are at least two records
for _ in $(seq 40); do n=$(records 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))' 2>/dev/null) || n=0; [ "$n" -ge 1 ] && break; sleep 0.5; done
post "http://127.0.0.1:$PORT/api/utm/healthyStatus" -d "status=" >/dev/null || true
sleep 3
before="$(records)"
n_before=$(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])))' "$before")
[ "$n_before" -ge 1 ] || { echo "FAIL: nothing recorded before the restart"; exit 1; }
echo "before restart: $n_before checks"
stop
start
sleep 1
after="$(records)"
python3 - "$before" "$after" <<'PY'
import json, sys
b, a = json.loads(sys.argv[1]), json.loads(sys.argv[2])
missing = [t for t in b if t not in a]
if missing:
    print("FAIL: history lost across the restart, missing timestamps:", missing, "after:", a); sys.exit(1)
print("after restart: %d checks, all %d earlier ones still there" % (len(a), len(b)))
PY
# the stored side is visible through the API too
curl -fs "http://127.0.0.1:$PORT/api/utm/retention" | python3 -c '
import json,sys
d=json.load(sys.stdin)
assert d["days"]==90 and d["stored"]["entries"]>0, d
print("retention", d["days"], "days; stored", d["stored"]["entries"], "entries,", d["stored"]["bytes"], "bytes")'
post "http://127.0.0.1:$PORT/api/utm/retention" -d "days=30" | grep -qv error
curl -fs "http://127.0.0.1:$PORT/api/utm/retention" | python3 -c 'import json,sys; assert json.load(sys.stdin)["days"]==30'
if post "http://127.0.0.1:$PORT/api/utm/retention" -d "days=0" | grep -q error; then echo "invalid retention refused"; else echo "FAIL: days=0 accepted"; exit 1; fi
stop
start
# the saved settings are loaded before the UI is served, so the very first answer must already be the saved value
curl -fs "http://127.0.0.1:$PORT/api/utm/retention" | python3 -c 'import json,sys; assert json.load(sys.stdin)["days"]==30, "retention not kept (first answer after the start)"'
stop
echo "OK: uptime history survives a restart"
