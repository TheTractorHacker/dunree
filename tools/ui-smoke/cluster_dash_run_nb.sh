#!/usr/bin/env bash
# Cluster / HA Dashboard and floating IP flow with TWO Dunree processes on this host: builds Dunree, starts a primary and a follower
# (each -noauth in its own temp dir, same generated cluster secret) and runs cluster_dash_two_smoke.py: the Dashboard of both servers,
# the sync result and events, the floating IP settings travelling to the follower, Cancel setup on the primary, and Start over on the
# primary reaching the follower with its next sync. Two processes on one host are not two hosts: no VRRP, no host files are touched.
# Env: PY (python with playwright), PORT (default 21355, uses PORT..PORT+3), OUT (screenshot directory), BIN (prebuilt binary).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-21355}"
tmp="$(mktemp -d)"
trap 'for f in "$tmp"/*/pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; done; sleep 1; rm -rf "$tmp"' EXIT
if [ -n "${BIN:-}" ]; then cp "$BIN" "$tmp/dunree"; else (cd "$root/src" && go build -o "$tmp/dunree" .); fi
secret="$("$tmp/dunree" -cluster_gen_secret | tail -n 1)"
start() { # name admin-port inbound-port
  local dir="$tmp/$1"
  mkdir -p "$dir/conf"
  ln -s "$root/src/web" "$dir/web"
  echo "marks this throw-away instance as an existing installation" >"$dir/conf/existing-install.txt"
  printf '{"role":"standalone","secret":"%s"}\n' "$secret" >"$dir/conf/cluster.json"
  chmod 600 "$dir/conf/cluster.json"
  # something to sync: the follower applies it with its first sync (and restarts), which the event list then shows
  [ "$1" = primary ] && printf '[]\n' >"$dir/conf/trusted_proxies.json"
  # the follower restarts itself after a sync (exec, same pid), so the pid file stays valid
  (cd "$dir" && exec "$tmp/dunree" -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev -offline -default_inbound_port "$3" -port ":$2" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
  echo $! >"$dir/pid"
  for _ in $(seq 80); do curl -fs "http://127.0.0.1:$2/" >/dev/null && return 0; sleep 0.5; done
  echo "instance $1 did not start"; tail -n 30 "$dir/dunree.log"; return 1
}
start primary "$PORT" "$((PORT+2))"
start follower "$((PORT+1))" "$((PORT+3))"
"$PY" "$here/cluster_dash_two_smoke.py" --primary "http://127.0.0.1:$PORT" --follower "http://127.0.0.1:$((PORT+1))" \
  --follower-dir "$tmp/follower" ${OUT:+--out "$OUT"} "$@" || { rc=$?; tail -n 25 "$tmp/follower/dunree.log"; exit $rc; }
