#!/usr/bin/env bash
# Build Dunree from this checkout, start a throw-away -noauth instance in a temp dir
# (own conf/db/port; never your real config) and run smoke.py against it.
# Needs a python with playwright + chromium installed (see DEVELOPMENT.md); set PY to override.
# Extra arguments are passed to smoke.py (e.g. --out DIR).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-18765}"
tmp="$(mktemp -d)"
pid=""
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
ln -s "$root/src/web" "$tmp/web"
# fake zrok program for the Tunnels (zrok) flow: never a real zrok account
mkdir -p "$tmp/fakebin"
cat >"$tmp/fakebin/zrok" <<'EOF'
#!/bin/sh
case "$1" in
  version) echo "v1.1.11";;
  share) echo "access your share at: https://abc123.share.zrok.io"; sleep 300;;
  *) echo "ok $1";;
esac
EOF
chmod +x "$tmp/fakebin/zrok"
start_dunree() {
  (cd "$tmp" && exec ./dunree -noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -dev -allow_external_tools -default_inbound_port "$((PORT+1))" -port ":$PORT" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
  pid=$!
  for _ in $(seq 60); do curl -fs "http://127.0.0.1:$PORT/" >/dev/null && break; sleep 0.5; done
}
# The instance must look like an EXISTING install: on a completely empty folder the first start applies the enterprise baseline by itself
# (mod/baseline), which would change what the older scenarios see and leave nothing for baseline_smoke.py to apply. One file in conf/ is enough.
# The fresh-start behaviour has its own check: baseline_fresh_check.py.
mkdir -p "$tmp/conf"
echo "seeded by run.sh: marks this throw-away instance as an existing installation" >"$tmp/conf/existing-install.txt"
# First start: creates the database and runs the config upgrades (they would rewrite a seeded config).
start_dunree
kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
# A rule from an older version whose host name is hostile markup. The API refuses such a name now, but configs written by
# older versions can still hold one, and the admin UI must show it as plain text (consistency_smoke.py).
mkdir -p "$tmp/conf/proxy"
cat >"$tmp/conf/proxy/\"><img src=x onerror=window.__xss=1>.smoke-xss.example.com.config" <<'EOF2'
{"ProxyType":1,"RootOrMatchingDomain":"\"><img src=x onerror=window.__xss=1>.smoke-xss.example.com","MatchingDomainAlias":[],"ActiveOrigins":[{"OriginIpOrDomain":"127.0.0.1:9","Weight":1}],"InactiveOrigins":[],"AccessFilterUUID":"default"}
EOF2
start_dunree
# Two more throw-away instances for the app install scenario (pwa_smoke.py): one WITH authentication and the embedded files (not -dev), one with -webui_tls auto.
extra_pids=""
for spec in "auth:$((PORT+10)):" "tls:$((PORT+20)):-noauth -noauth_unsafe_ok -plugin_isolate_new_installs=false -webui_tls auto"; do
  name="${spec%%:*}"; rest="${spec#*:}"; port="${rest%%:*}"; flags="${rest#*:}"
  mkdir -p "$tmp/$name/conf"; echo "seeded by run.sh" >"$tmp/$name/conf/existing-install.txt"
  # shellcheck disable=SC2086
  (cd "$tmp/$name" && exec "$tmp/dunree" $flags -default_inbound_port "$((port+1))" -port ":$port" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
  extra_pids="$extra_pids $!"
done
# wait for the instances to be gone before the folder is removed: a database written at shutdown made rm fail and the run exit 1
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null || true; for p in $extra_pids; do kill "$p" 2>/dev/null || true; done; wait $pid $extra_pids 2>/dev/null || true; rm -rf "$tmp"' EXIT
for _ in $(seq 60); do curl -fs "http://127.0.0.1:$((PORT+10))/login.html" >/dev/null && curl -fsk "https://127.0.0.1:$((PORT+20))/" >/dev/null && break; sleep 0.5; done
"$PY" "$here/smoke.py" --pwa-auth-url "http://127.0.0.1:$((PORT+10))" --pwa-tls-url "https://127.0.0.1:$((PORT+20))" --zrok-fake "$tmp/fakebin/zrok" --url "http://127.0.0.1:$PORT" "$@"
