#!/usr/bin/env bash
# Web terminal scenario (webterm_smoke.py): builds Dunree, starts a throw-away instance WITH authentication in a temp dir
# and, as the server to connect to, a throw-away sshd of the current user on a loopback port with its own keys
# (never the system sshd or ~/.ssh). Needs /usr/sbin/sshd and ssh-keygen.
# Env: PY (python with playwright), PORT (default 18840; PORT+1 proxy, PORT+2 sshd), OUT (screenshot directory).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
PY="${PY:-python3}"
PORT="${PORT:-18840}"
tmp="$(mktemp -d)"
pid="" sshd=""
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null || true; [ -n "$sshd" ] && kill "$sshd" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$tmp"' EXIT
(cd "$root/src" && go build -o "$tmp/dunree" .)
ln -s "$root/src/web" "$tmp/web"
ssh-keygen -q -t ed25519 -N '' -f "$tmp/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$tmp/user_key"
cat >"$tmp/sshd_config" <<EOF2
ListenAddress 127.0.0.1
Port $((PORT+2))
HostKey $tmp/host_key
AuthorizedKeysFile $tmp/user_key.pub
PidFile $tmp/sshd.pid
StrictModes no
UsePAM no
PasswordAuthentication yes
EOF2
/usr/sbin/sshd -D -f "$tmp/sshd_config" -E "$tmp/sshd.log" &
sshd=$!
# -sshlb: the server to connect to is on this machine
(cd "$tmp" && exec ./dunree -dev -sshlb -webui_tls off -default_inbound_port "$((PORT+1))" -port "127.0.0.1:$PORT" -conf ./conf -dbpath ./sys.db >>dunree.log 2>&1) &
pid=$!
for _ in $(seq 60); do curl -fs "http://127.0.0.1:$PORT/login.html" >/dev/null && break; sleep 0.5; done
"$PY" "$here/webterm_smoke.py" --url "http://127.0.0.1:$PORT" --ssh-port "$((PORT+2))" --key "$tmp/user_key" ${OUT:+--out "$OUT"} "$@"
