#!/usr/bin/env bash
# Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.
#
# Tests of tools/install/install-crowdsec.sh. Nothing real is touched: apt-get, dnf, systemctl, cscli, crowdsec and hostname are
# stand-ins in a temporary PATH folder that record what they were asked to do, the "Local API" is a throw-away listener on
# 127.0.0.1, the data folders of a purge are temporary folders. No network is used.
# Usage: tools/install/test_crowdsec_install.sh [-v] [name-filter]      Exit status 0 = all passed.
set -u

HERE="$(cd "$(dirname "$0")" && pwd -P)"
SCRIPT="$HERE/install-crowdsec.sh"
VERBOSE=0; FILTER=""
for a in "$@"; do case "$a" in -v) VERBOSE=1 ;; *) FILTER="$a" ;; esac; done

BASE="$(mktemp -d "${TMPDIR:-/tmp}/cstest.XXXXXX")"
chmod 700 "$BASE"
LISTENER=""
cleanup() { [ -n "$LISTENER" ] && kill "$LISTENER" 2>/dev/null; rm -rf "$BASE"; }
trap cleanup EXIT

# a listener the script can find ("the Local API")
PORT="$(python3 - <<'PY'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PY
)"
python3 -c "
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', $PORT)); s.listen(16)
while True:
    c, _ = s.accept(); c.close()
" &
LISTENER=$!
sleep 0.3

PASS=0; FAILED=0; CUR=""; CUR_OK=1
T=""; BIN=""; LOG=""; OUT=""; RC=0; STATE=""

new_world() {   # fresh PATH folder with stand-ins; $1 = installed|missing
  T="$BASE/$CUR"; rm -rf "$T"; mkdir -p "$T/bin" "$T/state" "$T/etc-crowdsec" "$T/var-crowdsec" "$T/conf"
  BIN="$T/bin"; LOG="$T/calls.log"; STATE="$T/state"; : >"$LOG"
  # the PATH holds ONLY these tools and the stand-ins, so a CrowdSec installed on the machine that runs the test is never seen
  for tool in bash env sed tr cut head tail grep sort paste awk id uname mkdir mv chmod chown stat rm cp sleep cat dirname setsid; do
    p="$(command -v "$tool" 2>/dev/null)"; [ -n "$p" ] && ln -sf "$p" "$BIN/$tool"
  done
  echo "ID=debian" >"$T/os-release"
  echo keep >"$T/etc-crowdsec/config.yaml"; echo db >"$T/var-crowdsec/crowdsec.db"
  stand_in apt-get 'echo "apt-get $*" >>"$LOG"
case "$1" in
  install) [ -e "$STATE/apt-fails" ] && { echo "E: Unable to locate package crowdsec" >&2; exit 100; }
           [ -e "$STATE/apt-noop" ] || { cp "$BIN/.crowdsec.real" "$BIN/crowdsec"; cp "$BIN/.cscli.real" "$BIN/cscli"; } ;;
  remove|purge) rm -f "$BIN/crowdsec" "$BIN/cscli" ;;
esac
exit 0'
  stand_in dnf 'echo "dnf $*" >>"$LOG"
case "$1" in
  install) cp "$BIN/.crowdsec.real" "$BIN/crowdsec"; cp "$BIN/.cscli.real" "$BIN/cscli" ;;
  remove) rm -f "$BIN/crowdsec" "$BIN/cscli" ;;
esac
exit 0'
  stand_in systemctl 'echo "systemctl $*" >>"$LOG"; exit 0'
  stand_in hostname 'echo "Proxy-1.lan"'
  stand_in .crowdsec.real 'exit 0'
  stand_in .cscli.real 'echo "cscli $*" >>"$LOG"
case "$1 $2" in
  "config show") echo "127.0.0.1:'"$PORT"'" ;;
  "bouncers list") if [ -e "$STATE/bouncers" ]; then printf "[%s]" "$(sed "s/.*/{\"name\":\"&\"}/" "$STATE/bouncers" | paste -sd, -)"; else echo null; fi ;;
  "bouncers add") echo "$3" >>"$STATE/bouncers"; echo "${FAKE_KEY:-KEY0123456789abcdefABCDEF+/=}" ;;
  "bouncers delete") [ -e "$STATE/bouncers" ] && grep -vx "$3" "$STATE/bouncers" >"$STATE/b2"; mv -f "$STATE/b2" "$STATE/bouncers" 2>/dev/null; true ;;
esac
exit 0'
  if [ "$1" = installed ]; then cp "$BIN/.crowdsec.real" "$BIN/crowdsec"; cp "$BIN/.cscli.real" "$BIN/cscli"; fi
}

stand_in() {   # $1 name, $2 body
  { echo '#!/usr/bin/env bash'; echo "LOG='$LOG'; BIN='$BIN'; STATE='$STATE'; PORT='$PORT'"; echo "$2"; } >"$BIN/$1"
  chmod +x "$BIN/$1"
}

# run the script with the stand-ins first on the PATH, as "root", without a terminal
go() {
  OUT="$(cd "$T" && PATH="$BIN" OS_RELEASE_FILE="$T/os-release" INSTALL_CROWDSEC_ASSUME_ROOT="${ROOT:-1}" INSTALL_CROWDSEC_WAIT=4 \
        INSTALL_CROWDSEC_DATA_DIRS="$T/etc-crowdsec $T/var-crowdsec" setsid -w bash "$SCRIPT" "$@" </dev/null 2>&1)"; RC=$?
  [ "$VERBOSE" = 1 ] && { echo "---- $CUR: $* (rc=$RC)"; echo "$OUT"; }
  return 0
}

want()     { local msg="$1"; shift; if ! "$@"; then echo "  FAIL: $msg"; echo "$OUT" | sed 's/^/    | /'; CUR_OK=0; fi; }
want_rc()  { want "exit status $1, got $RC" test "$RC" = "$1"; }
want_out() { want "output matches /$1/" grep -Eq "$1" <<<"$OUT"; }
no_out()   { want "output does not match /$1/" bash -c '! grep -Eq "$0" <<<"$1"' "$1" "$OUT"; }
called()   { want "ran: $1" grep -Fqx "$1" "$LOG"; }
not_called() { want "did not run: $1" bash -c '! grep -Fq -- "$0" "$1"' "$1" "$LOG"; }

run_test() {
  CUR="$1"; CUR_OK=1
  [ -n "$FILTER" ] && [[ "$CUR" != *"$FILTER"* ]] && return
  "$CUR"
  if [ "$CUR_OK" = 1 ]; then PASS=$((PASS + 1)); echo "ok    $CUR"; else FAILED=$((FAILED + 1)); echo "FAIL  $CUR"; fi
}

# ---------------------------------------------------------------- tests
t_usage_errors() {
  new_world missing
  go --mode nuke;                 want_rc 2
  go --purge;                     want_rc 2
  go --name "a b";                want_rc 2
  go --lapi-url ftp://x;          want_rc 2
  go --conf relative/path;        want_rc 2
  go --bogus;                     want_rc 2
  want "nothing ran" test ! -s "$LOG"
}

t_help() { new_world missing; go --help; want_rc 0; want_out "Usage: sudo install-crowdsec.sh"; }

t_refuses_without_root() {
  new_world missing
  ROOT=0 go --mode log
  want_rc 1; want_out "must run as root"; want "nothing ran" test ! -s "$LOG"
}

t_dry_run_changes_nothing() {
  new_world missing
  go --dry-run --conf "$T/conf" --mode enforce
  want_rc 0; want_out "PLAN  apt-get install -y crowdsec"; want_out "PLAN  write .*provision.json"
  want "nothing ran" test ! -s "$LOG"; want "nothing written" test ! -e "$T/conf/crowdsec"
}

t_install_without_conf_creates_no_key() {
  new_world missing
  go --yes
  want_rc 0
  called "apt-get install -y crowdsec"; called "systemctl enable --now crowdsec"
  want_out "no key was created"; not_called "bouncers add"
  want "apt-get update ran first" grep -Fqx "apt-get update" "$LOG"
}

t_install_with_conf_writes_the_handoff() {
  new_world missing
  go --yes --conf "$T/conf" --mode enforce
  want_rc 0; called "cscli bouncers add dunree-proxy-1-lan -o raw"
  f="$T/conf/crowdsec/provision.json"
  want "hand-off file exists" test -f "$f"
  want "file mode 600" test "$(stat -c %a "$f")" = 600
  want "folder mode 700" test "$(stat -c %a "$T/conf/crowdsec")" = 700
  want "content" grep -Fq '"mode":"enforce"' "$f"
  want "address" grep -Fq "\"lapiUrl\":\"http://127.0.0.1:$PORT\"" "$f"
  want "key stored" grep -Fq '"key":"KEY0123456789abcdefABCDEF+/="' "$f"
  no_out "KEY0123456789"   # the key is never printed
}

t_already_installed_replaces_our_bouncer_only() {
  new_world installed
  printf 'dunree-proxy-1-lan\nfirewall-bouncer\n' >"$STATE/bouncers"
  go --yes --conf "$T/conf"
  want_rc 0; not_called "apt-get"
  called "cscli bouncers delete dunree-proxy-1-lan"; not_called "bouncers delete firewall-bouncer"
  want "other bouncer untouched" grep -qx firewall-bouncer "$STATE/bouncers"
  want_out "already installed"
}

t_no_install_flag() {
  new_world missing
  go --yes --no-install
  want_rc 1; want_out "FAIL  CrowdSec is not installed and --no-install"; not_called "apt-get"
}

t_install_failure_says_what_to_do() {
  new_world missing; touch "$STATE/apt-fails"
  go --yes
  want_rc 1; want_out "FAIL  installing CrowdSec failed"; want_out "package source"; not_called "bouncers add"
}

t_package_manager_ok_but_nothing_installed() {
  new_world missing; touch "$STATE/apt-noop"
  go --yes
  want_rc 1; want_out "still not found"
}

t_unknown_distro() {
  new_world missing; echo "ID=arch" >"$T/os-release"
  go --yes
  want_rc 1; want_out "package manager is not one this script knows"; want "nothing ran" test ! -s "$LOG"
}

t_dnf_family() {
  new_world missing; printf 'ID=rocky\nID_LIKE="rhel centos fedora"\n' >"$T/os-release"
  go --yes
  want_rc 0; called "dnf install -y crowdsec"
}

t_odd_key_is_refused() {
  new_world installed
  FAKE_KEY='bad"key;rm' go --yes --conf "$T/conf"
  want_rc 1; want_out "format this script does not know"; want "no file" test ! -e "$T/conf/crowdsec/provision.json"
}

t_confirmation_is_needed_without_yes() {
  new_world missing
  go --mode log
  want_rc 1; want_out "not confirmed"; not_called "apt-get install"
}

t_uninstall_keeps_data_by_default() {
  new_world installed
  printf 'dunree-proxy-1-lan\n' >"$STATE/bouncers"
  go --uninstall --yes --conf "$T/conf"
  want_rc 0
  called "cscli bouncers delete dunree-proxy-1-lan"; called "systemctl disable --now crowdsec"; called "apt-get remove -y crowdsec"
  not_called "apt-get purge"
  want "config kept" test -f "$T/etc-crowdsec/config.yaml"; want "database kept" test -f "$T/var-crowdsec/crowdsec.db"
  want_out "kept CrowdSec's settings and data"; want_out "Dunree is not changed"
}

t_uninstall_purge_deletes_data() {
  new_world installed
  go --uninstall --purge --yes
  want_rc 0; called "apt-get purge -y crowdsec"
  want "config gone" test ! -e "$T/etc-crowdsec"; want "database gone" test ! -e "$T/var-crowdsec"
}

t_uninstall_purge_on_dnf_removes_the_folders_itself() {
  new_world installed; echo "ID=fedora" >"$T/os-release"
  go --uninstall --purge --yes
  want_rc 0; called "dnf remove -y crowdsec"; want "config gone" test ! -e "$T/etc-crowdsec"
}

t_uninstall_asks_first() {
  new_world installed
  go --uninstall
  want_rc 1; want_out "no terminal to ask on"; not_called "apt-get"; want "data untouched" test -f "$T/etc-crowdsec/config.yaml"
}

t_uninstall_dry_run() {
  new_world installed
  go --uninstall --purge --dry-run
  want_rc 0; want_out "PLAN  apt-get purge -y crowdsec"; want "data untouched" test -f "$T/etc-crowdsec/config.yaml"
  not_called "apt-get"; not_called "systemctl"; not_called "bouncers delete"   # only the read-only list may run
  no_out "OK    removed"
}

t_uninstall_when_not_installed() {
  new_world missing
  go --uninstall --yes
  want_rc 1; want_out "not installed"
}

TESTS="$(declare -F | awk '{ print $3 }' | grep '^t_')"
for t in $TESTS; do run_test "$t"; done
echo ""
echo "passed: $PASS, failed: $FAILED"
[ "$FAILED" -eq 0 ] && [ "$PASS" -gt 0 ]
