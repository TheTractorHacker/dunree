#!/usr/bin/env bash
# Copyright (c) 2026 Foley IT. Part of Dunree, licensed under AGPL-3.0. This file is new in Dunree.
#
# Install CrowdSec on this server and hand Dunree a ready made connection (or take CrowdSec off again).
# This is the by-hand twin of the button "Set up CrowdSec" in Security Center > CrowdSec: it ends in the
# same place (src/mod/crowdsec/provision.go). Use it when Dunree does not run as root (the button then
# cannot install software), or when you prefer a terminal. Documentation: docs/guides/crowdsec.md
#
# Install (default):
#   1. checks      root, Linux, the package manager (apt, dnf or yum)
#   2. install     the package `crowdsec` from the package sources THIS SERVER ALREADY HAS (no source is added,
#                  nothing is downloaded by this script); skipped when crowdsec and cscli are already there
#   3. start       systemctl enable --now crowdsec, then waits until the Local API answers
#   4. key         a bouncer called dunree-<host name> (an older one of that name is replaced)
#   5. hand-off    with --conf: writes <conf>/crowdsec/provision.json (mode 0600, owner of the folder). Dunree
#                  reads it at its next start, seals the key in its vault and deletes the file. Without --conf
#                  no key is created: press the button in Dunree instead.
# Remove (--uninstall):
#   deletes the bouncer of this host, stops the service and removes the package. CrowdSec's settings and
#   data (/etc/crowdsec, /var/lib/crowdsec) are KEPT unless --purge is given. Asks you to type
#   "remove crowdsec" first (or use --yes). Dunree itself is not changed: switch CrowdSec off in
#   Security Center > CrowdSec (or press "Switch off" there).
#
# Usage: sudo install-crowdsec.sh [options]
#   --mode log|enforce   what Dunree does with bad addresses (default log: only watch, block nobody)
#   --conf DIR           Dunree's conf folder, for the hand-off file (where sys.db lives, e.g. /home/sysadmin/conf)
#   --lapi-url URL       address of the Local API (default: asked from cscli, else http://127.0.0.1:8080)
#   --name NAME          bouncer name (default dunree-<host name>; letters, digits, . _ -)
#   --no-install         do not install anything; fail when CrowdSec is not there yet
#   --uninstall          remove CrowdSec from this server (see above)
#   --purge              with --uninstall: also delete /etc/crowdsec and /var/lib/crowdsec (cannot be undone)
#   --yes                do not ask for confirmation
#   --dry-run            show what would be done, change nothing (does not need root)
#   -h, --help           this text
#
# Every line of a step starts with OK, WARN, FAIL or PLAN. Exit status 0 = done, 1 = a step failed, 2 = bad usage.
# NOT verified against a real CrowdSec in this repository (tests use stand-ins, see test_crowdsec_install.sh):
# read the --dry-run output first. The output formats of cscli come from the CrowdSec documentation.
set -uo pipefail

MODE="log"; CONF=""; LAPI=""; BNAME=""; NOINSTALL=0; UNINSTALL=0; PURGE=0; YES=0; DRY=0
# test hooks (never needed in real use)
OS_RELEASE_FILE="${OS_RELEASE_FILE:-/etc/os-release}"
ASSUME_ROOT="${INSTALL_CROWDSEC_ASSUME_ROOT:-0}"
WAIT_SECONDS="${INSTALL_CROWDSEC_WAIT:-90}"
DATA_DIRS="${INSTALL_CROWDSEC_DATA_DIRS:-/etc/crowdsec /var/lib/crowdsec}"

ok()   { printf 'OK    %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*" >&2; }
plan() { printf 'PLAN  %s\n' "$*"; }
okd()  { [ "$DRY" = 1 ] || ok "$@"; }   # a result line after run(): a dry run has no result to report
die()  { fail "$*"; exit 1; }
usage() { sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --mode)      [ $# -ge 2 ] || { fail "--mode needs a value"; exit 2; }; MODE="$2"; shift ;;
    --conf)      [ $# -ge 2 ] || { fail "--conf needs a value"; exit 2; }; CONF="$2"; shift ;;
    --lapi-url)  [ $# -ge 2 ] || { fail "--lapi-url needs a value"; exit 2; }; LAPI="$2"; shift ;;
    --name)      [ $# -ge 2 ] || { fail "--name needs a value"; exit 2; }; BNAME="$2"; shift ;;
    --no-install) NOINSTALL=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --purge)     PURGE=1 ;;
    --yes|-y)    YES=1 ;;
    --dry-run)   DRY=1 ;;
    -h|--help)   usage; exit 0 ;;
    *) fail "unknown option: $1"; usage >&2; exit 2 ;;
  esac
  shift
done

case "$MODE" in log|enforce) ;; *) fail "--mode must be log or enforce"; exit 2 ;; esac
[ "$PURGE" = 0 ] || [ "$UNINSTALL" = 1 ] || { fail "--purge only goes with --uninstall"; exit 2; }
[ -n "$BNAME" ] || BNAME="dunree-$(hostname 2>/dev/null | tr 'A-Z' 'a-z' | tr -c 'a-z0-9\n' '-' | sed 's/--*/-/g; s/^-//; s/-$//' | cut -c1-40)"
case "$BNAME" in ""|*[!A-Za-z0-9._-]*) fail "the bouncer name may only contain letters, digits . _ -"; exit 2 ;; esac
if [ -n "$LAPI" ]; then
  case "$LAPI" in http://*|https://*) ;; *) fail "--lapi-url must start with http:// or https://"; exit 2 ;; esac
  case "$LAPI" in *[!A-Za-z0-9._:/\[\]-]*) fail "--lapi-url contains characters that are not allowed"; exit 2 ;; esac
fi
if [ -n "$CONF" ]; then
  case "$CONF" in /*) ;; *) fail "--conf must be a full path starting with /"; exit 2 ;; esac
  case "$CONF" in *[!A-Za-z0-9._/+@:-]*) fail "--conf contains characters that are not allowed"; exit 2 ;; esac
fi

# ---------------------------------------------------------------- checks
[ "$(uname -s 2>/dev/null)" = "Linux" ] || die "this script works on Linux only"
if [ "$DRY" = 0 ] && [ "$ASSUME_ROOT" != 1 ] && [ "$(id -u)" -ne 0 ]; then
  fail "this script must run as root (it installs and removes software). Run: sudo $0 $*"
  exit 1
fi
[ "$DRY" = 0 ] || printf 'DRY RUN: nothing will be changed.\n'

PM=""
if [ -r "$OS_RELEASE_FILE" ]; then
  os_id="$(. "$OS_RELEASE_FILE"; printf '%s' "${ID:-}")"; os_like="$(. "$OS_RELEASE_FILE"; printf '%s' "${ID_LIKE:-}")"
  case " $os_id $os_like " in
    *" debian "*|*" ubuntu "*) PM=apt ;;
    *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*|*" amzn "*)
      if command -v dnf >/dev/null 2>&1; then PM=dnf; elif command -v yum >/dev/null 2>&1; then PM=yum; fi ;;
  esac
fi

have_crowdsec() { command -v crowdsec >/dev/null 2>&1 && command -v cscli >/dev/null 2>&1; }

confirm() {   # $1 question; --yes and --dry-run never ask
  [ "$YES" = 1 ] && return 0
  [ "$DRY" = 1 ] && return 0
  local a; read -r -p "$1 [y/N] " a </dev/tty 2>/dev/null || return 1
  case "$a" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

run() {   # run a fixed command (argument list, no shell); in a dry run only show it
  if [ "$DRY" = 1 ]; then plan "$*"; return 0; fi
  "$@"
}

bouncer_names() { cscli bouncers list -o json 2>/dev/null | tr ',' '\n' | sed -n 's/.*"name" *: *"\([^"]*\)".*/\1/p'; }

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" = 1 ]; then
  have_crowdsec || [ "$DRY" = 1 ] || die "CrowdSec is not installed on this server"
  [ -n "$PM" ] || die "this server's package manager is not one this script knows (apt, dnf, yum): remove CrowdSec with your own tools"
  printf 'This will remove CrowdSec from this server%s.\n' "$( [ "$PURGE" = 1 ] && printf ' and DELETE its settings and data (%s)' "$DATA_DIRS" || printf ' (its settings and data stay)' )"
  printf 'Anything else that uses CrowdSec here (a firewall bouncer, another proxy) stops working.\n'
  if [ "$YES" = 0 ] && [ "$DRY" = 0 ]; then
    read -r -p 'Type "remove crowdsec" to continue: ' typed </dev/tty 2>/dev/null || { fail "no terminal to ask on; use --yes if you are sure"; exit 1; }
    typed="$(printf '%s' "$typed" | tr 'A-Z' 'a-z' | tr -s ' ' | sed 's/^ //; s/ $//')"
    [ "$typed" = "remove crowdsec" ] || { fail "not confirmed; nothing was changed"; exit 1; }
  fi
  if have_crowdsec && bouncer_names | grep -qx "$BNAME"; then
    run cscli bouncers delete "$BNAME" && okd "deleted the bouncer $BNAME" || warn "could not delete the bouncer $BNAME"
  else
    ok "no bouncer $BNAME to delete"
  fi
  run systemctl disable --now crowdsec && okd "stopped the service" || warn "could not stop the service (removing the package stops it anyway)"
  case "$PM:$PURGE" in
    apt:1) cmd=(apt-get purge -y crowdsec) ;;
    apt:0) cmd=(apt-get remove -y crowdsec) ;;
    dnf:*) cmd=(dnf remove -y crowdsec) ;;
    yum:*) cmd=(yum remove -y crowdsec) ;;
  esac
  if [ "$PM" = apt ]; then DEBIAN_FRONTEND=noninteractive run "${cmd[@]}" || die "removing the package failed"; else run "${cmd[@]}" || die "removing the package failed"; fi
  okd "removed the CrowdSec package"
  if [ "$PURGE" = 1 ] && [ "$PM" != apt ]; then
    for d in $DATA_DIRS; do run rm -rf -- "$d" && okd "deleted $d"; done
  elif [ "$PURGE" = 1 ]; then
    for d in $DATA_DIRS; do [ -e "$d" ] && { run rm -rf -- "$d" && okd "deleted $d"; }; done
  else
    ok "kept CrowdSec's settings and data ($DATA_DIRS)"
  fi
  [ -z "$CONF" ] || { run rm -f -- "$CONF/crowdsec/provision.json"; }
  warn "Dunree is not changed: open Security Center > CrowdSec and switch CrowdSec off (or press \"Switch off and remove Dunree's key\")."
  exit 0
fi

# ---------------------------------------------------------------- install
if have_crowdsec; then
  ok "CrowdSec is already installed on this server"
elif [ "$NOINSTALL" = 1 ]; then
  die "CrowdSec is not installed and --no-install was given"
else
  [ -n "$PM" ] || die "this server's package manager is not one this script knows (apt, dnf, yum): install CrowdSec yourself (see docs/guides/crowdsec.md) and run this script again"
  case "$PM" in
    apt) printf 'Commands:\n  apt-get update\n  apt-get install -y crowdsec\n' ;;
    *)   printf 'Commands:\n  %s install -y crowdsec\n' "$PM" ;;
  esac
  printf 'The package comes from the package sources this server already has; none is added.\n'
  confirm "Install CrowdSec now?" || { fail "not confirmed; nothing was changed"; exit 1; }
  if [ "$PM" = apt ]; then
    DEBIAN_FRONTEND=noninteractive run apt-get update || warn "apt-get update failed; trying the install anyway"
    DEBIAN_FRONTEND=noninteractive run apt-get install -y crowdsec || die "installing CrowdSec failed. If this server has no internet access, or its package sources do not include CrowdSec, add CrowdSec's package source (docs/guides/crowdsec.md) or install it by hand, then run this script again"
  else
    run "$PM" install -y crowdsec || die "installing CrowdSec failed (see docs/guides/crowdsec.md)"
  fi
  [ "$DRY" = 1 ] || have_crowdsec || die "the package manager finished, but CrowdSec is still not found"
  okd "installed CrowdSec with $PM"
fi

run systemctl enable --now crowdsec && okd "CrowdSec is enabled and started" || warn "systemctl could not start CrowdSec (it may run another way)"

# the Local API address
HOSTPORT="127.0.0.1:8080"
if [ "$DRY" = 0 ] && have_crowdsec; then
  lu="$(cscli config show --key Config.API.Server.ListenURI 2>/dev/null | head -n1 | tr -d '[:space:]')"
  case "$lu" in
    0.0.0.0:[0-9]*|:[0-9]*) HOSTPORT="127.0.0.1:${lu##*:}" ;;
    [0-9]*.[0-9]*.[0-9]*.[0-9]*:[0-9]*) HOSTPORT="$lu" ;;
  esac
fi
[ -n "$LAPI" ] || LAPI="http://$HOSTPORT"
if [ "$DRY" = 1 ]; then
  plan "wait up to ${WAIT_SECONDS}s until the Local API answers on $HOSTPORT"
else
  up=0; i=0
  while [ "$i" -lt "$WAIT_SECONDS" ]; do
    if (exec 3<>"/dev/tcp/${HOSTPORT%:*}/${HOSTPORT##*:}") 2>/dev/null; then up=1; break; fi
    i=$((i + 2)); sleep 2
  done
  [ "$up" = 1 ] || die "CrowdSec did not answer on $HOSTPORT within ${WAIT_SECONDS}s. Check: systemctl status crowdsec"
  ok "the Local API answers on $HOSTPORT"
fi

# no folder for the hand-off: CrowdSec is ready, the key is created later by the button in Dunree
if [ -z "$CONF" ]; then
  warn "no --conf given, so no key was created. Press \"Set up CrowdSec\" in Dunree (Security Center > CrowdSec) to connect it, or run this script again with --conf <Dunree conf folder>."
  exit 0
fi
# the key
if [ "$DRY" = 1 ]; then
  plan "cscli bouncers list -o json; replace a bouncer called $BNAME; cscli bouncers add $BNAME -o raw"
  KEY=""
else
  if bouncer_names | grep -qx "$BNAME"; then
    cscli bouncers delete "$BNAME" >/dev/null 2>&1 || die "a bouncer called $BNAME exists and could not be replaced"
    ok "replaced the earlier bouncer $BNAME"
  fi
  KEY="$(cscli bouncers add "$BNAME" -o raw 2>/dev/null | sed '/^[[:space:]]*$/d' | tail -n1 | tr -d '[:space:]')"
  [ -n "$KEY" ] || die "cscli did not print a key"
  case "$KEY" in *[!A-Za-z0-9+/=_.-]*) die "cscli printed a key in a format this script does not know" ;; esac
  ok "created the bouncer $BNAME"
fi

[ "$DRY" = 1 ] || [ -d "$CONF" ] || die "$CONF is not a folder"
if [ "$DRY" = 1 ]; then
  plan "write $CONF/crowdsec/provision.json (mode 0600, owner of $CONF) with lapiUrl $LAPI, mode $MODE and the key"
else
  umask 077
  mkdir -p -- "$CONF/crowdsec"
  tmp="$CONF/crowdsec/.provision.$$"
  printf '{"lapiUrl":"%s","key":"%s","mode":"%s"}\n' "$LAPI" "$KEY" "$MODE" >"$tmp"
  chmod 600 "$tmp"
  mv -f -- "$tmp" "$CONF/crowdsec/provision.json"
  chown --reference="$CONF" -- "$CONF/crowdsec" "$CONF/crowdsec/provision.json" 2>/dev/null || warn "could not give the hand-off file to the owner of $CONF"
  ok "wrote $CONF/crowdsec/provision.json"
fi
ok "Dunree reads it at its next start (for example: systemctl restart dunree) and connects in mode: $MODE"
warn "Dunree only applies it while CrowdSec was never configured in it. If it already was, use the button in Security Center > CrowdSec."
exit 0
