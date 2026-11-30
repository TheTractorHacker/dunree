package vip

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// The installer script (docs/cluster/vip-simple-setup.md section 8).
//
// Dunree only GENERATES this text. The user pastes it into a terminal on the
// server it is made for; Dunree never runs it. Values enter the script only
// through the variable block, each one checked against its own whitelist and
// written inside single quotes; the keepalived.conf travels in a quoted
// heredoc. The script itself is fixed text.

const (
	scriptDelimInner = "DUNREE_KEEPALIVED_CONF_END"
	scriptDelimOuter = "DUNREE_SETUP_END"
)

// Whitelists of the variable block. None of them admits a quote, backslash,
// dollar sign, backtick, newline or any control character. Spaces are
// admitted only where the label rule (reLabel) already admits them: inside
// single quotes and only ever used as "$VAR" or as a printf argument.
var (
	reScriptLabel = regexp.MustCompile(`^[A-Za-z0-9 ._-]{1,32}$`)
	reScriptV4    = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
	reScriptV6    = regexp.MustCompile(`^[0-9a-f:]{2,39}$`)
	reScriptIface = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	reScriptInt   = regexp.MustCompile(`^[0-9]{1,3}$`)
	reScriptProbe = regexp.MustCompile(`^https?://([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9a-f:]{2,39}\]):[0-9]{1,5}/\.dunree/health$`)
	reScriptFP    = regexp.MustCompile(`^[0-9a-f]{8}$`)
	reScriptRoot  = regexp.MustCompile(`^(/[A-Za-z0-9._+-]+)*$`)

	// The link block (autolink): all of them may be empty, none admits a quote, backslash, dollar sign or space outside the dirs list.
	reLinkMode = regexp.MustCompile(`^(none|primary|follower)$`)
	reLinkDirs = regexp.MustCompile(`^((/[A-Za-z0-9._+-]+)+( (/[A-Za-z0-9._+-]+)+){0,5})?$`)
	reLinkURL  = regexp.MustCompile(`^(https://([A-Za-z0-9.-]{1,253}|\[[0-9a-f:]{2,39}\])(:[0-9]{1,5})?)?$`)
	reLinkFP   = regexp.MustCompile(`^([0-9a-f]{64})?$`)
	reLinkCode = regexp.MustCompile(`^(DJ1-[0-9A-HJKMNP-TV-Z]{26})?$`)
)

// Link asks the script to link the servers through Dunree's private request
// folder (docs/cluster/autolink.md). Mode "primary" makes the server the main
// (Primary) server; "follower" makes it a Follower of the main server, with
// the single use join code. The code is the only secret in it and it is not
// the cluster secret.
type Link struct {
	Mode string
	Dirs []string // request folders to try, in order
	URL  string   // follower: https://main-server:port
	FP   string   // follower: SHA-256 of the main server's admin certificate
	Code string   // follower: the join code
}

// ScriptOpts are the optional parts of a script.
type ScriptOpts struct {
	// Link is called with the role of this script ("Main server" or "Backup
	// server"), the address of the server it is for and the address of the
	// main server. It returns nil for a script without a link.
	Link func(role, source, mainAddr string) *Link
}

// ScriptOutput is what Script returns. The page shows Script (one block to
// paste) and offers Inner as a download.
type ScriptOutput struct {
	Label       string   `json:"label"`
	Address     string   `json:"address"`
	Role        string   `json:"role"` // "Main server" or "Backup server"
	Script      string   `json:"script"`
	Inner       string   `json:"inner"` // the file for "can't paste": starts with #!/bin/sh
	Conf        string   `json:"keepalivedConf"`
	Commands    Commands `json:"commands"`
	Fingerprint string   `json:"fingerprint"`
	HealthURL   string   `json:"healthUrl"`
	// Interface is the network card the script was made for.
	Interface string `json:"interface"`
	// Guessed names the values Dunree had to guess because the other server
	// did not tell it (the script re-checks them on that server).
	Guessed  []string `json:"guessed,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Commands are the same texts as the classic output, for "Show details".
type Commands struct {
	Install  string `json:"install"`
	Verify   string `json:"verify"`
	Sysctl   string `json:"sysctl,omitempty"`
	Firewall string `json:"firewall,omitempty"`
}

// Script builds the installer for one member (member < 0 means this node).
// It is a pure function of its inputs and is built on Generate.
func Script(s *Shared, l *Local, env *Env, member int, pf *PeerFacts) (*ScriptOutput, error) {
	return script(s, l, env, member, pf, "", ScriptOpts{})
}

// ScriptWith is Script with options (the link).
func ScriptWith(s *Shared, l *Local, env *Env, member int, pf *PeerFacts, o ScriptOpts) (*ScriptOutput, error) {
	return script(s, l, env, member, pf, "", o)
}

// script is Script with the test-only root prefix. Root is "" in production
// and is not reachable from the API: it lets the tests run the real script
// against a temporary directory tree.
func script(s *Shared, l *Local, env *Env, member int, pf *PeerFacts, root string, o ScriptOpts) (*ScriptOutput, error) {
	out, d, err := generate(s, l, env, member, pf)
	if err != nil {
		return nil, err
	}
	main := true
	for _, m := range s.Members {
		if m.Address != d.Source && m.Priority > d.Priority {
			main = false
		}
	}
	role := "Backup server"
	if main {
		role = "Main server"
	}
	vipAddr := netip.MustParseAddr(s.VIP)
	lk := Link{Mode: "none"}
	if o.Link != nil {
		mainAddr, best := "", -1
		for _, m := range s.Members {
			if m.Priority > best {
				mainAddr, best = m.Address, m.Priority
			}
		}
		if got := o.Link(role, d.Source, mainAddr); got != nil {
			lk = *got
		}
	}
	vars := []scriptVar{
		{"D_ROOT", root, reScriptRoot},
		{"D_LABEL", d.Label, reScriptLabel},
		{"D_ROLE", role, regexp.MustCompile(`^(Main|Backup) server$`)},
		{"D_ADDR", d.Source, addrRe(d.V6)},
		{"D_IFACE", d.Iface, reScriptIface},
		{"D_VIP", vipAddr.String(), addrRe(d.V6)},
		{"D_PREFIX", strconv.Itoa(s.Prefix), reScriptInt},
		{"D_PEERS", strings.Join(d.Peers, " "), peersRe(d.V6)},
		{"D_MCAST", b01(d.Multicast), regexp.MustCompile(`^[01]$`)},
		{"D_PROBE", out.HealthURL, reScriptProbe},
		{"D_PROBE_K", probeK(out.HealthURL), regexp.MustCompile(`^(-k)?$`)},
		{"D_MAXTIME", strconv.Itoa(CurlMaxTime(s.Health.Timeout)), reScriptInt},
		{"D_WAIT", strconv.Itoa(3*s.AdvertInt + 3), reScriptInt},
		{"D_FP", d.Fingerprint, reScriptFP},
		{"D_FROM", fromText(d), regexp.MustCompile(`^[A-Za-z0-9 ._-]{1,32} \([0-9a-f:.]+\)$`)},
		{"D_NEED_SYSCTL", b01(out.Sysctl != ""), regexp.MustCompile(`^[01]$`)},
		{"D_V6", b01(d.V6), regexp.MustCompile(`^[01]$`)},
		{"D_VERSION", d.Version, regexp.MustCompile(`^[A-Za-z0-9.+_-]{1,40}$`)},
		{"D_LINK", lk.Mode, reLinkMode},
		{"D_LINK_DIRS", strings.Join(lk.Dirs, " "), reLinkDirs},
		{"D_LINK_URL", lk.URL, reLinkURL},
		{"D_LINK_FP", lk.FP, reLinkFP},
		{"D_LINK_CODE", lk.Code, reLinkCode},
	}
	block, err := renderVars(vars)
	if err != nil {
		return nil, err
	}
	inner := strings.Replace(scriptBody, "@@VARS@@", block, 1)
	// The config goes in last, so nothing in it can be taken for a marker.
	if strings.Contains(out.KeepalivedConf, "@@") {
		return nil, errors.New("render guard: marker in config")
	}
	inner = strings.Replace(inner, "@@CONF@@", out.KeepalivedConf, 1)
	if strings.Count(inner, "\n"+scriptDelimInner+"\n") != 1 {
		return nil, errors.New("render guard: heredoc delimiter in output")
	}
	if strings.Contains(inner, "\n"+scriptDelimOuter+"\n") || strings.HasPrefix(inner, scriptDelimOuter+"\n") {
		return nil, errors.New("render guard: heredoc delimiter in output")
	}
	title := fmt.Sprintf("%s (%s) - %s", d.Label, d.Source, role) // every part was whitelisted above
	// The command line starts with one space: bash then keeps nothing of this
	// paste in its history (HISTCONTROL=ignorespace, the Debian and Ubuntu
	// default), and the keepalived.conf in it holds the VRRP password.
	wrapped := "# Dunree floating IP installer for " + title + "\n" +
		"# Paste all of this into a terminal ON " + d.Label + ". It may ask for your login password for this server.\n" +
		" if [ \"$(id -u)\" = 0 ]; then sh -s\n" +
		"elif command -v sudo >/dev/null 2>&1; then sudo sh -s\n" +
		"else echo \"Dunree: please log in as root (type: su -) and paste this again.\"; cat >/dev/null\n" +
		"fi <<'" + scriptDelimOuter + "'\n" + inner + scriptDelimOuter + "\n"
	so := &ScriptOutput{
		Label: d.Label, Address: d.Source, Role: role,
		Script: wrapped, Inner: "#!/bin/sh\n" + inner, Conf: out.KeepalivedConf,
		Fingerprint: out.Fingerprint, HealthURL: out.HealthURL, Interface: d.Iface, Warnings: out.Warnings,
		Commands: Commands{Install: out.InstallCommands, Verify: out.VerifyCommands, Sysctl: out.Sysctl, Firewall: out.FirewallNote},
	}
	if member >= 0 {
		if (pf == nil || pf.Iface == "") && s.Members[member].InterfaceHint == "" {
			so.Guessed = append(so.Guessed, "interface")
		}
		if pf == nil || pf.ProbeBase == "" {
			so.Guessed = append(so.Guessed, "healthUrl")
		}
	}
	return so, nil
}

func b01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func probeK(u string) string {
	if strings.HasPrefix(u, "https://") {
		return "-k"
	}
	return ""
}

func fromText(d *tmplData) string { return d.Label + " (" + d.Source + ")" }

func addrRe(v6 bool) *regexp.Regexp {
	if v6 {
		return reScriptV6
	}
	return reScriptV4
}

func peersRe(v6 bool) *regexp.Regexp {
	if v6 {
		return regexp.MustCompile(`^[0-9a-f:]{2,39}( [0-9a-f:]{2,39})*$`)
	}
	return regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}( [0-9]{1,3}(\.[0-9]{1,3}){3})*$`)
}

type scriptVar struct {
	name, value string
	re          *regexp.Regexp
}

// renderVars checks every value against its whitelist right before it is
// written. A mismatch is an internal error, never a script.
func renderVars(vars []scriptVar) (string, error) {
	var b strings.Builder
	for _, v := range vars {
		if !v.re.MatchString(v.value) || strings.ContainsAny(v.value, "'\\$`\"\n\r\x00") {
			return "", fmt.Errorf("render guard: %s value %q", v.name, v.value)
		}
		b.WriteString(v.name + "='" + v.value + "'\n")
	}
	return b.String(), nil
}

// scriptBody is the fixed inner script. Everything runs inside one function
// that is called with stdin from /dev/null, so no command can swallow the
// rest of a script that is being read from a pipe or a heredoc.
const scriptBody = `set -eu
umask 077
LC_ALL=C
export LC_ALL

# ---- values generated by Dunree (checked one by one before they were written) ----
@@VARS@@# -------------------------------------------------------------------------------

if [ -z "$D_ROOT" ]; then PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"; export PATH; fi

dunree_main() {
CONF="$D_ROOT/etc/keepalived/keepalived.conf"
MARK="$D_ROOT/etc/keepalived/dunree-installed"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
CHANGED=0
HAD_CONF=0
WAS_ACTIVE=0
BACKUP=''
TMPD=''
NOTE='Your previous keepalived setup was not changed.'

say()  { printf 'Dunree: %s\n' "$1"; }
fail() {
  printf '\nDunree: PROBLEM: %s\n' "$1"
  if [ -n "${2:-}" ]; then printf 'Dunree: What to do: %s\n' "$2"; fi
  if [ -n "$NOTE" ]; then printf 'Dunree: %s\n' "$NOTE"; fi
  exit 1
}
hide() { sed 's/auth_pass.*/auth_pass (hidden)/'; }
addr_on() {
  if [ -n "${1:-}" ]; then ip -o addr show dev "$1" 2>/dev/null; else ip -o addr show 2>/dev/null; fi | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "$D_ADDR"
}

# 1. Root
[ "$(id -u)" -eq 0 ] || fail "This must run as root." "Paste it again. It uses sudo by itself, or log in as root with: su -"

# 2. Right server
if ! addr_on ""; then
  fail "This is not $D_LABEL ($D_ADDR)." "Open a terminal on $D_LABEL and paste it there. The script for each server is on its own card."
fi

# 3. Right network card
if ! ip -o link show dev "$D_IFACE" >/dev/null 2>&1 || ! addr_on "$D_IFACE"; then
  FOUND=$(ip -o addr show 2>/dev/null | awk -v a="$D_ADDR" '{split($4, x, "/"); if (x[1] == a) print $2}' | head -n 1 || true)
  if [ -n "$FOUND" ]; then
    printf 'Dunree: The network card of %s is called %s here.\n' "$D_LABEL" "$FOUND"
  fi
  fail "The network card of $D_LABEL is not called $D_IFACE." "Open the Dunree page on $D_LABEL and copy its script there, or set the network card name for $D_LABEL under Show details."
fi

# 3b. Never replace a keepalived setup that Dunree did not make
if [ -s "$CONF" ] && [ "${D_REPLACE:-0}" != 1 ] && ! head -n 1 "$CONF" | grep -q '^# Generated by Dunree'; then
  fail "This server already has its own keepalived setup, and Dunree did not make it. Dunree would replace it." "To replace it on purpose, move it away first with: mv $CONF $CONF.mine   Then paste this script again. (As root you can also run the downloaded file with D_REPLACE=1 in front of sh.)"
fi

# 4. Packages, only if missing
if ! command -v keepalived >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
  OSIDS=$(grep -E '^(ID|ID_LIKE)=' "$D_ROOT/etc/os-release" 2>/dev/null | tr -d '"' | cut -d= -f2 | tr '\n' ' ' || true)
  case " $OSIDS " in
    *" debian "*|*" ubuntu "*)
      say "Installing keepalived and curl (apt)..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq || fail "apt-get update failed." "Check this server's internet access and package sources, then paste the script again."
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq keepalived curl || fail "apt could not install keepalived and curl." "Install them yourself, then paste the script again."
      ;;
    *" rhel "*|*" fedora "*|*" centos "*|*" rocky "*|*" almalinux "*)
      say "Installing keepalived and curl (dnf)..."
      dnf install -y -q keepalived curl || fail "dnf could not install keepalived and curl." "Install them yourself, then paste the script again."
      ;;
    *)
      fail "This script supports Debian, Ubuntu, RHEL, Rocky, Alma and Fedora." "Install keepalived and curl yourself, then paste the script again."
      ;;
  esac
  command -v keepalived >/dev/null 2>&1 || fail "keepalived is still missing after the install." "Install it yourself, then paste the script again."
fi
if ! id keepalived_script >/dev/null 2>&1; then
  NOLOGIN=$(command -v nologin || echo /bin/false)
  useradd -r -M -s "$NOLOGIN" keepalived_script || fail "Could not create the keepalived_script user." "Create it with: useradd -r -M -s /usr/sbin/nologin keepalived_script"
fi

# 5. The health check, run the way keepalived will run it
# shellcheck disable=SC2086
if ! runuser -u keepalived_script -- /usr/bin/curl -fsS --max-time "$D_MAXTIME" $D_PROBE_K -o /dev/null "$D_PROBE" >/dev/null 2>&1; then
  fail "Dunree on $D_LABEL does not answer its health check at $D_PROBE." "Check that Dunree is running on $D_LABEL, then see Health check on the Dunree page."
fi

# 5b. The floating IP must not be an address that already belongs to something else
GATEWAYS=$( { ip -o route show default 2>/dev/null; ip -o -6 route show default 2>/dev/null; } | awk '{ for (i = 1; i < NF; i++) if ($i == "via") print $(i + 1) }' || true)
if printf '%s\n' "$GATEWAYS" | grep -Fxq "$D_VIP"; then
  fail "The floating IP $D_VIP is the address of your router (the default gateway)." "Pick a spare address for the floating IP in Dunree, save, and copy the script again."
fi
if ip -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "$D_VIP" && ! systemctl is-active --quiet keepalived; then
  fail "The floating IP $D_VIP is already set on this server, and keepalived is not running here." "Something else on this server uses that address. Pick a spare address in Dunree, save, and copy the script again."
fi

# 6. Write the config to a temporary file and test it
mkdir -p "$D_ROOT/etc/keepalived"
chmod 755 "$D_ROOT/etc/keepalived"
TMPD=$(mktemp -d "$D_ROOT/etc/keepalived/.dunree.XXXXXX")
trap 'rm -rf "$TMPD"' EXIT INT TERM
cat > "$TMPD/keepalived.conf" <<'DUNREE_KEEPALIVED_CONF_END'
@@CONF@@DUNREE_KEEPALIVED_CONF_END
chown root:root "$TMPD/keepalived.conf"
chmod 600 "$TMPD/keepalived.conf"
if ! keepalived -t -f "$TMPD/keepalived.conf" >"$TMPD/test.log" 2>&1; then
  hide < "$TMPD/test.log" | tail -n 15
  fail "keepalived did not accept the generated settings." "Copy the lines above into a Dunree issue."
fi

# 7. ip_nonlocal_bind, only when a Dunree listener binds the floating IP itself
if [ "$D_NEED_SYSCTL" = 1 ]; then
  SYSF="$D_ROOT/etc/sysctl.d/60-dunree-vip.conf"
  if [ "$D_V6" = 1 ]; then SYSL='net.ipv6.ip_nonlocal_bind = 1'; else SYSL='net.ipv4.ip_nonlocal_bind = 1'; fi
  printf '%s\n' "$SYSL" > "$TMPD/sysctl.new"
  if ! cmp -s "$TMPD/sysctl.new" "$SYSF" 2>/dev/null; then
    mkdir -p "$D_ROOT/etc/sysctl.d"
    cat "$TMPD/sysctl.new" > "$SYSF"
    chmod 644 "$SYSF"
    sysctl -p "$SYSF" >/dev/null 2>&1 || say "Could not apply $SYSF now. It applies after the next reboot."
  fi
fi

# 8. Host firewall, only if active (ufw or firewalld)
ufw_update() {
  UF="$1"
  [ -f "$UF" ] || return 0
  if ! awk -v peers="$D_PEERS" -v chain="$2" -v group="$3" -v mc="$D_MCAST" '
    BEGIN { skip = 0; done = 0; infilter = 0 }
    $0 == "# BEGIN dunree-vip" { skip = 1; next }
    $0 == "# END dunree-vip" { skip = 0; next }
    skip { next }
    /^\*/ { infilter = ($0 == "*filter") }
    $0 == "COMMIT" && infilter && !done {
      print "# BEGIN dunree-vip"
      if (mc == "1") { print "-A " chain " -p vrrp -d " group " -j ACCEPT" }
      else {
        n = split(peers, a, " ")
        for (i = 1; i <= n; i++) {
          if (a[i] ~ /^[0-9.]+$/ || a[i] ~ /^[0-9a-fA-F:]+$/) print "-A " chain " -p vrrp -s " a[i] " -j ACCEPT"
        }
      }
      print "# END dunree-vip"
      done = 1
    }
    { print }
    END { if (!done) exit 3 }
  ' "$UF" > "$TMPD/rules.new"; then
    say "Could not find the end of the filter rules in $UF, so the ufw rule was not added. Allow protocol 112 (VRRP) from $D_PEERS yourself."
    return 0
  fi
  if cmp -s "$TMPD/rules.new" "$UF"; then return 0; fi
  cp -p "$UF" "$UF.dunree-backup-$STAMP"
  cat "$TMPD/rules.new" > "$UF"
  if ! ufw reload >/dev/null 2>&1; then
    cat "$UF.dunree-backup-$STAMP" > "$UF"
    if ufw reload >/dev/null 2>&1; then
      fail "ufw did not accept the rule." "Your old ufw rules were put back and ufw was reloaded. Allow protocol 112 (VRRP) from $D_PEERS yourself."
    fi
    fail "ufw did not accept the rule, and it could not load your old rules again either." "Run this now on this server: ufw reload   Until you do, ufw may block traffic. Then allow protocol 112 (VRRP) from $D_PEERS yourself."
  fi
  say "Allowed VRRP in ufw."
}
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  if [ "$D_V6" = 1 ]; then
    ufw_update "$D_ROOT/etc/ufw/before6.rules" ufw6-before-input ff02::12
  else
    ufw_update "$D_ROOT/etc/ufw/before.rules" ufw-before-input 224.0.0.18
  fi
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  if ! firewall-cmd --permanent --query-rich-rule='rule protocol value="vrrp" accept' >/dev/null 2>&1; then
    firewall-cmd --permanent --add-rich-rule='rule protocol value="vrrp" accept' >/dev/null 2>&1 || fail "firewalld did not accept the rule." "Allow protocol 112 (VRRP) from $D_PEERS yourself."
    firewall-cmd --reload >/dev/null 2>&1 || say "firewalld could not reload. Run: firewall-cmd --reload"
    say "Allowed VRRP in firewalld."
  fi
else
  say "If you use another firewall on this server, allow protocol 112 (VRRP) from $D_PEERS."
fi

# 9. Install the config (atomic move; the old file is kept as a backup)
if systemctl is-active --quiet keepalived; then WAS_ACTIVE=1; fi
if [ -f "$CONF" ]; then HAD_CONF=1; fi
if [ "$HAD_CONF" = 1 ] && cmp -s "$TMPD/keepalived.conf" "$CONF"; then
  CHANGED=0
else
  if [ "$HAD_CONF" = 1 ]; then
    BACKUP="$CONF.dunree-backup-$STAMP"
    cp -p "$CONF" "$BACKUP"
    say "Saved your old keepalived.conf as $BACKUP."
  fi
  mv -f "$TMPD/keepalived.conf" "$CONF"
  CHANGED=1
  NOTE=''
fi

# 10. (Re)start, and only then enable at boot. A failed start puts the old setup back.
rollback() {
  [ "$CHANGED" = 1 ] || return 0
  if [ -n "$BACKUP" ] && [ -f "$BACKUP" ]; then
    cat "$BACKUP" > "$CONF"
    if [ "$WAS_ACTIVE" = 1 ]; then
      systemctl restart keepalived >/dev/null 2>&1 || true
      NOTE='Your previous keepalived setup was put back and restarted.'
    else
      NOTE='Your previous keepalived setup was put back.'
    fi
  else
    rm -f "$CONF"
    systemctl stop keepalived >/dev/null 2>&1 || true
    NOTE='The new keepalived setup was removed again, so nothing of it is left on this server. keepalived itself stays installed.'
  fi
}
if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet keepalived; then
  systemctl restart keepalived >/dev/null 2>&1 || true
fi
i=0
UP=0
while [ "$i" -lt 10 ]; do
  if systemctl is-active --quiet keepalived; then UP=1; break; fi
  sleep 1
  i=$((i + 1))
done
if [ "$UP" != 1 ]; then
  journalctl -u keepalived -n 15 --no-pager 2>/dev/null | hide || true
  rollback
  fail "keepalived did not start." "Copy the lines above into a Dunree issue."
fi
systemctl enable keepalived >/dev/null 2>&1 || say "Could not enable keepalived at boot. Run: systemctl enable keepalived"

# 10b. Link the two servers (only when this script was made with a link). keepalived already works at this point,
# so a problem here is a note, not a failure. The code is written to a private file and never printed.
LINKED=none
# A request folder is only used when it is a real folder (not a link), closed to everyone else (mode 700) and
# owned by root, by the user running this script or by the user Dunree runs as.
link_dir_ok() {
  [ -d "$1" ] && [ ! -L "$1" ] || return 1
  [ "$(stat -c %a "$1" 2>/dev/null)" = 700 ] || return 1
  LOWN=$(stat -c %u "$1" 2>/dev/null) || return 1
  if [ "$LOWN" = 0 ] || [ "$LOWN" = "$(stat -c %u /proc/$$ 2>/dev/null)" ]; then return 0; fi
  ps -eo uid=,comm= 2>/dev/null | awk -v u="$LOWN" '$1 == u && ($2 ~ /^(dunree|zoraxy)/) { f = 1 } END { exit !f }'
}
link_servers() {
  LDIR=''
  LDIRS=$(printf '%s' "$D_LINK_DIRS")
  # shellcheck disable=SC2086
  LSEEN=0
  for d in $LDIRS; do
    if [ -e "$D_ROOT$d" ] || [ -L "$D_ROOT$d" ]; then LSEEN=1; fi
    if link_dir_ok "$D_ROOT$d"; then LDIR="$D_ROOT$d"; break; fi
  done
  if [ -z "$LDIR" ] && [ "$LSEEN" = 1 ]; then
    say "NOTE: The floating IP works, but the two servers are not linked: Dunree's folder on this server is not private enough (it must be a real folder, mode 700, owned by root or by Dunree's user), so nothing was written there."
    say "What to do: run chmod 700 on that folder (the one under conf/.cluster/autolink), then paste this script again."
    return 0
  fi
  if [ -z "$LDIR" ]; then
    say "NOTE: The floating IP works, but the two servers are not linked: Dunree's folder was not found on this server."
    say "What to do: make sure Dunree is installed and running here, then paste this script again."
    return 0
  fi
  if [ "$D_LINK" = follower ]; then
    say "This server will now copy the main server's proxy rules, redirects and access rules and REPLACE its own. Its current settings are saved first."
  fi
  RID=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
  LTMP="$LDIR/.link.$RID"
  if [ "$D_LINK" = primary ]; then
    RQNAME=primary.request
    printf '{"v":1,"action":"primary","rid":"%s"}\n' "$RID" > "$LTMP"
  else
    RQNAME=join.request
    printf '{"v":1,"action":"join","rid":"%s","url":"%s","fp":"%s","code":"%s"}\n' "$RID" "$D_LINK_URL" "$D_LINK_FP" "$D_LINK_CODE" > "$LTMP"
  fi
  chmod 600 "$LTMP"
  chown "$(stat -c %u:%g "$LDIR" 2>/dev/null || echo 0:0)" "$LTMP" 2>/dev/null || true
  mv -f "$LTMP" "$LDIR/$RQNAME"
  i=0
  GOT=0
  while [ "$i" -lt 30 ]; do
    if grep -q "\"rid\":\"$RID\"" "$LDIR/result.json" 2>/dev/null; then GOT=1; break; fi
    sleep 1
    i=$((i + 1))
  done
  if [ "$GOT" != 1 ]; then
    say "NOTE: The floating IP works, but Dunree did not answer the link request within 30 seconds."
    say "What to do: check that Dunree is running on this server. It still picks the request up within 10 minutes. If not, paste this script again."
    return 0
  fi
  MSG=$(sed -n 's/.*"message":"\([^"]*\)".*/\1/p' "$LDIR/result.json" | head -n 1)
  if grep -q '"status":"ok"' "$LDIR/result.json" 2>/dev/null; then
    LINKED="$D_LINK"
    say "Linked: $MSG"
  else
    say "NOTE: The floating IP works, but the two servers are not linked. $MSG"
  fi
}
if [ "${D_LINK:-none}" != none ]; then link_servers; fi

# 11. Marker for the Dunree page (no password in it)
{
  printf 'fingerprint=%s\n' "$D_FP"
  printf 'member=%s\n' "$D_ADDR"
  printf 'generatedBy=%s\n' "$D_FROM"
  printf 'version=%s\n' "$D_VERSION"
  printf 'vip=%s\n' "$D_VIP"
  printf 'peers=%s\n' "$D_PEERS"
  printf 'linked=%s\n' "$LINKED"
  printf 'installedAt=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$TMPD/marker"
cat "$TMPD/marker" > "$MARK"
chmod 644 "$MARK"

# 12. Result
i=0
HOLDS=0
while [ "$i" -lt "$D_WAIT" ]; do
  if ip -o addr show dev "$D_IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "$D_VIP"; then HOLDS=1; break; fi
  sleep 1
  i=$((i + 1))
done
if [ "$HOLDS" = 1 ]; then
  say "OK: keepalived is running on $D_LABEL. $D_LABEL answers on the floating IP $D_VIP now."
else
  say "OK: keepalived is running on $D_LABEL. It is standing by; the other server answers on $D_VIP."
fi
say "Go back to the Dunree page. It shows this server's progress by itself."
}

dunree_main </dev/null
`
