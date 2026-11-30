# Floating IP (keepalived) for two Dunree nodes

Goal: two Dunree nodes keep their own static addresses, and a third unused address in the same subnet, the **floating IP**
(VIP), moves between them. Your firewall's port forward always points at the VIP, so nothing changes during a failover.
Node A normally holds the VIP. If Node A, or Dunree on Node A, stops answering, Node B takes it over.

All addresses below are placeholders from the documentation ranges: `192.0.2.x` for your LAN, `203.0.113.x` for the public
side. Replace them with your own on the Cluster / HA page. Nothing in this guide needs your real addresses.

Dunree **applies nothing** on its own. It validates your settings, **generates** the keepalived configuration and the commands,
and **reads** status. It never edits keepalived, your UniFi controller or the network settings of the host. You copy the
generated text to each node and run it yourself.

## The short way: follow the page

The Floating IP section of the Cluster / HA page leads you through it, top to bottom. You type one address (your other server),
pick the floating IP, and run one script on each server. You never type a password, a number or a command.

1. Click **Set up a floating IP**. "Before you start" shows what Dunree found by itself.
2. **Step 1**: click the server that should normally answer. It becomes the main server, the other one the backup.
3. **Step 2**: pick the floating IP (the page suggests addresses nothing answered on), tick that it is outside your router's
   DHCP range, and click **Save and make scripts**.
4. **Step 3**: one card per server, for example "Run this on proxy2 (192.0.2.12)". Click **Copy script** and paste it into a
   terminal on that server. The password the servers use to recognise each other is already inside each script. Each card
   turns green by itself when its server is running.
5. **Step 4**: click **Start the test**, stop Dunree on the main server as the page says, and watch the backup take over.
6. **Step 5**: point your router's port forward at the floating IP.

The big "Next step" banner always says the one thing to do now. Everything with numbers (the generated `keepalived.conf`, the
single commands, timing, the settings for experts) is under "Show details". The rest of this guide explains the same steps by
hand.

## What you need

| Item | Example | Notes |
|---|---|---|
| Node A address | `192.0.2.11` | Existing static address. |
| Node B address | `192.0.2.12` | Existing static address. |
| Floating IP | `192.0.2.10` | Unused, same subnet as both nodes, **outside the DHCP range**, not assigned to any device. |
| Public address | `203.0.113.5` | Your port forward goes from here to the floating IP. |

## 1. Pick the floating IP

1. In your router (UniFi: Settings, Networks, your proxy network) note the DHCP range and the static addresses in use.
2. Choose an address in the same subnet that is outside the DHCP range and not used by any device.
3. Do **not** create a fixed-IP client reservation for it. The VIP moves between two MAC addresses, so a reservation bound to
   one MAC is wrong by design.

## 2. Enter the settings once

On the Cluster / HA page, in the Floating IP section, enter the floating IP, the prefix (for example `24`), and both servers
with their address. Then say **which server is the main one**: the one that normally answers on the floating IP. The other is
the backup. Dunree turns that choice into the VRRP priorities itself (main 150, backup 100, further servers 99, 98, ...), so you
do not type priority numbers. In the stored settings the choice is the `main` field (the main server's address); the numbers are
filled in when you save. If you set the numbers by hand instead (the old way, and still supported), leave `main` empty. Settings
saved by an older Dunree have no `main` field and keep working unchanged.

With a shared-secret cluster, enter the settings on the **primary**: they travel to the followers with the normal sync, and
each node finds itself in the member list by its own address. Without a cluster, enter the same settings on both nodes; the
page shows a short settings fingerprint so you can compare the two.

**The password.** Choose "Automatic" and Dunree makes the VRRP password for you, once, and keeps it. You never type it and you
never put it on a server yourself: it is already inside each server's installer script (step 4). Without a linked cluster the
server makes an 8 character random password (`generatePassword=1` on the settings call); with a linked cluster it makes the
random cluster VRRP password and sends it in the encrypted snapshot. Saving again never replaces it. "Type my own" stays
available under the advanced settings.

Defaults: off until you enable it; unicast between the two nodes; the main server takes the floating IP back 60 seconds after it
is healthy again (`preempt`); the health check runs every 2 seconds and fails over after 3 failures (about 6 seconds).

Spare address ideas: the page can suggest up to three unused addresses in your network (`POST /api/cluster/vip/suggest`). It
only looks (the ARP table, the default route and a few TCP ports inside your own /24, at most 12 addresses per call). No answer
does not prove an address is free, and Dunree cannot read your router's DHCP range: you confirm that yourself.

## 3. Run the checks

The pre-flight list checks that the VIP differs from the node addresses, that all addresses share one subnet, that this node is
a member and the interface is up, that the health probe answers, and (best effort) that nothing else already answers on the VIP.
A blocked check stops generation, never saving.

## 4. Run each server's script once, on that server

### Do I run it on both servers?

Yes, but only **once in total**: each server runs **its own** script **one time**. With two servers that is two pastes, and
then you are finished.

- It does not matter on which server's page you copy a script. Both pages show the same two cards, because the settings are
  the same for both servers. Step 3 on the second server's page is the same step, not a second round.
- A script only runs when you paste it into a terminal on its server. Copying it does not run it anywhere.
- When a server is set up, its card says "Already set up" with a green mark and only offers "Copy script again" as a small
  button. When both are set up, steps 1 to 3 fold into one green line ("Both servers are set up: ...") on both pages, and
  "Test it" is the one step left.
- Run a script again only after you change the settings on the page (another floating IP, another main server, a new
  password). The page then says which server still runs the older settings. Running it again without a change is safe: the
  script finds everything in place and changes nothing.
### The scripts can link the two servers for you

If the Dunree page of the main server uses HTTPS (`-webui_tls`), the two scripts also link the servers, so you do not set up the second server by hand:

1. On the **main server's** page, copy the main server's script and paste it on the main server. It becomes the main server.
2. On the same page, copy the backup server's script and paste it on the backup server. It follows the main server and shows everything read only.

The backup server's own proxy rules, redirects and access rules are replaced by the main server's. The page asks first ("Use the main server's settings?"), and a copy of what the backup server had is saved before the first sync. The Turn off script puts the backup server back on its own, and Settings > "Your old settings are saved" puts its old settings back. The backup script works once and for 15 minutes; copy it again after that. Details and the security design: [docs/cluster/autolink.md](../cluster/autolink.md).

- If the servers are not linked, the settings probably live on the server where you made the scripts (this server's page only
  knows that it ran a script and has no saved settings). The page then says "This server already ran its floating IP script.
  There is nothing to set up here." Do not start a second setup there. If keepalived is stopped on that server, the header turns
  yellow and gives the start command instead.


Each server has its own **installer script** (`GET /api/cluster/vip/script?member=self|<index>`, or `download=1` for a `.sh`
file when your console cannot paste). The script already holds that server's name, address, network card name, health check and
the VRRP password. You paste the whole block into a terminal **on that server** (as root, or as a user with sudo). Nothing else
is typed. The first lines of the script say which server it is for, for example:

```
# Dunree floating IP installer for proxy2 (192.0.2.12) - Backup server
```

The script, in this order, and it stops with one plain sentence at the first problem:

1. checks it runs as root;
2. checks it is on the right server (its address must be on this host) and that the network card name matches;
3. installs `keepalived` and `curl` only if missing (Debian, Ubuntu, RHEL, Rocky, Alma, Fedora);
4. runs the health check as the same user keepalived will use;
5. writes the config to a temporary file and tests it with `keepalived -t`; only then does it replace the real file, keeping
   a timestamped backup of your old one (the config is `root:root 0600`);
6. when needed, sets `ip_nonlocal_bind` and allows VRRP in ufw or firewalld (idempotent, with a backup of
   `ufw/before.rules`; other firewalls are named in the final message);
7. enables and (re)starts keepalived, writes `/etc/keepalived/dunree-installed` (no password in it) so the Dunree page can see
   the progress, and prints whether this server answers on the floating IP or is standing by.

Running it twice changes nothing the second time. It never prints the password and it never downloads anything except
packages from your own package manager.

The individual commands, the raw `keepalived.conf` and the verify commands stay available as "details" (the classic
`GET /api/cluster/vip/generate` endpoint is unchanged):

```
ip -br addr show dev ens18
systemctl status keepalived --no-pager
journalctl -u keepalived -n 50 --no-pager
```

If the page could not ask the other server for its network card name and health check, the script for it is made with guesses
(listed under `guessed`); the script checks them on that server and stops safely when they are wrong.

## 5. Point the firewall at the VIP

UniFi: Settings, Security (Firewall), Port Forwarding. Set the destination to the floating IP, for example public
`203.0.113.5:443` to `192.0.2.10:443`. It never changes during a failover.

### Do I add the floating IP as a trusted proxy?

No. Dunree sees the real visitor address either way: your router forwards to the floating IP and keeps the visitor's address,
and the floating IP is only an address on whichever server answers. If an app behind Dunree only accepts a forwarded-for
header from Dunree, trust **both servers' own addresses** (for example `192.0.2.11` and `192.0.2.12`), not the floating IP
(`192.0.2.50`). Dunree connects to the app from its own address, so after a failover the other server's address is the one the
app sees. The page shows this sentence under the port forward step. If the app also limits which address it accepts
connections from, only the address of the server that is answering matters.

## Turn off, remove, start over

All three are on the **Floating IP** section of the Cluster / HA page. Dunree only makes text; you paste it on the server.

* **Cancel setup** (before any server ran a script): forgets the saved settings. Nothing was installed, so nothing changes.
* **Turn off on this server** (More, or the yellow note when Dunree is not watching): a script. **Turn off** runs
  `systemctl stop keepalived` and `systemctl disable keepalived` and checks that the floating IP left this server; every file
  stays, and you can turn it on again with the normal script. If this server holds the address now, visitors move to the other
  server within seconds; if it is the only one running, the floating IP disappears. **Turn off and remove** does that and then
  removes only what Dunree's script wrote: `/etc/keepalived/keepalived.conf` (only when its first line says it was generated
  by Dunree), `/etc/keepalived/dunree-installed`, `/etc/sysctl.d/60-dunree-vip.conf` (only when it holds exactly the line
  Dunree wrote), the `# BEGIN dunree-vip` block in `/etc/ufw/before.rules` and `before6.rules` (a backup next to the file is
  kept) and the firewalld rule. It never uninstalls keepalived and leaves any other keepalived setup alone. Running it
  twice prints "Already removed". On a server that Dunree did not set up it removes nothing.
* **Start over** (More): deletes the floating IP settings (the addresses, the names and the shared password) and this
  server's own values. It changes no server: keepalived keeps running and the floating IP keeps working until you turn it off
  on each server, so turn it off first if you want it gone. On the primary, followers drop their copy at their next sync.
  A follower cannot do it (unless started with `-cluster_allow_local_edits`): use the primary.

## How failover is detected

keepalived runs a small check every 2 seconds: `curl` against `/.dunree/health` on the local node. It answers 200 only while the
proxy router runs, so a node whose Dunree stopped, hung or has no running proxy is treated as failed, not only a node whose VM
is down. A failed check puts the instance in the fault state, which releases the VIP at once. Use `-health_port=:8081` for the
most predictable probe: it answers 503 when the proxy is stopped and does not depend on TLS.

The old path `/.zoraxy/health` keeps working for existing scripts; generated files use `/.dunree/health`.

## Known limits

- The Dashboard's event list records what Dunree on that server saw while it ran: failovers of this server, the other servers'
  changes it could read, and sync results. A failover that happened while Dunree was stopped on this server is not in it.

- "Already set up" and the folded "Both servers are set up" line are what the servers report (keepalived running with the
  current settings, exactly one server holding the address). A server the page cannot see is never counted as set up, and never
  shown as a to-do either: its card says "Can't see ... from here" with only the quiet "Copy script again", and points to that
  server's own page. A lost status (Dunree stopped or restarting on this server) keeps the last summary folded and says so once;
  it never shows "Run this on". Reloading the page does not mean a script must run again.
- "This server already ran its floating IP script" (a server without saved settings) is read from the file the installer
  leaves (`/etc/keepalived/dunree-installed`). If keepalived was removed by hand and that file was left behind, the note still
  shows; delete the file to get the normal first-visit page back.
- Whether the steps are shown again ("Show the setup steps") is remembered only until the page is reloaded.

- **The VRRP password is public on the VLAN.** keepalived PASS authentication sends it unencrypted in every advert. With
  `auth=cluster` it is random and independent of the cluster secret, so capturing it reveals nothing about the secret.
  It is stored in `conf/ha/vip.json` and synced inside the encrypted snapshot. It is still not security: use a dedicated VLAN.
- The generated configuration was checked with `keepalived -t` only when a keepalived binary was present (the Go test
  `TestKeepalivedAcceptsGolden` skips otherwise; set `KEEPALIVED_BIN`).
- The health probe always asks `127.0.0.1`, also for an IPv6 floating IP. With "reject unknown server names" on and the
  proxy listener as the only probe target, the probe cannot work: start Dunree with `-health_port` (for example `:8081`).
  `-health_port` must be a port only or an IP address.
- The page says what it observes. It does not know your firewall rule, and only the Verify tab (stop Dunree on the active
  node) proves failover. A follower report older than three sync intervals is shown as "No recent report".
- The audit log records reading the generated file or the installer script (`cluster.vip.generate`), because both hold the
  VRRP password.
- The installer script supports apt and dnf systems with systemd. Alpine, Arch, OpenRC and others get a plain refusal; use the
  raw commands. It handles ufw and firewalld; nftables-only and other firewalls are only named in its last message.
- The script runs only when you paste it: Dunree never runs it. The tests run the real script against a stub `apt`, `systemctl`,
  `keepalived`, `ip`, `ufw` and a temporary directory tree, never on a real host; `shellcheck` runs when installed.
- Progress for the other server comes from its own health JSON (a `vip` block, only sent to this host's loopback and to
  member addresses, with no secret). That check is not authentication: addresses can be spoofed on a LAN. If the other server's
  health port cannot be reached, its state is "unknown" and its script is made with guesses.
- A follower older than the release with the `main` field refuses a snapshot that carries it (strict parser). Update followers
  first; saving a `main` for the first time asks for confirmation when followers report another version.
- The role shown in a server's script ("Main server" or "Backup server") is computed from the saved priorities plus that
  server's own node-local priority override; another server's override is not known to it.
- VRRP (protocol 112) and multicast reachability cannot be tested before install without raw sockets. Blocking is only
  detectable after install.

- **Tested with fakes and a rendered config, not on two real hosts behind a real UniFi NAT.** The automated tests cover the
  validator, golden keepalived.conf files (master and backup, IPv4 and IPv6, unicast and multicast), the status reader with fake
  interfaces and a temp root, the sync between a primary and a follower, and the admin API. Run the failover checklist in
  `DEVELOPMENT.md` on your own two nodes before you rely on it.
- Dunree generates text and reads status. It never runs `keepalived`, `systemctl`, `ip`, `sysctl` or `apt`, and never talks to UniFi.
- This release has the backend and the generated output. The Fleet scope for the floating IP and Fleet per-node variables
  are not implemented yet: with Fleet, enter the settings on each node (or use a shared-secret cluster).
- A snapshot that carries the floating IP settings (the `ha` root) is refused as a whole by a follower that does not know this
  feature. Update followers first. The root only joins the snapshot after the first save, and a first save on a primary asks you
  to confirm when followers report another version.
- Followers restart themselves after an applied sync. If a follower holds the VIP, a restart is a short interruption or a
  failover; keep the highest priority on the primary.
- Split-brain detection needs heartbeats (shared-secret cluster), so a standalone pair only has the fingerprint comparison.
- "VIP already in use" is a best-effort check (ARP table and a few TCP ports); it cannot prove an address is free. The ICMP
  echo check from the design is not implemented. VRRP itself (protocol 112) cannot be tested without raw sockets.
- VRRP `PASS` authentication sends the password in clear and uses only the first 8 characters. It prevents accidental
  cross-talk, it is not security: anyone on the VLAN can take the VIP. IPv6 (VRRP version 3) has no authentication. Pick a VRID
  that no other VRRP device on the VLAN uses.
- The health probe host is 127.0.0.1 (or the bound address of `-health_port`). A plain HTTP listener bound to one specific
  address is not detected; set a node-local health target in that case.
- IPv6 output is generated and unit-tested; it has had less real-world exercise than IPv4. One VIP per instance; dual stack
  (an IPv4 and an IPv6 VIP) is not supported yet.
- ACME HTTP-01 only works on the node holding the VIP. Use a single issuer or DNS-01 on every node.
- The UniFi client list may show the VIP under alternating MACs, or an "IP conflict", after a failover. That is expected. If
  traffic still goes to the old node, set a gratuitous ARP refresh (for example 60 seconds).
