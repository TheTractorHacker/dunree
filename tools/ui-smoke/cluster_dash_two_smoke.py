#!/usr/bin/env python3
"""Cluster / HA Dashboard over two Dunree processes (Playwright + plain HTTP). Started by cluster_dash_run.sh: both run with -noauth and
hold the same cluster secret; this script makes one of them the primary and the other its follower.

Checks, on real servers (the fixtures of cluster_dash_smoke.py cover the states a host cannot be in):
  * the primary's Dashboard lists the follower after its first sync, counts it as up to date, says "joined the cluster" in the events;
  * the follower's Dashboard says its last sync in words and its event list says what the sync applied;
  * Sync now on the follower works from the Dashboard;
  * floating IP settings saved on the primary arrive at the follower with the next sync; the follower is told to start over on the primary;
  * Cancel setup on the primary (nothing runs anywhere) deletes the settings; the next sync removes them from the follower;
  * Start over (with the confirmation) deletes them again, and the follower drops its copy at its next sync;
  * both servers' Dashboards and Floating IP sections in light, dark and 390px, no horizontal overflow, no inner scroll area.
Exit code 0 = pass, 1 = failures. All addresses are placeholders (192.0.2.0/24)."""
import argparse
import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--primary", required=True)
ap.add_argument("--follower", required=True)
ap.add_argument("--follower-dir", required=True)
ap.add_argument("--out", default=os.path.expanduser("~/cluster-dash-shots"))
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
failures = []


def check(cond, what, detail=""):
    if cond:
        print("ok  ", what)
    else:
        failures.append(f"{what}: {detail}")
        print("FAIL", what, detail)


def api(base, path, data=None, retries=3):
    """admin API call; the CSRF token is fetched per call because the follower restarts after an apply"""
    for attempt in range(retries):
        try:
            jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
            html = opener.open(base + "/", timeout=10).read().decode()
            token = re.search(r'zoraxy.csrf.Token" content="([^"]+)"', html).group(1)
            body = urllib.parse.urlencode(data).encode() if data is not None else None
            req = urllib.request.Request(base + path, data=body, method="POST" if data is not None else "GET")
            req.add_header("X-CSRF-Token", token)
            try:
                with opener.open(req, timeout=100) as r:
                    code, txt = r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                code, txt = e.code, e.read().decode()
            try:
                return code, json.loads(txt)
            except ValueError:
                return code, txt
        except (urllib.error.URLError, ConnectionError, OSError):
            if attempt == retries - 1:
                raise
            time.sleep(2)


def wait_up(base, secs=40):
    for _ in range(secs * 2):
        try:
            urllib.request.urlopen(base + "/", timeout=2).read()
            return True
        except Exception:
            time.sleep(0.5)
    return False


def sync_follower():
    code, out = api(args.follower, "/api/cluster/syncNow", {"force": "false"})
    # an applied snapshot restarts the follower a few seconds later (exec): wait for it
    time.sleep(1)
    if not wait_up(args.follower):
        check(False, "the follower is back after the sync")
    time.sleep(4.5)
    wait_up(args.follower)
    return code, out


SHARED = {"enabled": True, "vip": "192.0.2.50", "prefix": 24, "vrid": 51, "advertInt": 1, "transport": "unicast", "auth": "cluster", "preempt": True, "preemptDelay": 60,
          "members": [{"label": "proxy1", "address": "192.0.2.11", "priority": 150, "interfaceHint": "ens18"}, {"label": "proxy2", "address": "192.0.2.12", "priority": 100, "interfaceHint": "ens18"}],
          "main": "192.0.2.11", "dhcpChecked": True, "health": {"interval": 2, "timeout": 3, "fall": 3, "rise": 2}, "notifyLog": False, "garpRefresh": 0}


def save_vip():
    return api(args.primary, "/api/cluster/vip/shared", {"config": json.dumps(SHARED), "ackOldFollowers": "true"})


# ---- roles ----
code, out = api(args.primary, "/api/cluster/config", {"role": "primary"})
check(code == 200 and out == "ok", "the primary role is accepted", str(out))
code, out = api(args.follower, "/api/cluster/config", {"role": "follower", "primaryUrl": args.primary, "syncInterval": "10"})
check(code == 200 and out == "ok", "the follower role is accepted", str(out))
code, out = sync_follower()
check(code == 200 and isinstance(out, dict) and not out.get("error"), "the first sync works", str(out))
# a second sync, so the primary has seen a heartbeat after the apply
code, out = api(args.follower, "/api/cluster/syncNow", {"force": "false"})
check(code == 200 and isinstance(out, dict) and not out.get("error"), "the second sync works", str(out))

# ---- the API answers ----
code, pd = api(args.primary, "/api/cluster/dashboard")
check(code == 200 and pd["role"] == "primary" and pd["sync"]["mode"] == "primary", "primary dashboard answer", str(pd)[:300])
check(pd["sync"]["followersTotal"] == 1 and pd["sync"]["followersUpToDate"] == 1, "the primary counts its follower as up to date", str(pd["sync"]))
check(len(pd["nodes"]) == 2 and pd["nodes"][0].get("self") and pd["nodes"][1]["role"] == "follower" and pd["nodes"][1]["health"] == "healthy", "the primary lists itself and the follower", str(pd["nodes"]))
check(any("joined the cluster" in e["text"] for e in pd["events"]), "the primary recorded that the follower joined", str(pd["events"]))
code, fd = api(args.follower, "/api/cluster/dashboard")
check(code == 200 and fd["sync"]["mode"] == "follower" and fd["sync"]["lastResult"] in ("applied", "unchanged") and fd["nodes"][1]["role"] == "primary", "follower dashboard answer", str(fd)[:300])
check(any(e["text"].startswith("Sync applied ") for e in fd["events"]), "the follower recorded what its sync applied", str(fd["events"]))
check(fd["verdict"]["level"] in ("ok", "off", "unknown"), "the follower's verdict is calm", str(fd["verdict"]))
code, ev = api(args.follower, "/api/cluster/events?limit=5")
check(code == 200 and isinstance(ev.get("events"), list) and ev["events"], "the event list answers", str(ev))
check(os.path.exists(os.path.join(args.follower_dir, "conf", ".cluster", "events.json")) and oct(os.stat(os.path.join(args.follower_dir, "conf", ".cluster", "events.json")).st_mode & 0o777) == "0o600",
      "the follower's event file is saved, 0600")

with sync_playwright() as p:
    b = p.chromium.launch()
    # one browser context per server: cookies are shared between ports of one host, and the CSRF cookie of one admin port would replace the other's
    pp = b.new_context(viewport={"width": 1280, "height": 900}).new_page()
    fp = b.new_context(viewport={"width": 1280, "height": 900}).new_page()
    for page, name in ((pp, "primary"), (fp, "follower")):
        page.on("pageerror", lambda e, n=name: check(False, f"{n}: no page error", str(e)))
        page.on("console", lambda m, n=name: print("  console", n, m.type, m.text[:200]) if m.type in ("error", "warning") else None)
        page.on("response", lambda r, n=name: print("  http", n, r.status, r.url[:120]) if r.status >= 400 or "syncNow" in r.url else None)

    def theme(page, dark):
        if page.evaluate("document.body.classList.contains('darkTheme')") != dark:
            page.evaluate("toggleTheme()")
            page.wait_for_timeout(300)

    def open_cluster(page, base, sec, vip_state=""):
        """vip_state: wait until the floating IP section shows this state (new = nothing saved, on = saved settings): a hash change does not reload the page"""
        if sec == "floating-ip":   # beta.19: the Floating IP has its own page (menu item under Advanced)
            page.goto(base + "/#floatingip", wait_until="networkidle")
            page.wait_for_selector("#floatingipPage", state="attached")
            page.wait_for_timeout(1200)
            page.evaluate("FloatIpPage.reload()")
        else:
            page.goto(base + "/#cluster/" + sec, wait_until="networkidle")
            page.wait_for_selector("#clusterPage", state="attached")
            page.wait_for_timeout(1200)
            page.evaluate("ClusterPage.reload('%s')" % sec)
        page.wait_for_timeout(900)
        if vip_state:
            page.wait_for_function("s => ['on', 'off'].includes(s) ? ['on', 'off'].includes(document.getElementById('vipCard').getAttribute('data-vip-state')) : document.getElementById('vipCard').getAttribute('data-vip-state') === s", arg=vip_state, timeout=10000)
            page.wait_for_timeout(500)

    def layout(page, label):
        ov = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        check(ov <= 2, f"{label}: no horizontal overflow", str(ov))
        nested = page.evaluate("""() => [...document.querySelectorAll('#clusterPage *')].filter(e => e.offsetParent !== null && /(auto|scroll)/.test(getComputedStyle(e).overflowY) && e.scrollHeight > e.clientHeight + 1).map(e => e.id || e.className)""")
        check(not nested, f"{label}: no inner scroll area", str(nested))

    def shots(page, name, sel="#clusterPage"):
        if "floating-ip" in name: sel = "#floatingipPage"
        for label, dark, w in (("light", False, 1280), ("dark", True, 1280), ("390", False, 390)):
            theme(page, dark)
            page.set_viewport_size({"width": w, "height": 900})
            page.wait_for_timeout(300)
            layout(page, f"{name}/{label}")
            page.locator(sel).screenshot(path=os.path.join(args.out, f"cluster-dash-two-{name}-{label}.png"))
        theme(page, False)
        page.set_viewport_size({"width": 1280, "height": 900})

    # ---- the primary's Dashboard ----
    open_cluster(pp, args.primary, "dashboard")
    pp.wait_for_selector("#cdVerdict", timeout=8000)
    # a developer machine that ran the installer itself has the marker: its floating IP is "set up elsewhere" and the verdict honestly cannot tell
    # with the marker the host's own floating IP is read without saved settings: calm ("ok") when it runs and stands by, "unknown" when it cannot be read
    check(pp.get_attribute("#cdVerdict", "data-level") in (("ok", "unknown") if os.path.exists("/etc/keepalived/dunree-installed") else ("ok",)), "primary page: the verdict", pp.inner_text("#cdVerdict"))
    srv = " | ".join(" ".join(t.split()) for t in pp.eval_on_selector_all("#clDash .cd-server", "els => els.map(e => e.innerText)"))
    check("This server" in srv and "Main server" in srv and "Backup server" in srv and "Working" in srv, "primary page: both servers as cards", srv)
    check("Last copy" in pp.inner_text("#cdSync") and "1 of 2" not in pp.inner_text("#cdSync") and "2 of 2" in pp.inner_text("#clDash .zb-strip"), "primary page: the sync tile counts the follower", pp.inner_text("#cdSync"))
    check("joined the cluster" in pp.inner_text("#cdEvents"), "primary page: the event list says the follower joined", pp.inner_text("#cdEvents"))
    shots(pp, "primary-dashboard")

    # ---- the follower's Dashboard, Sync now ----
    open_cluster(fp, args.follower, "dashboard")
    fp.wait_for_selector("#cdVerdict", timeout=8000)
    check("Last copy" in fp.inner_text("#cdSync") and "every" in fp.inner_text("#cdSync"), "follower page: the sync tile says what happened in words", fp.inner_text("#cdSync"))
    # the follower restarts itself after an apply, which invalidates the CSRF token this page was loaded with: load it again and retry
    for attempt in range(3):
        with fp.expect_response(lambda r: r.url.endswith("/api/cluster/syncNow"), timeout=30000) as resp:
            fp.click("#clHeadSync")
        if resp.value.status != 403:
            break
        open_cluster(fp, args.follower, "dashboard")
        fp.wait_for_selector("#clHeadSync", timeout=8000)
    fp.wait_for_selector(".zx-toast", timeout=20000)
    toast_text = " | ".join(fp.eval_on_selector_all(".zx-toast", "els => els.map(e => e.innerText.replace(/\\s+/g, ' ').trim())"))
    check(re.search(r"sync finished", toast_text, re.I) is not None, "follower page: Sync now works from the Dashboard", toast_text)
    shots(fp, "follower-dashboard")

    # ---- floating IP settings travel to the follower; the follower cannot start over ----
    code, out = save_vip()
    check(code == 200 and out == "ok", "floating IP settings saved on the primary", str(out))
    sync_follower()
    code, fc = api(args.follower, "/api/cluster/vip/config")
    check(code == 200 and fc["exists"] and fc["shared"]["vip"] == "192.0.2.50" and not fc["sharedEditable"], "the follower received the settings and cannot edit them", str(fc)[:200])
    code, out = api(args.follower, "/api/cluster/vip/reset", {"mode": "startover", "confirm": "1"})
    check(code == 403 and out.get("fix") and "primary" in out["fix"], "the follower refuses Start over and says where to do it", f"{code} {out}")
    open_cluster(fp, args.follower, "floating-ip", "on")
    fp.wait_for_selector("#vipFlowBar", state="visible", timeout=8000)
    fp.evaluate("document.getElementById('vipMore').open = true")
    check(fp.locator("#vipMoreList [data-vip-act=startover]").count() == 0, "the follower page has no Start over button")
    check("Start over on the primary server." in fp.inner_text("#vipFlowBar") or not fp.locator("#vipMore").is_visible(), "the follower page says where to start over", fp.inner_text("#vipFlowBar"))
    shots(fp, "follower-floating-ip")

    # ---- the primary: Cancel setup (nothing runs on any server) ----
    open_cluster(pp, args.primary, "floating-ip", "on")
    pp.wait_for_selector("#vipFlowBar", state="visible", timeout=8000)
    # this developer machine may have run a floating IP script itself (the installer's marker): then "nothing runs anywhere" is not true here,
    # and the page rightly offers Start over under More instead of Cancel setup
    marker = os.path.exists("/etc/keepalived/dunree-installed")
    if marker:
        print("  (this host has /etc/keepalived/dunree-installed: Start over is tested through the page instead of Cancel setup)")
        check(pp.locator("#vipFlowBtns [data-vip-act=cancelsetup]").count() == 0, "a host that ran the script is not offered Cancel setup")
        pp.evaluate("document.getElementById('vipMore').open = true")
        shots(pp, "primary-floating-ip")
        pp.evaluate("document.getElementById('vipMore').open = true")
        pp.click("#vipMoreList [data-vip-act=startover]")
        pp.wait_for_selector(".zx-dialog", timeout=4000)
        check("Your servers keep running" in pp.inner_text(".zx-dialog"), "the Start over question says that no server is changed", pp.inner_text(".zx-dialog"))
        pp.click(".zx-dialog [data-zx-extra]" if pp.locator(".zx-dialog [data-zx-extra]").count() else ".zx-dialog [data-zx-ok]")
    else:
        check(pp.locator("#vipFlowBtns [data-vip-act=cancelsetup]").is_visible(), "the primary page offers Cancel setup before any server ran its script", pp.inner_text("#vipFlowBar"))
        shots(pp, "primary-floating-ip")
        pp.click("#vipFlowBtns [data-vip-act=cancelsetup]")
        pp.wait_for_selector(".zx-dialog", timeout=4000)
        pp.click(".zx-dialog [data-zx-ok]")
    pp.wait_for_function("document.getElementById('vipCard').getAttribute('data-vip-state') === 'new'", timeout=8000)
    code, pc = api(args.primary, "/api/cluster/vip/config")
    check(code == 200 and not pc["exists"], "Cancel setup deleted the settings on the primary", str(pc)[:200])
    sync_follower()
    code, fc = api(args.follower, "/api/cluster/vip/config")
    check(code == 200 and not fc["exists"], "the follower dropped its copy with the next sync", str(fc)[:200])
    code, evs = api(args.primary, "/api/cluster/events?limit=20")
    check(any(e["text"] in ("Floating IP setup cancelled", "Floating IP settings deleted (started over)") for e in evs["events"]), "the primary recorded the cancel or start over", str(evs)[:300])

    # ---- Start over reaches the follower too ----
    code, out = save_vip()
    check(code == 200 and out == "ok", "settings saved again", str(out))
    sync_follower()
    code, fc = api(args.follower, "/api/cluster/vip/config")
    check(code == 200 and fc["exists"], "the follower has the settings again", str(fc)[:200])
    code, out = api(args.primary, "/api/cluster/vip/reset", {"mode": "startover"})
    check(code == 400 and out.get("fix"), "Start over without the confirmation is refused", f"{code} {out}")
    # the confirmation as the page shows it: More is only offered when Cancel is not (a server ran its script); the API is the same call
    pp.evaluate("vipStartOverForSmoke = null") if False else None
    code, out = api(args.primary, "/api/cluster/vip/reset", {"mode": "startover", "confirm": "1"})
    check(code == 200 and out.get("ok"), "Start over on the primary", f"{code} {out}")
    code, pc = api(args.primary, "/api/cluster/vip/config")
    check(code == 200 and not pc["exists"], "the primary has no settings after Start over", str(pc)[:200])
    code, fc = api(args.follower, "/api/cluster/vip/config")
    check(fc["exists"], "the follower still has them until its next sync (a start over is not instant)", str(fc)[:100])
    sync_follower()
    code, fc = api(args.follower, "/api/cluster/vip/config")
    check(code == 200 and not fc["exists"], "Start over on the primary cleared the follower after its next sync", str(fc)[:200])
    # other files of both servers are untouched
    check(os.path.exists(os.path.join(args.follower_dir, "conf", "existing-install.txt")), "the follower's other files are untouched")
    code, fd = api(args.follower, "/api/cluster/dashboard")
    check(fd["vip"]["state"] in ("not_set_up", "elsewhere"), "the follower's Dashboard shows no floating IP any more", str(fd["vip"]))
    open_cluster(fp, args.follower, "dashboard")
    fp.wait_for_selector("#cdVerdict", timeout=8000)
    fp.wait_for_function("document.querySelector('#cdVip') && /Not set up|one address for both servers|nobody holds it|Could not read it just now" + ("|Running on this server|Stands by|Service stopped|Not running" if os.path.exists("/etc/keepalived/dunree-installed") else "") + "/.test(document.querySelector('#cdVip').innerText)", timeout=10000)
    shots(fp, "follower-after-start-over")
    b.close()

print()
if failures:
    print(f"{len(failures)} FAILURE(S)")
    for f in failures:
        print("  -", f)
    sys.exit(1)
print("OK, screenshots in", args.out)
