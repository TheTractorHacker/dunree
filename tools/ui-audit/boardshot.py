#!/usr/bin/env python3
"""Fidelity harness: render every approved concept board and the matching real page, side by side, with a score.

For each entry of PAGES it
  1. renders the board (tools/ui-audit/boards/<Board>.dc.html, x-dc wrapper stripped, caption bar removed, Inter loaded from
     src/web/fonts) at its native size                          -> <out>/board/<name>.png
  2. opens the real page on a throw-away instance (same viewport, theme, sample data from seed.py with --domain .lan)
                                                                  -> <out>/app/<name>.png
  3. writes <out>/sbs/<name>.png (board left, app right) and a score: 100 * (1 - mean absolute grey difference / 255), plus
     the same for the top bar, the navigation column and the content area                    -> <out>/scores.json, scores.md

Looking at the sbs images is part of the job: the score only tells you where to look first.

Usage: boardshot.py --url http://127.0.0.1:28793 --out DIR [--only http,waf] [--boards-only]
Run with a python that has playwright, pillow and numpy (PY=$HOME/ui-test-tools/py.sh). Start the instance with
`-noauth -dev -port 127.0.0.1:PORT` and fill it with `seed.py --hosts app,files,git,grafana,nas,wiki,shop,blog,api,docs,media,admin --domain .lan`.
"""
import argparse
import json
import os
import re
import sys

import numpy as np
from PIL import Image, ImageDraw
from playwright.sync_api import sync_playwright

HERE = os.path.dirname(os.path.abspath(__file__))
BOARDS = os.path.join(HERE, "boards")
FONTS = os.path.normpath(os.path.join(HERE, "..", "..", "src", "web", "fonts", "inter.css"))

# name: (board file, app nav tag, theme, width, action)  action: None or a python snippet name in ACTIONS
PAGES = {
    "http": ("Main", "httprp", "light", 1366, None),
    "http-dark": ("HttpDark", "httprp", "dark", 1366, None),
    "http-phone": ("HttpPhone", "httprp", "dark", 390, None),
    "http-editor": ("HttpEditor", "httprp", "light", 1366, "edit-first-site"),
    "listeners": ("Listeners", "globalsettings", "light", 1366, "stage-listeners"),
    "listeners-dark": ("ListenersDark", "globalsettings", "dark", 1366, "stage-listeners"),
    "listeners-phone": ("ListenersPhone", "globalsettings", "dark", 390, "stage-listeners"),
    "waf": ("Waf", "waf", "light", 1366, None),
    "waf-dark": ("WafDark", "waf", "dark", 1366, None),
    "waf-phone": ("WafPhone", "waf", "dark", 390, None),
    "certs": ("Certs", "cert", "light", 1366, "mock-certs"),
    "certs-dark": ("CertsDark", "cert", "dark", 1366, "mock-certs"),
    "certs-phone": ("CertsPhone", "cert", "dark", 390, "mock-certs"),
    "visitors": ("Visitors", "visitors", "light", 1366, None),
    "visitors-dark": ("VisitorsDark", "visitors", "dark", 1366, None),
    "visitors-phone": ("VisitorsPhone", "visitors", "dark", 390, None),
    "lists": ("Lists", "redirectset", "light", 1366, None),
    # the four cards in the lower half of the Lists board (CARDS picks the card), and dark / phone of each page
    **{k + suffix: ("Lists" if not suffix else None, tag, theme, width, None)
       for k, tag in (("errorpages", "errorpages"), ("folders", "vdir"), ("webserv", "webserv"), ("defaultsite", "setroot"))
       for suffix, theme, width in (("", "light", 1366), ("-dark", "dark", 1366), ("-phone", "light", 390), ("-tablet", "light", 820))},
    "rules": ("Rules", "ruleset", "light", 1366, "open-rule-2"),   # the board shows the editor of rule 2 beside the list
    "rules-list": (None, "ruleset", "light", 1366, None),
    "rules-dark": (None, "ruleset", "dark", 1366, "open-rule-2"),
    "rules-phone": (None, "ruleset", "dark", 390, None),
    "sso": ("Sso", "sso", "light", 1366, None),
    "captcha": ("Sso", "captcha", "light", 1366, None),   # the CAPTCHA card at the foot of the Sso board is the spec for this page
    "update": ("Update", "updater", "light", 1366, None),
    "network": ("Network", "trustproxy", "light", 1366, None),
    "dnsuptime": ("DnsUptime", "utm", "light", 1366, None),
    "cards": ("Cards", "fleet", "light", 1366, None),
    "patterns": ("Patterns", "help", "light", 1366, None),
    # pages the owner flagged or that have no board yet (board None: only the app is shot, "NO BOARD" on the left)
    "lists-dark": (None, "redirectset", "dark", 1366, None),
    "lists-phone": (None, "redirectset", "dark", 390, None),
    "sso-dark": (None, "sso", "dark", 1366, None),
    "sso-phone": (None, "sso", "dark", 390, None),
    "captcha-dark": (None, "captcha", "dark", 1366, None),
    "captcha-phone": (None, "captcha", "dark", 390, None),
    "network-dark": (None, "trustproxy", "dark", 1366, None),
    "network-phone": (None, "trustproxy", "dark", 390, None),
    "dnsuptime-dark": (None, "utm", "dark", 1366, None),
    "dnsuptime-phone": (None, "utm", "dark", 390, None),
    "update-dark": (None, "updater", "dark", 1366, "mock-update"),
    "update-phone": (None, "updater", "dark", 390, "mock-update"),
    "visitors-sites": (None, "visitors", "light", 1366, "vtab-sites"),
    "visitors-devices": (None, "visitors", "light", 1366, "vtab-devices"),
    "update-ready": ("Update", "updater", "light", 1366, "mock-update"),
    "dns-cleanup": ("DnsUptime", "dnscleanup", "light", 1366, "mock-dns"),
    "dns-cleanup-wide": (None, "dnscleanup", "light", 1785, "mock-dns"),
    "dns-cleanup-tablet": (None, "dnscleanup", "light", 820, "mock-dns"),
    "dns-cleanup-phone": (None, "dnscleanup", "light", 390, "mock-dns"),
    "dns-cleanup-dark": (None, "dnscleanup", "dark", 1366, "mock-dns"),
    "dns-cleanup-phone-dark": (None, "dnscleanup", "dark", 390, "mock-dns"),
    "dns-cleanup-tablet-dark": (None, "dnscleanup", "dark", 820, "mock-dns"),
    # second round of boards (approved later): Home, Cluster/HA, Floating IP, Settings
    "home": ("Home", "home", "light", 1366, None),
    "home-dark": ("HomeDark", "home", "dark", 1366, None),
    "home-phone": ("HomePhone", "home", "dark", 390, None),
    "cluster": ("Cluster", "cluster", "light", 1366, "mock-cluster"),
    "cluster-dark": ("ClusterDark", "cluster", "dark", 1366, "mock-cluster"),
    "cluster-phone": ("ClusterPhone", "cluster", "dark", 390, "mock-cluster"),
    "cluster-join": ("ClusterJoin", "fleet", "light", 1366, "open-join"),
    "floatip": ("FloatIp", "floatingip", "light", 1366, "mock-floatip"),
    "floatip-dark": ("FloatIpDark", "floatingip", "dark", 1366, "mock-floatip"),
    "floatip-phone": ("FloatIpPhone", "floatingip", "dark", 390, "mock-floatip"),
    "floatip-setup": ("FloatIpSetup", "floatingip", "light", 1366, "mock-floatip-setup"),
    "settings": ("SettingsPage", "settings", "light", 1366, None),
    "settings-dark": ("SettingsDark", "settings", "dark", 1366, None),
    "settings-phone": ("SettingsPhone", "settings", "dark", 390, None),
}

# a page that is one card of a board: the board side shows just that card (the title of the card)
CARDS = {"errorpages": "Error pages", "folders": "Folders (paths)", "webserv": "Static web server", "defaultsite": "Default site"}


def dns_mocks(pg):
    import json as _j
    def j(o):
        return lambda route: route.fulfill(status=200, content_type="application/json", body=_j.dumps(o))
    recs = [
        {"id": "r1", "type": "TXT", "name": "_acme-challenge.example.lan", "content": "\"ZXhhbXBsZS1hY21lLXZhbHVlLTAxMjM0NTY3ODk\"", "comment": "Key example-agent"},
        {"id": "r2", "type": "CNAME", "name": "_acme-challenge.portal.example.lan", "content": "_acme-challenge.0123456789abcdefghij.ui.example.net"},
        {"id": "r3", "type": "TXT", "name": "_dmarc.example.lan", "content": "\"v=DMARC1; p=reject; rua=mailto:reports@example.lan\""},
        {"id": "r4", "type": "SRV", "name": "_game._tcp.game.example.lan", "content": "5 25565 game.example.lan"},
        {"id": "r5", "type": "SRV", "name": "_sip._tls.example.lan", "content": "1 443 sipdir.example.net"},
        {"id": "r6", "type": "A", "name": "app.example.lan", "content": "192.0.2.21", "proxied": True},
        {"id": "r7", "type": "MX", "name": "example.lan", "content": "mail.example.net", "priority": 0},
        {"id": "r8", "type": "CNAME", "name": "autodiscover.example.lan", "content": "autodiscover.example.net"},
    ]
    flags = {"r1": [{"code": "acme-challenge", "level": "warn"}], "r2": [{"code": "no-site", "level": "info"}], "r3": [{"code": "mail", "level": "danger"}], "r6": [{"code": "in-use", "level": "danger", "arg": "app.lan"}]}
    missing = ["admin-vpn.example.lan", "vpn.example.lan", "ledger.example.lan", "status.example.lan", "payroll.example.lan", "console.example.lan", "backup.example.lan", "monitor.example.lan"]
    pg.route("**/api/dnscleanup/state", j({"source": "acme", "sources": [{"id": "acme", "name": "Cloudflare API token saved here", "supported": True, "ready": True}, {"id": "own", "name": "A token you paste here", "supported": True, "ready": False}], "ownTokenSet": False, "trashCount": 3, "retentionDays": 30, "maxBatch": 200}))
    pg.route("**/api/dnscleanup/zones", j([{"id": "z1", "name": "example.lan"}]))
    pg.route("**/api/dnscleanup/records*", j({"records": recs, "analysis": {"flags": flags, "missing": missing}}))
    pg.route("**/api/dnscleanup/trash", j({"items": [], "retentionDays": 30}))


def cluster_mocks(pg, floatip=False, setup=False):
    """A healthy main/backup pair as the board shows it. The answers have the real shapes of /api/cluster/dashboard, /api/cluster/events and
    (for the Floating IP page) /api/cluster/vip/status; a second node cannot be run on the harness host, so the values are made up here
    (the page itself invents nothing). Names and times follow the board."""
    import datetime as _dt
    import json as _j
    import time as _t
    now = int(_t.time())
    t0 = _dt.datetime.fromtimestamp(now)
    y = lambda h, m: int((t0.replace(hour=h, minute=m, second=0, microsecond=0) - _dt.timedelta(days=1)).timestamp())
    abs_ = lambda d, mo, h=0, mi=0: int(_dt.datetime(t0.year, mo, d, h, mi).timestamp())
    ev = [
        {"seq": 5, "at": now - 6, "kind": "sync.ok", "sev": "info", "text": "proxy-b.lan copied settings, version 128", "node": "proxy-b.lan"},
        {"seq": 4, "at": now - 720, "kind": "sync.ok", "sev": "info", "text": "proxy-b.lan copied settings, version 127 (2 sites changed)", "node": "proxy-b.lan"},
        {"seq": 3, "at": y(2, 14), "kind": "vip.took", "sev": "info", "text": "proxy-a.lan is back. 192.0.2.9 moved back to it", "node": "proxy-a.lan"},
        {"seq": 2, "at": y(2, 10), "kind": "vip.gave", "sev": "warn", "text": "proxy-a.lan did not answer for 40 s. 192.0.2.9 moved to proxy-b.lan", "node": "proxy-a.lan"},
        {"seq": 1, "at": abs_(4, 12, 9, 0), "kind": "vip.settings", "sev": "info", "text": "Floating IP set up on both servers"},
    ]
    vev = [dict(e) for e in ev if e["kind"].startswith("vip.")]
    vev[0]["text"], vev[1]["text"] = "192.0.2.9 moved back to proxy-a.lan", "192.0.2.9 moved to proxy-b.lan"
    vev.insert(2, {"seq": 6, "at": abs_(9, 12, 14, 30), "kind": "vip.gave", "sev": "warn", "text": "192.0.2.9 moved to proxy-b.lan", "node": "proxy-a.lan"})
    items = [("proxy", "Sites", 7), ("certs", "Certificates", 5), ("access", "Access rules", 3), ("redirect", "Redirections", 2), ("rules", "Firewall (WAF) rules", 14)]
    dash = {"verdict": {"level": "ok", "title": "Everything is working", "reason": "proxy-b.lan copied the latest settings 6 seconds ago. If proxy-a.lan stops, proxy-b.lan answers on 192.0.2.9 within a few seconds.", "fixAction": "none"},
            "role": "primary", "self": {"name": "proxy-a.lan", "address": "192.0.2.10"},
            "nodes": [{"name": "proxy-a.lan", "address": "192.0.2.10", "self": True, "role": "primary", "vipRole": "main", "health": "healthy", "lastSeen": now, "version": "1.0.0-beta.18", "holds": True, "appliedVersion": 128, "upToDate": True},
                      {"name": "proxy-b.lan", "address": "192.0.2.11", "role": "follower", "vipRole": "backup", "health": "healthy", "lastSeen": now - 6, "version": "1.0.0-beta.18", "appliedVersion": 128, "upToDate": True, "lastSync": now - 6, "window": 30, "id": "n2"}],
            "sync": {"mode": "primary", "lastResult": "", "lastAt": 0, "currentVersion": 128, "followersUpToDate": 1, "followersTotal": 1, "interval": 10,
                     "items": [{"id": i, "label": l, "state": "synced", "count": c, "differ": 0} for i, l, c in items]},
            "vip": {"state": "ok", "vip": "192.0.2.9", "holder": "proxy-a.lan", "holderSince": now - 3 * 86400, "holders": 1, "nodesInstalled": 2, "nodesTotal": 2, "enabled": True, "known": True},
            "events": ev, "moreEvents": True, "now": now, "version": "1.0.0-beta.18", "details": []}
    def j(o):
        return lambda route: route.fulfill(status=200, content_type="application/json", body=_j.dumps(o))
    pg.route("**/api/cluster/dashboard*", j(dash))
    pg.route("**/api/cluster/events*", j({"events": vev if floatip else ev, "more": False}))
    if not floatip:
        return
    def patched(kind):
        def h(route):
            r = route.fetch()
            d = r.json()
            if kind == "config":
                d["exists"] = True
                d["shared"].update({"enabled": True, "vip": "192.0.2.9", "prefix": 24, "main": "192.0.2.10", "dhcpChecked": True})
                if not d["shared"].get("members"):   # a fresh instance has no saved members: give the fixture its two servers
                    d["shared"]["members"] = [{"label": "", "address": "", "priority": 0, "interfaceHint": "eth0"}, {"label": "", "address": "", "priority": 0, "interfaceHint": "eth0"}]
                for m, (lab, ad) in zip((d["shared"].get("members") or []), (("proxy-a.lan", "192.0.2.10"), ("proxy-b.lan", "192.0.2.11"))):
                    m["label"], m["address"] = lab, ad
                    m["priority"] = 150 if lab == "proxy-a.lan" else 100
                d.setdefault("effective", {})["sourceAddress"] = "192.0.2.10"
            else:
                done = not setup
                ok = {"installed": True, "settingsMatch": True, "reachable": True, "keepalived": "yes", "iface": "eth0", "version": "1.0.0-beta.18"}
                nodes0 = d.get("nodes") or [{}, {}]
                a = dict(nodes0[0], label="proxy-a.lan", address="192.0.2.10", self=True, state="holding", held=True, **ok)
                b = dict(nodes0[1] if len(nodes0) > 1 else {}, label="proxy-b.lan", address="192.0.2.11", state="standby" if done else "waiting", held=False, **(ok if done else {"installed": False, "settingsMatch": False, "reachable": True, "keepalived": "", "version": "1.0.0-beta.18"}))
                d["nodes"] = [a, b]
                d["splitBrain"] = False
                d["flow"] = {"state": "both_done" if done else "this_done_other_pending", "headline": "", "secondary": [], "canCancel": not done, "canStartOver": done, "canTurnOffHere": done,
                             "steps": [{"id": "settings", "status": "done"}, {"id": "this", "status": "done"}, {"id": "other", "status": "done" if done else "current"}, {"id": "test", "status": "todo"}, {"id": "router", "status": "todo"}]}
                d["status"].update({"held": True, "installed": True, "keepalivedRunning": "yes", "markerFingerprint": d["status"].get("fingerprint", ""), "interface": "eth0", "prefix": 24, "memberLabel": "proxy-a.lan"})
            route.fulfill(response=r, body=_j.dumps(d))
        return h
    scr = {"keepalivedConf": "vrrp_instance DUNREE_VIP {\n  state BACKUP\n  interface eth0\n  virtual_router_id 51\n  virtual_ipaddress { 192.0.2.9/24 }\n}\n", "script": "#!/bin/sh\n# makes keepalived hold 192.0.2.9 for Dunree\nexit 0\n", "installScript": "#!/bin/sh\nexit 0\n", "interface": "eth0", "label": "proxy-a.lan"}
    pg.route("**/api/cluster/vip/script*", lambda route: route.fulfill(status=200, content_type="application/json", body=_j.dumps(scr)))
    pg.route("**/api/cluster/vip/config*", patched("config"))
    pg.route("**/api/cluster/vip/status*", patched("status"))
    # the throw-away instance has no saved floating IP, so its real preflight would report that as a red "Fix this first" card
    checks = [{"id": i, "level": "ok", "message": m} for i, m in (("settings", "The settings are valid."), ("member", "This node is proxy-a.lan."), ("health-config", "The health check can be used."), ("health", "Dunree answers its health check."))]
    pg.route("**/api/cluster/vip/preflight*", lambda route: route.fulfill(status=200, content_type="application/json", body=_j.dumps({"checks": checks, "blocked": False})))


ACTIONS = {
    "mock-dns": """() => [...document.querySelectorAll('#dcBody tr.dcRow input[type=checkbox]')].slice(0, 2).forEach(c => c.click())""",   # the board shows the selection bar with two picks
    "open-join": """() => document.getElementById('flOpenJoin').click()""",
    "vtab-sites": """() => document.querySelector('#vTabs [data-vtab=sites]').click()""",
    "vtab-devices": """() => document.querySelector('#vTabs [data-vtab=devices]').click()""",
    "stage-listeners": """() => { const p=document.getElementById('incomingPort'); p.value='443'; p.dispatchEvent(new Event('input',{bubbles:true})); const c=document.querySelector('#tls input'); if(c) c.click(); }""",   # the boards show the save bar with two staged changes
    "open-rule-2": """() => { const b=document.querySelector('#rbList tr:nth-child(2) [data-act=edit]'); if(b) b.click(); }""",
    "mock-cluster": "window.ClusterPage && ClusterPage.section('dashboard')",   # a standalone instance opens on Settings; the board is the Dashboard
    "edit-first-site": """() => { const row=[...document.querySelectorAll('#httprp tr')].find(r=>/files\\.lan/.test(r.textContent)&&r.querySelector('button')); const b=[...(row||document).querySelectorAll('button, a')].find(e=>/^\\s*edit\\s*$/i.test(e.textContent)&&e.offsetParent); if(b) b.click(); setTimeout(()=>{const t=document.getElementById('hrpTab-security'); if(t) t.click(); setTimeout(()=>{const c=document.querySelector('#httprpEditModal .hrp-glance__sw'); if(c) c.click();},800);},1200); }""",
}


def board_html(name):
    s = open(os.path.join(BOARDS, name + ".dc.html"), encoding="utf-8").read()
    style = "\n".join(re.findall(r"<style>(.*?)</style>", s, re.S))
    i = s.index('<div class="pg')
    j = s.rindex("</x-dc>")
    body = s[i:j]
    m = re.search(r'<div class="pg[^"]*" style="width:(\d+)px;height:(\d+)px', body)
    w, h = int(m.group(1)), int(m.group(2))
    font = open(FONTS).read().replace("url(inter/", "url(file://" + os.path.dirname(FONTS) + "/inter/")
    html = "<!doctype html><meta charset=utf-8><style>%s\n%s\n.cap{display:none!important}</style>%s" % (font, style, body)
    return html, w, h


def grey(im):
    return np.asarray(im.convert("L"), dtype=np.float32)


def score(a, b):
    h = min(a.shape[0], b.shape[0])
    w = min(a.shape[1], b.shape[1])
    if h <= 0 or w <= 0:
        return 0.0
    return round(100.0 * (1.0 - float(np.mean(np.abs(a[:h, :w] - b[:h, :w]))) / 255.0), 1)


def sbs(left, right, label_l, label_r, path):
    h = max(left.height, right.height)
    out = Image.new("RGB", (left.width + right.width + 24, h + 28), (120, 120, 120))
    out.paste(left, (0, 28))
    out.paste(right, (left.width + 24, 28))
    d = ImageDraw.Draw(out)
    d.text((8, 8), label_l, fill=(255, 255, 255))
    d.text((left.width + 32, 8), label_r, fill=(255, 255, 255))
    out.save(path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:28793")
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--boards-only", action="store_true")
    a = ap.parse_args()
    only = [x for x in a.only.split(",") if x]
    for d in ("board", "app", "sbs", "tmp"):
        os.makedirs(os.path.join(a.out, d), exist_ok=True)
    results = {}
    with sync_playwright() as p:
        br = p.chromium.launch(args=["--allow-file-access-from-files"])
        for name, (board, tag, theme, w, action) in PAGES.items():
            if only and name not in only:
                continue
            if board is None:
                bw, bh = w, 900
                html = "<!doctype html><body style='margin:0;display:grid;place-items:center;height:100vh;font:600 28px sans-serif;color:#888;background:#eee'>NO BOARD YET (shell only)"
            else:
                html, bw, bh = board_html(board)
            hp = os.path.join(a.out, "tmp", name + ".html")
            open(hp, "w", encoding="utf-8").write(html)
            ctx = br.new_context(viewport={"width": bw, "height": bh}, color_scheme=theme)
            pg = ctx.new_page()
            pg.goto("file://" + hp)
            pg.evaluate("document.fonts.ready")
            pg.wait_for_timeout(300)
            cap_h = 0
            # the caption bar was hidden; the page box keeps its height, so measure what the content really needs
            bp = os.path.join(a.out, "board", name + ".png")
            el = pg.query_selector(".pg")
            has_cap = board is not None and 'class="cap"' in open(os.path.join(BOARDS, board + ".dc.html"), encoding="utf-8").read()
            cap_h = 38 if has_cap else 0  # .cap is 10px+10px padding + 1 line of 12.5px*1.45 + border
            ph = bh - cap_h
            if el is not None:
                pg.evaluate("h => { document.querySelector('.pg').style.height = h + 'px'; }", ph)
                pg.set_viewport_size({"width": bw, "height": ph})
                if name in CARDS:
                    pg.locator("div.c", has=pg.locator("div.h2", has_text=CARDS[name])).last.screenshot(path=bp)
                else:
                    el.screenshot(path=bp)
            else:
                pg.screenshot(path=bp)
            ctx.close()
            if a.boards_only:
                continue
            ctx = br.new_context(viewport={"width": bw, "height": ph}, color_scheme=theme, ignore_https_errors=True)
            if theme == "dark":
                ctx.add_init_script("try{localStorage.setItem('dunree.theme','dark')}catch(e){}")
            pg = ctx.new_page()
            if action == "mock-dns":
                dns_mocks(pg)
            if action in ("mock-cluster", "mock-floatip", "mock-floatip-setup"):
                cluster_mocks(pg, floatip=action != "mock-cluster", setup=action == "mock-floatip-setup")
            if action == "mock-floatip":   # the board's set-up is finished: the browser remembers the test and the router change
                pg.add_init_script("(()=>{const g=Storage.prototype.getItem;Storage.prototype.getItem=function(k){return /^dunree\\.vip\\.(tested|fw)\\./.test(k)?'1':g.call(this,k)}})()")
            if action == "mock-certs":   # one failed order, with the real shape of /api/cert/overview, as the board shows
                import json as _j
                pg.route("**/api/cert/overview", lambda route: route.fulfill(status=200, content_type="application/json", body=_j.dumps({"Needing": ["git.lan", "grafana.lan"], "Failures": [{"Cert": "git.lan", "Domains": ["git.lan"], "CA": "Let's Encrypt", "When": 1766300000, "Reason": "It needs to open a page on your site to prove you own it. Open port 80 to this machine, or switch to DNS validation.", "Detail": "connection timed out"}]})))
            if action == "mock-update":
                import json as _j
                pg.route("**/api/updater/check*", lambda route: route.fulfill(status=200, content_type="application/json", body=_j.dumps({"result": {
                    "update_available": True, "current": "v1.0.0-beta.18", "asset_name": "dunree-linux-amd64", "asset_size": 52000000,
                    "latest": {"tag": "v1.0.0-beta.19", "published": "2026-12-20T09:00:00Z", "prerelease": True, "early_access": False,
                               "notes": "- Visitors on your own network can skip rate limits.\n- Game servers with player statistics.\n- Fixes for sign-in rules behind trusted proxies."}}})))
            pg.goto(a.url + "/")
            pg.wait_for_timeout(1500)
            pg.evaluate("t => openTabById(t)", tag)
            pg.wait_for_timeout(1800)
            if action and action in ACTIONS:
                try:
                    pg.evaluate(ACTIONS[action])
                    pg.wait_for_timeout(2400)
                except Exception as ex:
                    print("action failed", name, ex)
            ap_path = os.path.join(a.out, "app", name + ".png")
            pg.screenshot(path=ap_path, full_page=(board is None))
            ctx.close()
            L, R = Image.open(bp).convert("RGB"), Image.open(ap_path).convert("RGB")
            gl, gr = grey(L), grey(R)
            res = {"score": score(gl, gr) if board else "n/a (no board)"}
            if w >= 1000 and board and name not in CARDS:
                res["topbar"] = score(gl[:52], gr[:52])
                res["nav"] = score(gl[52:, :240], gr[52:, :240])
                res["content"] = score(gl[52:, 240:], gr[52:, 240:])
            results[name] = res
            sbs(L, R, "BOARD " + str(board), "APP " + tag + " (" + theme + ", " + str(w) + ")", os.path.join(a.out, "sbs", name + ".png"))
            print(name, res, flush=True)
        br.close()
    if results:
        old = {}
        sp = os.path.join(a.out, "scores.json")
        if os.path.exists(sp):
            old = json.load(open(sp))
        old.update(results)
        json.dump(old, open(sp, "w"), indent=1)
        with open(os.path.join(a.out, "scores.md"), "w") as f:
            f.write("| page | score | topbar | nav | content |\n|---|---|---|---|---|\n")
            for k, v in old.items():
                f.write("| %s | %s | %s | %s | %s |\n" % (k, v["score"], v.get("topbar", ""), v.get("nav", ""), v.get("content", "")))


if __name__ == "__main__":
    main()
