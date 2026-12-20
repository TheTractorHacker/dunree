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
    "listeners": ("Listeners", "globalsettings", "light", 1366, None),
    "listeners-dark": ("ListenersDark", "globalsettings", "dark", 1366, None),
    "listeners-phone": ("ListenersPhone", "globalsettings", "dark", 390, None),
    "waf": ("Waf", "waf", "light", 1366, None),
    "waf-dark": ("WafDark", "waf", "dark", 1366, None),
    "waf-phone": ("WafPhone", "waf", "dark", 390, None),
    "certs": ("Certs", "cert", "light", 1366, None),
    "certs-dark": ("CertsDark", "cert", "dark", 1366, None),
    "certs-phone": ("CertsPhone", "cert", "dark", 390, None),
    "visitors": ("Visitors", "visitors", "light", 1366, None),
    "visitors-dark": ("VisitorsDark", "visitors", "dark", 1366, None),
    "visitors-phone": ("VisitorsPhone", "visitors", "dark", 390, None),
    "lists": ("Lists", "access", "light", 1366, None),
    "rules": ("Rules", "rules", "light", 1366, None),
    "sso": ("Sso", "sso", "light", 1366, None),
    "update": ("Update", "updater", "light", 1366, None),
    "network": ("Network", "trustproxy", "light", 1366, None),
    "dnsuptime": ("DnsUptime", "utm", "light", 1366, None),
    "cards": ("Cards", "fleet", "light", 1366, None),
    "patterns": ("Patterns", "help", "light", 1366, None),
    # pages the owner flagged or that have no board yet (board None: only the app is shot, "NO BOARD" on the left)
    "update-ready": ("Update", "updater", "light", 1366, "mock-update"),
    "dns-cleanup": ("DnsUptime", "dnscleanup", "light", 1366, "mock-dns"),
    "dns-cleanup-wide": (None, "dnscleanup", "light", 1785, "mock-dns"),
    "dns-cleanup-tablet": (None, "dnscleanup", "light", 820, "mock-dns"),
    "dns-cleanup-phone": (None, "dnscleanup", "light", 390, "mock-dns"),
    "dns-cleanup-dark": (None, "dnscleanup", "dark", 1366, "mock-dns"),
    # second round of boards (approved later): Home, Cluster/HA, Floating IP, Settings
    "home": ("Home", "status", "light", 1366, None),
    "home-dark": ("HomeDark", "status", "dark", 1366, None),
    "home-phone": ("HomePhone", "home", "dark", 390, None),
    "cluster": ("Cluster", "cluster", "light", 1366, None),
    "cluster-dark": ("ClusterDark", "cluster", "dark", 1366, None),
    "cluster-phone": ("ClusterPhone", "cluster", "dark", 390, None),
    "cluster-join": ("ClusterJoin", "cluster", "light", 1366, None),
    "floatip": ("FloatIp", "cluster", "light", 1366, None),
    "floatip-dark": ("FloatIpDark", "cluster", "dark", 1366, None),
    "floatip-phone": ("FloatIpPhone", "cluster", "dark", 390, None),
    "floatip-setup": ("FloatIpSetup", "cluster", "light", 1366, None),
    "settings": ("SettingsPage", "settings", "light", 1366, None),
    "settings-dark": ("SettingsDark", "settings", "dark", 1366, None),
    "settings-phone": ("SettingsPhone", "settings", "dark", 390, None),
}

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


ACTIONS = {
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
            if action == "mock-update":
                import json as _j
                pg.route("**/api/updater/check*", lambda route: route.fulfill(status=200, content_type="application/json", body=_j.dumps({
                    "update_available": True, "current": "v1.0.0-beta.18", "asset_name": "dunree-linux-amd64", "asset_size": 52000000,
                    "latest": {"tag": "v1.0.0-beta.19", "published": "2026-12-20T09:00:00Z", "prerelease": True, "early_access": False,
                               "notes": "- Visitors on your own network can skip rate limits.\n- Game servers with player statistics.\n- Fixes for sign-in rules behind trusted proxies."}})))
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
            if w >= 1000 and board:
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
