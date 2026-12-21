#!/usr/bin/env python3
"""Home (verdict card) and Settings (sections) as built from the approved boards, beta.19.
Needs a throw-away -noauth instance seeded with tools/ui-audit/seed.py (any sites). Usage: homesettings_smoke.py --url http://127.0.0.1:PORT [--out DIR]
Home:  with nothing to do the verdict collapses to one calm line ("Nothing needs you today"); with one site not answering it says
       "<site> is not answering" with an "Open site" button, the four numbers, the chart, the sites table, servers and resources show.
Settings: four sections, one visible at a time, the summary strip is filled, the theme row switches the real theme, the saved-copy time
       comes from History, and the 'Looked for something else?' card sits under General only.
Answers of the posture / detector endpoints are mocked so the verdict does not depend on the instance."""
import argparse
import json
import os
import sys

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:28460")
ap.add_argument("--out", default="/tmp/homesettings-smoke")
a = ap.parse_args()
os.makedirs(a.out, exist_ok=True)
fails, errs = [], []


def check(c, m):
    print(("  ok   " if c else "  FAIL ") + m)
    if not c:
        fails.append(m)


def ful(body):
    return lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(body))


with sync_playwright() as pw:
    br = pw.chromium.launch()
    ctx = br.new_context(viewport={"width": 1366, "height": 900})
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errs.append(str(e)))
    on = []
    def glance(down):
        ups = [{"Name": h, "URL": "http://x", "Online": h != down, "StatusCode": 0, "LatencyMs": 7} for h in on]
        return {"Rates": {}, "BlockedToday": 3, "Upstreams": ups, "UpstreamsTotal": len(ups), "UpstreamsDown": [], "CertsExpiring": [], "CertList": [], "CertsTotal": 0, "AlertsRecent": [], "WarnDays": 30}

    state = {"down": None}
    pg.route("**/api/stats/glance*", lambda r: ful(glance(state["down"]))(r))
    pg.route("**/api/security/posture*", ful({"checks": []}))
    for u in ("**/api/proxy/ratelimit/local*", "**/api/abuse/config*", "**/api/crowdsec/status*"):
        pg.route(u, ful({}))
    pg.route("**/api/cluster/dashboard*", ful({"verdict": {"level": "off", "title": "", "reason": ""}, "role": "", "self": {"name": "demo"}, "nodes": [], "vip": {}}))

    pg.goto(a.url + "/")
    pg.wait_for_selector("#mainmenu", state="attached", timeout=30000)
    pg.wait_for_function("typeof openTabById === 'function' && window.ZxPhoneHome", timeout=30000)
    sites = pg.evaluate("fetch('/api/proxy/list?type=host').then(r => r.json())")
    on[:] = [s["RootOrMatchingDomain"] for s in sites if not s.get("Disabled")]
    check(len(on) >= 2, "the instance has at least two sites (seed.py)")

    # ---- Home, calm
    pg.evaluate("openTabById('home')")
    pg.evaluate("ZxPhoneHome.reload()")
    try:
        pg.wait_for_selector("#hbVerdict[data-state='calm']", timeout=15000)
    except Exception:
        print("verdict state:", pg.evaluate("document.querySelector('#hbVerdict').dataset.state"), pg.evaluate("[...document.querySelectorAll('#phNeedsList li')].map(e => e.dataset.need)"))
        raise
    check("Nothing needs you today" in pg.inner_text("#hbVerdict"), "calm: the verdict says nothing needs you")
    check(pg.locator("#phNeeds").is_hidden(), "calm: the to-do list is gone")
    check(pg.locator("#phHealth .zxp-cell").count() == 4, "four numbers")
    check(pg.locator("#hbSiteRows .hb-site").count() >= 2, "sites table has rows")
    check(pg.locator("#phChartBox svg").count() == 1, "24 hour chart is drawn")
    check(pg.locator("#hbRes .hb-bar").count() >= 2, "CPU and memory bars")
    check(pg.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), "no sideways scroll at 1366")
    pg.screenshot(path=os.path.join(a.out, "home-calm.png"))
    # ---- Home, one site down
    state["down"] = on[0]
    pg.evaluate("ZxPhoneHome.reload()")
    pg.wait_for_selector("#hbVerdict[data-state='bad']", timeout=15000)
    row = pg.locator('#phNeedsList [data-need="sites-down"]')
    check(row.count() == 1 and (on[0] + " is not answering") in row.inner_text(), "down: the verdict names the site")
    check("1 thing needs you today" in pg.inner_text("#hbVerdict"), "down: headline counts one thing")
    row.locator("button", has_text="Open site").click()
    try:
        pg.wait_for_selector(".zx-drawer, .hrp-nav", timeout=8000)
        check(True, "down: 'Open site' opens the site editor")
        pg.keyboard.press("Escape")
    except Exception:
        check(False, "down: 'Open site' opens the site editor")
    check(pg.locator("#hbSiteRows .hb-site").first.get_attribute("data-host") == on[0], "down: the broken site is first in the table")
    pg.screenshot(path=os.path.join(a.out, "home-down.png"))
    # ---- phone
    pg.set_viewport_size({"width": 390, "height": 844})
    pg.wait_for_function("document.querySelector('#phPage').dataset.mode === 'phone'", timeout=5000)
    check(pg.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), "no sideways scroll at 390")
    check(pg.locator("#hbSites").is_hidden(), "phone: the board table is hidden (the site cards stay)")
    pg.set_viewport_size({"width": 1366, "height": 900})

    # ---- Settings
    pg.evaluate("openTabById('settings')")
    pg.wait_for_selector("#syVer:not(:text('-'))", timeout=10000)
    for i in ("syVer", "syChan", "syBak"):
        check(pg.inner_text("#" + i).strip() not in ("", "-"), "summary cell %s is filled" % i)
    names = ["general", "updates", "database", "elsewhere"]
    for n in names:
        pg.click("#settings [data-zx-view-btn=%s]" % n)
        pg.wait_for_timeout(150)
        vis = pg.evaluate("[...document.querySelectorAll('#settings [data-zx-view]')].filter(e => e.offsetParent !== null && !e.hidden).map(e => e.dataset.zxView)")
        check(vis and all(n in v.split() for v in vis), "section %s: only its cards are visible (%s)" % (n, vis))
    pg.click("#settings [data-zx-view-btn=general]")
    check(pg.locator("#syElseTitle").is_visible(), "General shows the 'Looked for something else?' card")
    before = pg.evaluate("document.body.classList.contains('darkTheme')")
    pg.click("#syTheme button[data-theme=%s]" % ("light" if before else "dark"))
    pg.wait_for_timeout(300)
    check(pg.evaluate("document.body.classList.contains('darkTheme')") != before, "the Theme row switches the theme")
    pg.click("#syTheme button[data-theme=system]")
    pg.click("#settings [data-zx-view-btn=elsewhere]")
    pg.click("#settings .sy-elsewhere:visible button[data-nav-open=cluster]")
    pg.wait_for_function("location.hash === '#cluster'", timeout=5000)
    check(True, "an 'Elsewhere' button opens its page")
    br.close()
if errs:
    print("page errors:", errs[:3])
    fails.append("javascript errors")
print("FAILED" if fails else "ALL OK", len(fails))
sys.exit(1 if fails else 0)
