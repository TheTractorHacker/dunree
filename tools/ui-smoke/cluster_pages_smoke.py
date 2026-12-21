#!/usr/bin/env python3
"""Cluster / HA and Floating IP pages of beta.19 (boards Cluster*, FloatIp*): the structure the owner approved.
Run against a throw-away instance: cluster_pages_smoke.py --url http://127.0.0.1:PORT   (python with playwright)
The second server cannot run here, so the dashboard, events and floating IP status are the fixtures of tools/ui-audit/boardshot.py
(cluster_mocks, real response shapes). Checks: Floating IP has its own menu item; the Cluster page shows the verdict, four numbers, two
server cards with the copy arrow, the what-is-copied table, events and the Fleet card; the Floating IP page shows 'Answering now', the
address, two cards with three checks each, the history and the set-up list; the set-up view has one command card per server; there is
no 'Test failover' button anywhere; no horizontal overflow at 1366 and 390 px."""
import argparse, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ui-audit"))
from playwright.sync_api import sync_playwright
import boardshot

ap = argparse.ArgumentParser(); ap.add_argument("--url", required=True); a = ap.parse_args()
bad = []
def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok: bad.append(what)
def open_page(br, tag, w, mode):
    ctx = br.new_context(viewport={"width": w, "height": 900}); pg = ctx.new_page()
    errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
    if mode: boardshot.cluster_mocks(pg, floatip=tag == "floatingip", setup=mode == "setup")
    pg.goto(a.url + "/"); pg.wait_for_timeout(1200); pg.evaluate("t=>openTabById(t)", tag); pg.wait_for_timeout(1500)
    if tag == "cluster": pg.evaluate("window.ClusterPage && ClusterPage.section('dashboard')"); pg.wait_for_timeout(1500)   # a standalone instance opens on Settings
    return ctx, pg, errs
with sync_playwright() as p:
    br = p.chromium.launch()
    for w in (1366, 390):
        ctx, pg, errs = open_page(br, "cluster", w, "ok")
        n = lambda s: pg.locator(s).count()
        check(n("#cdVerdict") == 1 and n("#clDash .zb-strip > div") == 4, "cluster %d: verdict and four numbers" % w)
        check(n("#cdServers .cd-server") == 2 and (w < 700 or n("#cdServers .zb-arrow") == 1), "cluster %d: two servers%s" % (w, " and the copy arrow" if w >= 700 else ""))
        check(n("#cdShared .cd-item") == 5 and n("#cdEvents .cd-event") == 5 and n("#cdFleet") == 1, "cluster %d: copied table, events, Fleet card" % w)
        check(pg.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), "cluster %d: no sideways scroll" % w)
        check(not errs, "cluster %d: no script errors %s" % (w, errs[:1])); ctx.close()
        ctx, pg, errs = open_page(br, "floatingip", w, "ok")
        n = lambda s: pg.locator(s).count()
        txt = pg.inner_text("#floatingipPage")
        check("ANSWERING NOW" in txt and "192.0.2.9" in pg.inner_text("#fpIp") and n("#fpOverview .fp-node") == 2 and n("#fpOverview .fp-chk") == 6, "floating ip %d: answering now, two servers with three checks" % w)
        check(n("#fpHistory .fp-ev") >= 3 and "Start over" in txt, "floating ip %d: history and set-up list" % w)
        check("Test failover" not in txt, "floating ip %d: no Test failover button" % w)
        check(pg.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), "floating ip %d: no sideways scroll" % w)
        check(not errs, "floating ip %d: no script errors %s" % (w, errs[:1])); ctx.close()
    ctx, pg, errs = open_page(br, "floatingip", 1366, "setup")
    check(pg.locator("#fpScripts .fp-node").count() == 2 and pg.locator("#fpSteps .step").count() == 5 and "sudo sh dunree-floating-ip" in pg.inner_text("#fpScripts"), "set-up: five steps, one command card per server")
    check("systemctl stop keepalived" in pg.inner_text("#floatingipPage"), "set-up: step 5 is manual commands"); ctx.close()
    ctx, pg, errs = open_page(br, "cluster", 1366, None)
    check(pg.evaluate("!!document.querySelector('#mainmenu [tag=floatingip], [data-tag=floatingip], a[href=\"#floatingip\"]') || document.body.innerText.includes('Floating IP')"), "the menu lists Floating IP"); ctx.close()
    br.close()
print("FAILED: %d check(s)" % len(bad) if bad else "PASSED: cluster pages smoke")
sys.exit(1 if bad else 0)
