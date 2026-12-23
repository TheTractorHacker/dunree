#!/usr/bin/env python3
"""Side menu "Live status": attention badges, server block, "All tools", the collapsed menu's flyouts (mouse, keyboard, touch).
The data endpoints are mocked, so the checks do not depend on the machine. Run with navstatus_run.sh, or --url URL [--out DIR]
against a throw-away -noauth instance. Exit 1 on a finding."""
import argparse, json, os, sys
from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True)
ap.add_argument("--out", default="")
args = ap.parse_args()
here = os.path.dirname(os.path.abspath(__file__))
NESTED_JS = open(os.path.join(here, "nested_scroll_smoke.py")).read().split('JS = r"""')[1].split('"""')[0]
fails = []

def check(ok, msg):
    print(("ok   " if ok else "FAIL ") + msg)
    if not ok: fails.append(msg)

GLANCE = {"Upstreams": [], "CertList": [], "Rates": {"Minutes": 5, "RequestsPerMin": 64, "Series": [10, 20, 40] * 10, "ErrorSeries": [0] * 30, "BlockedSeries": [0] * 30},
          "BlockedToday": 0, "UpstreamsTotal": 3, "DownCount": 2, "UpstreamsDown": [{"Name": "app.lan", "URL": "192.0.2.12"}],
          "CertsTotal": 1, "CertsExpiring": [{"Name": "media.lan", "DaysLeft": 12}]}
SYSTEM = {"CPUUsage": 7, "RAMUsage": 38, "DiskUsage": 54, "DiskTotal": 100, "HostName": "gw.lan", "Ready": True}
SECURITY = {"warnings": {"available": True, "more": 0, "items": [{"status": "fail"}, {"status": "warn"}, {"status": "warn"}, {"status": "unknown"}]}}
BADGES = "() => Object.fromEntries([...document.querySelectorAll('#mainmenu .zx-navbadge')].map(b => [b.parentElement.dataset.group || b.parentElement.getAttribute('tag'), b.dataset.n]))"
OVERFLOW = "() => { const t = document.querySelector('.toolbar'); return t.scrollHeight - t.clientHeight; }"
FLY = "g => { const e = document.getElementById('group-' + g); const c = getComputedStyle(e); return c.display !== 'none' && c.position === 'fixed'; }"

def answer(body, status=200):
    def handler(route):
        route.fulfill(status=status, content_type="application/json", body=json.dumps(body))
    return handler

def open_page(b, width=1366, height=900, rail=False, glance=GLANCE, system=SYSTEM, role="", status=200, tag="httprp", touch=False, down=False):
    ctx = b.new_context(viewport={"width": width, "height": height}, has_touch=touch)
    pg = ctx.new_page()
    pg.errors, pg.asked = [], []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.on("request", lambda r: pg.asked.append(r.url))
    pg.fetched = []   # what the side menu itself asks for (it uses fetch; the page components use XHR)
    pg.on("request", lambda r: r.resource_type == "fetch" and pg.fetched.append(r.url))
    pg.route("**/api/stats/glance", answer(glance, status))
    pg.route("**/api/stats/system", answer(system, status))
    pg.route("**/api/security/overview", answer(SECURITY, status))
    pg.route("**/api/auth/role", answer(role))
    if down:
        pg.route("**/api/proxy/status", answer({}, 500))
        pg.route("**/api/info/x", answer({}, 500))
    pg.add_init_script("try{localStorage.setItem('dunree_nav_rail','%s')}catch(e){}" % ("1" if rail else "0"))
    pg.goto(args.url + "/#" + tag, wait_until="networkidle")
    pg.wait_for_selector("#mainmenu a.item[tag]", state="attached")
    pg.wait_for_timeout(900)
    return ctx, pg

def shot(pg, name):
    if args.out: pg.screenshot(path=os.path.join(args.out, name + ".png"))

with sync_playwright() as p:
    b = p.chromium.launch()

    ctx, pg = open_page(b)
    got = pg.evaluate(BADGES)
    check(got == {"sites": "2", "httprp": "2", "utm": "2", "certs": "1", "cert": "1", "security": "3", "secoverview": "3"}, f"badges from the data {got}")
    check(pg.evaluate("document.title") == "HTTP Proxy | Dunree", "a badge number never becomes part of the page title")
    check(pg.inner_text("#mainmenu a.item[tag=httprp]").strip() == "HTTP Proxy", "a badge number never becomes part of a label")
    block = pg.inner_text(".zx-srv")
    check(all(x in block for x in ("gw.lan", "Online on :", "CPU", "7%", "RAM", "38%", "Disk", "54%", "Requests per minute", "64")), f"server block {block!r}")
    check(pg.evaluate("document.querySelector('.zx-srv__head #zxRailBtn') !== null"), "the collapse button sits in the block")
    shot(pg, "navstatus-1366")
    for h in (768, 720):
        pg.set_viewport_size({"width": 1366, "height": h})
        for g in ("sites", "security", "certs", "traffic", "settings", "advanced"):
            pg.evaluate("g => { if (getComputedStyle(document.getElementById('group-' + g)).display === 'none') toggleMenuGroup(g); }", g)
            pg.wait_for_timeout(500)
            over, nested = pg.evaluate(OVERFLOW), pg.evaluate(NESTED_JS)
            check(over <= 1 and not nested, f"{h}px, {g} open: the column does not scroll (over {over}px, {len(nested)} nested)")
    pg.set_viewport_size({"width": 1366, "height": 900}); pg.wait_for_timeout(300)

    # All tools
    pg.evaluate("if (getComputedStyle(document.getElementById('group-advanced')).display === 'none') toggleMenuGroup('advanced')"); pg.wait_for_timeout(400)
    shown = pg.evaluate("[...document.querySelectorAll('#group-advanced a.item')].filter(a => a.offsetParent !== null).map(a => a.getAttribute('tag'))")
    check(shown == ["globalsettings", "trustproxy", "iface", "networktool", "fleet", "cluster", "plugins"], f"Advanced shows the main pages {shown}")
    pg.focus("#mainmenu .nav-all"); pg.keyboard.press("Enter"); pg.wait_for_timeout(400)
    listed = pg.eval_on_selector_all("#zxPalette [role=option] .zx-palette__label", "els => els.map(e => e.textContent)")
    want = pg.evaluate("ZxNav.tools('advanced').map(p => p.label)")   # on a -dev instance this includes the UI kit link
    check(listed == want and len(want) >= 16, f"All tools lists every advanced page ({len(listed)} of {len(want)})")
    check(pg.get_attribute("#mainmenu .nav-all", "data-n") == str(len(want)), "the count matches")
    pg.keyboard.press("Escape")
    for tag in ("dnscleanup", "floatingip", "appstore", "apitokens", "help"):
        pg.evaluate("t => { location.hash = t; openTabById(t); }", tag); pg.wait_for_timeout(400)
        check(pg.is_visible(f"#mainmenu a.item[tag={tag}]") and pg.is_visible("#" + tag), f"#{tag} opens and is marked in the column")
    pg.goto(args.url + "/#ech"); pg.reload(wait_until="networkidle"); pg.wait_for_timeout(900)
    check(pg.is_visible("#ech") and pg.is_visible("#mainmenu a.item[tag=ech]"), "a deep link to a page behind All tools works")
    pg.keyboard.press("Control+k"); pg.wait_for_timeout(300)
    check("All tools" not in pg.inner_text("#zxPaletteList"), "Ctrl K opens the ordinary search")
    check(not pg.errors, f"no page errors {pg.errors[:3]}")
    ctx.close()

    # nothing invented
    zero = dict(GLANCE, DownCount=0, UpstreamsDown=[], CertsExpiring=[])
    ctx, pg = open_page(b, glance=zero, system={"Ready": False, "DiskTotal": 0, "HostName": "gw.lan"}, role="viewer")
    check(pg.evaluate(BADGES) == {}, f"no badge for zero, none for a viewer's checks {pg.evaluate(BADGES)}")
    block = pg.inner_text(".zx-srv")
    check(not any(x in block for x in ("CPU", "RAM", "Disk", "%")), f"unknown values are not drawn {block!r}")
    check(not any("/api/security/overview" in u for u in pg.fetched), "a viewer never asks for the security overview")
    ctx.close()
    ctx, pg = open_page(b, status=500, down=True)
    check(pg.evaluate(BADGES) == {}, "no badge when nothing can be read")
    check(pg.evaluate("(() => { const s = document.querySelector('.zx-srv'); return s.hidden && document.querySelector('.toolbar > #zxRailBtn') !== null; })()"),
          "no block when nothing can be read; the collapse button stays at the foot")
    ctx.close()

    # hidden tab: no polling
    ctx, pg = open_page(b)
    pg.evaluate("Object.defineProperty(document, 'hidden', {configurable: true, get: () => true})")
    pg.asked.clear(); pg.evaluate("ZxNavStatus.refresh()"); pg.wait_for_timeout(16000)
    check(not any(("/api/stats/system" in u or "/api/security/overview" in u) for u in pg.asked), "a hidden tab is not polled")
    ctx.close()

    # an open group shows the number on its page only; a redraw keeps the focus where it was
    ctx, pg = open_page(b)
    check(not pg.is_visible("#mainmenu .menugroup-header[data-group=sites] > .zx-navbadge") and pg.is_visible("#mainmenu .menugroup-header[data-group=security] > .zx-navbadge"),
          "the badge of an open group is not shown twice")
    pg.focus("#zxRailBtn"); pg.evaluate("ZxNavStatus.refresh()"); pg.wait_for_timeout(600)
    check(pg.evaluate("document.activeElement.id") == "zxRailBtn", "the collapse button keeps the focus across a refresh")
    ctx.close()

    # a request that never answers does not stop the polling
    seen = []
    def hang(route):
        seen.append(1)
        if len(seen) != 2: route.fulfill(status=200, content_type="application/json", body=json.dumps(SYSTEM))
    ctx, pg = open_page(b)
    pg.route("**/api/stats/system", hang)
    pg.wait_for_timeout(62000)
    check(len(seen) >= 3, f"polling goes on after a request that hangs ({len(seen)} requests)")
    pg.unroute_all(behavior="ignoreErrors")
    ctx.close()

    # more plugins than the column holds
    evil = "<img src=x onerror=window.__xss=1>"
    plugins = [{"Enabled": True, "Status": {"State": "running"}, "Spec": {"id": "p%d" % i, "name": evil if i == 13 else "Plugin %02d" % i}} for i in range(14)]
    for rail in (False, True):
        ctx, pg = open_page(b, height=768, rail=rail)
        pg.route("**/api/plugins/list", answer(plugins))
        pg.evaluate("initPluginSideMenu()"); pg.wait_for_timeout(900)
        over, shown = pg.evaluate(OVERFLOW), pg.locator("#pluginMenu a.item[pluginid]:visible").count()
        check(over <= 1 and 0 < shown < 14, f"rail={rail}: 14 plugins at 768px do not make the column scroll (over {over}px, {shown} shown)")
        check(pg.get_attribute("#pluginMenu a.item[pluginid=p0]", "title") == "Plugin 00", "a plugin tile names itself")
        pg.focus("#pluginMenu .nav-all"); pg.evaluate("ZxNavStatus.refresh()"); pg.wait_for_timeout(600)
        check(pg.evaluate("document.activeElement.classList.contains('nav-all--plugins')"), "All plugins keeps the focus across a refresh")
        pg.keyboard.press("Enter"); pg.wait_for_timeout(400)
        listed = pg.eval_on_selector_all("#zxPalette [role=option] .zx-palette__label", "els => els.map(e => e.textContent)")
        check(len(listed) == 14 and listed[13] == evil and not pg.evaluate("!!window.__xss"), f"All plugins lists every one, names as text ({len(listed)})")
        pg.keyboard.press("Escape"); pg.wait_for_timeout(200)
        if rail:
            pg.focus("#mainmenu .menugroup-header[data-group=advanced]"); pg.keyboard.press("Enter"); pg.wait_for_timeout(200)
            pg.focus("#group-advanced .nav-all"); pg.keyboard.press("Enter"); pg.wait_for_timeout(400)
            pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
            check(pg.evaluate("document.activeElement.dataset.group") == "advanced", "closing All tools opened from a flyout returns to its tile")
        check(not pg.errors, f"no page errors {pg.errors[:3]}")
        ctx.close()

    # collapsed: flyouts
    ctx, pg = open_page(b, rail=True)
    head = "#mainmenu .menugroup-header[data-group=%s]"
    check(not pg.evaluate(FLY, "sites"), "the rail starts with no flyout")
    pg.hover(head % "sites"); pg.wait_for_timeout(250)
    check(pg.evaluate(FLY, "sites") and pg.get_attribute(head % "sites", "aria-expanded") == "true", "hover opens the flyout")
    hidden = pg.evaluate("[...document.querySelectorAll('#group-sites a.item')].filter(a => a.style.display === 'none' && getComputedStyle(a).display !== 'none').length")
    check(hidden == 0, "hidden entries stay hidden in the flyout")
    shot(pg, "navstatus-fly-1366")
    pg.hover("#group-sites a.item[tag=vdir]"); pg.wait_for_timeout(300)
    check(pg.evaluate(FLY, "sites"), "the pointer can move into the flyout")
    pg.mouse.move(900, 500); pg.wait_for_timeout(450)
    check(not pg.evaluate(FLY, "sites"), "leaving closes it")
    pg.focus("#mainmenu #navTree > a.item[tag=home]"); pg.keyboard.press("ArrowDown"); pg.wait_for_timeout(150)
    check(pg.evaluate("document.activeElement.dataset.group") == "sites" and pg.evaluate(FLY, "sites"), "keyboard focus opens the flyout")
    pg.keyboard.press("Enter"); pg.wait_for_timeout(100)
    first = pg.evaluate("[...document.querySelectorAll('#group-sites a.item')].find(a => a.style.display !== 'none').getAttribute('tag')")
    check(pg.evaluate("document.activeElement.getAttribute('tag')") == first, "Enter moves into the flyout")
    pg.keyboard.press("Escape"); pg.wait_for_timeout(150)
    check(not pg.evaluate(FLY, "sites") and pg.evaluate("document.activeElement.dataset.group") == "sites", "Escape closes it and returns to the tile")
    pg.keyboard.press("ArrowRight"); pg.wait_for_timeout(100)
    for _ in range(6):
        if pg.evaluate("document.activeElement.getAttribute('tag')") == "setroot": break
        pg.keyboard.press("ArrowDown")
    pg.keyboard.press("Enter"); pg.wait_for_timeout(600)
    check(pg.evaluate("location.hash") == "#setroot" and not pg.evaluate(FLY, "sites"), "a page is opened from the flyout by keyboard")
    pg.hover(head % "advanced"); pg.wait_for_timeout(250)
    check(pg.is_visible("#group-advanced .nav-all"), "the Advanced flyout has All tools")
    box = pg.evaluate("(() => { const r = document.getElementById('group-advanced').getBoundingClientRect(); return [r.top, r.bottom, innerHeight]; })()")
    check(box[0] >= 52 and box[1] <= box[2], f"the flyout is inside the window {box}")
    # unsaved changes: a page picked in a flyout goes through the same guard
    pg.evaluate("() => { ZxUI.unsaved.register({id: 'navsmoke', isDirty: () => true, owner: document.querySelector('#setroot > *')}); }")   # not the unregister function: Playwright would call it
    pg.click("#group-advanced a.item[tag=iface]"); pg.wait_for_timeout(500)
    got = [pg.evaluate("location.hash"), pg.locator("text=Leave without saving?").count()]
    check(got == ["#setroot", 1], f"unsaved work is asked about before leaving {got}")
    check(not pg.errors, f"no page errors {pg.errors[:3]}")
    ctx.close()

    ctx, pg = open_page(b, width=1024, height=768, rail=True, touch=True)
    head_sites = head % "certs"
    pg.tap(head_sites); pg.wait_for_timeout(300)
    check(pg.evaluate(FLY, "certs"), "a tap opens the flyout")
    pg.tap(head_sites); pg.wait_for_timeout(300)
    check(not pg.evaluate(FLY, "certs"), "a second tap closes it")
    pg.tap(head_sites); pg.wait_for_timeout(300)
    pg.tap("#group-certs a.item[tag=acme]"); pg.wait_for_timeout(600)
    check(pg.evaluate("location.hash") == "#acme" and not pg.evaluate(FLY, "certs"), "a tap opens a page and closes the flyout")
    check(pg.evaluate(OVERFLOW) <= 1, "the rail does not scroll")
    ctx.close()
    b.close()

print("%d finding(s)" % len(fails))
sys.exit(1 if fails else 0)
