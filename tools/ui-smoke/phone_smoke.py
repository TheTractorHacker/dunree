"""Phone mode scenario: Phone home, the bottom bar, cards instead of tables, the site editor as a full-screen sheet, safe areas.
exec()'d by smoke.py (namespace: fail, current, args, os, json, check_horizontal); run alone with --phone-only (phone_run.sh).

Devices are Chromium contexts with is_mobile / has_touch / device scale factor and a phone user agent (S26 Ultra Chrome about 412x915,
a 360x800 Android, iPhone 390x844 and 430x932 with the iOS Safari user agent, phones held sideways 915x412 and 844x390, the 748 / 749
boundary and the 1366 desktop). WebKit is not installed here, so the iPhone runs use Chromium with the iPhone user agent: they prove
layout and script behaviour, NOT how Safari behaves (see docs/guides/use-on-your-phone.md for what only a real phone can prove).
It makes its own sites and removes them. Screenshots (both themes, every device) go to --out as phone-*.png."""

import re

PH_ANDROID = "Mozilla/5.0 (Linux; Android 15; SM-S938B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
PH_IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
PH_DEVICES = [
    # name, w, h, dpr, ua, landscape
    ("s26ultra", 412, 915, 3.5, PH_ANDROID, False),
    ("android360", 360, 800, 3, PH_ANDROID, False),
    ("iphone390", 390, 844, 3, PH_IPHONE, False),
    ("iphone430", 430, 932, 3, PH_IPHONE, False),
    ("s26land", 915, 412, 3.5, PH_ANDROID, True),
    ("iphone-land", 844, 390, 3, PH_IPHONE, True),
]
PH_SITES = [("phone-a.example.com", True, 100), ("phone-a-very-long-subdomain-name-for-the-phone-test.internal.example.org", True, 0), ("phone-off.example.com", False, 0)]

PH_SCROLLERS = """() => {
  const out = [];
  const open = document.querySelector('.zx-drawer__body');
  document.querySelectorAll('body *').forEach(e => {
    const cs = getComputedStyle(e);
    if (!/(auto|scroll)/.test(cs.overflowY + cs.overflowX)) return;
    if (e.offsetParent === null && cs.position !== 'fixed') return;
    const r = e.getBoundingClientRect(); if (r.width === 0 || r.height === 0) return;
    const v = e.scrollHeight > e.clientHeight + 1, h = e.scrollWidth > e.clientWidth + 1;
    if (!(v || h)) return;
    if (e.matches('.zx-drawer__body, .toolbar, .zx-drawer')) return;
    out.push((e.id ? '#' + e.id : e.tagName.toLowerCase()) + '.' + String(e.className).split(' ').slice(0, 2).join('.') + (h ? ' [x]' : '') + (v ? ' [y]' : ''));
  });
  return out;
}"""

PH_SMALL_TARGETS = """(sel) => {
  const bad = [];
  document.querySelectorAll(sel).forEach(e => {
    const cs = getComputedStyle(e);
    if (cs.visibility === 'hidden' || cs.display === 'none') return;
    const r = e.getBoundingClientRect(); if (r.width === 0 || r.height === 0) return;
    let w = r.width, h = r.height;
    if (e.matches('input.zx-switch')) { const l = e.closest('label'); if (l) { const q = l.getBoundingClientRect(); w = q.width; h = q.height; } }
    if (w < 43.5 || h < 43.5) bad.push((e.id ? '#' + e.id : e.tagName.toLowerCase() + '.' + String(e.className).split(' ')[0]) + ' ' + Math.round(w) + 'x' + Math.round(h) + ' "' + (e.textContent || e.getAttribute('aria-label') || '').trim().slice(0, 24) + '"');
  });
  return bad;
}"""


def phone_ui(pg, ctx):
    br = ctx.browser
    base = args.url

    def shot(p, name):
        p.screenshot(path=os.path.join(args.out, name), full_page=False)

    def post(p, url, data):
        return p.evaluate("""([u, d]) => new Promise(res => $.cjax({url: u, method: 'POST', data: d, success: r => res(r), error: x => res({error: 'HTTP ' + x.status}), dataType: 'json'}))""", [url, data])

    def new_phone(w, h, dpr=3, ua=PH_ANDROID, scheme="light", mobile=True, extra_init=None, routes=None, name="phone"):
        c = br.new_context(viewport={"width": w, "height": h}, device_scale_factor=dpr, is_mobile=mobile, has_touch=mobile, user_agent=ua if mobile else None,
                           color_scheme=scheme, reduced_motion="no-preference")
        c.add_init_script("window.__wake = 0; if (navigator.wakeLock) { navigator.wakeLock.request = () => { window.__wake++; return Promise.resolve({release() {}}); }; }")
        if extra_init:
            c.add_init_script(extra_init)
        p = c.new_page()
        tol = re.compile(r"status of (500|403|404)|HTTP (500|403)|ERR_FAILED|ERR_INTERNET|net::ERR|favicon|ERR_ABORTED")
        p.on("pageerror", lambda e: fail("pageerror", name + ": " + str(e)))
        p.on("console", lambda m: m.type == "error" and not tol.search(m.text) and fail("console.error", name + ": " + m.text))
        # the quick start page would be the landing page of an instance that has no rule yet: not what these scenarios are about
        p.route("**/api/quickstart", lambda r: r.fulfill(status=200, content_type="application/json", body='{"show":false,"dismissed":true}') if r.request.method == "GET" else r.continue_())
        if routes:
            routes(p)
        return c, p

    def open_home(p, hashv="#home"):
        p.goto(base + "/" + hashv, wait_until="networkidle")
        p.wait_for_selector("#phPage .ph-site, #phPage .ph-empty", timeout=15000)
        p.wait_for_timeout(500)

    # ------------------------------------------------------------------ fixtures: three sites made through the API
    current["page"] = "phone"
    basecfg = {"type": "host", "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false", "bpgtls": "false", "cred": "", "ssl": "false"}
    for host, on, rl in PH_SITES:
        post(pg, "/api/proxy/del", {"ep": host})
        if post(pg, "/api/proxy/add", dict(basecfg, rootname=host)) != "OK":
            fail("phone", "could not add " + host)
            return
        if rl:
            post(pg, "/api/proxy/edit", {"rootname": host, "rate": "true", "ratenum": str(rl)})
        if not on:
            post(pg, "/api/proxy/toggle", {"ep": host, "enable": "false"})
    glance_fixture = json.dumps({"Upstreams": [{"Name": PH_SITES[0][0], "URL": "http://127.0.0.1:9", "Online": False, "StatusCode": 502, "LatencyMs": 0},
                                               {"Name": PH_SITES[1][0], "URL": "http://127.0.0.1:9", "Online": True, "StatusCode": 200, "LatencyMs": 12}],
                                 "UpstreamsDown": [{"Name": PH_SITES[0][0], "URL": "http://127.0.0.1:9", "StatusCode": 502}], "BlockedToday": 37, "CertsExpiring": [{"Name": "old.example.com", "DaysLeft": 5}], "CertList": [], "Rates": {}, "AlertsRecent": []})

    def glance_route(p):
        p.route("**/api/stats/glance*", lambda r: r.fulfill(status=200, content_type="application/json", body=glance_fixture))

    try:
        if not os.environ.get("PHONE_SKIP_TO_NAV"):   # a shortcut for working on the later parts
            phone_devices(br, new_phone, open_home, shot, glance_route, pg, post)
            phone_home_flows(br, new_phone, open_home, shot, glance_route, pg, post, glance_fixture)
        phone_home_responsive(br, new_phone, shot, glance_route, pg, post, glance_fixture)
        if os.environ.get("PHONE_HOME_ONLY"):   # a shortcut for working on Home by window size
            return
        phone_navigation(br, new_phone, open_home, shot, glance_route, pg, post)
        phone_safe_areas(br, new_phone, open_home, shot, glance_route)
        phone_regressions(br, new_phone, open_home, shot, glance_route, pg, post)
    finally:
        for host, _, _ in PH_SITES:
            post(pg, "/api/proxy/del", {"ep": host})


def phone_devices(br, new_phone, open_home, shot, glance_route, pg, post):
    for (name, w, h, dpr, ua, land) in PH_DEVICES:
        for scheme in ("light", "dark"):
            tag = "%s-%s" % (name, scheme)
            current["page"] = "phone/" + tag
            c, p = new_phone(w, h, dpr, ua, scheme, routes=glance_route, name=tag)
            try:
                open_home(p)
                # first screen on a phone with no hash is Home
                if p.evaluate("location.hash") != "#home":
                    fail("phone-landing", "%s: landed on %s, expected #home" % (tag, p.evaluate("location.hash")))
                check_horizontal(p, tag)
                sc = p.evaluate(PH_SCROLLERS)
                if sc:
                    fail("phone-scroll", "%s: nested scrollers on Home: %s" % (tag, sc))
                small = p.evaluate(PH_SMALL_TARGETS, "#zxBottomNav button, #phPage button, #phPage a.ph-linkbtn, #phPage input.zx-switch, #phPage input[type=search]")
                if small:
                    fail("phone-targets", "%s: touch targets under 44px: %s" % (tag, small[:6]))
                nav = p.evaluate("""() => { const b = document.getElementById('zxBottomNav'); const r = b.getBoundingClientRect(); const cs = getComputedStyle(b);
                    return {top: r.top, bottom: r.bottom, left: r.left, right: r.right, w: r.width, h: r.height, vh: innerHeight, vw: innerWidth, disp: cs.display} }""")
                if nav["disp"] == "none":
                    fail("phone-nav", "%s: the bottom bar is not shown" % tag)
                elif not land:
                    if abs(nav["bottom"] - nav["vh"]) > 1:
                        fail("phone-nav", "%s: the bar's bottom edge %.1f is not the viewport bottom %d" % (tag, nav["bottom"], nav["vh"]))
                    # the last thing of the page scrolls above the bar
                    p.evaluate("window.scrollTo(0, document.documentElement.scrollHeight)")
                    p.wait_for_timeout(300)
                    last = p.evaluate("""() => { const kids = document.querySelectorAll('#phPage > *'); let b = 0; kids.forEach(k => { if (k.offsetParent !== null) b = Math.max(b, k.getBoundingClientRect().bottom); });
                        return {bottom: b, barTop: document.getElementById('zxBottomNav').getBoundingClientRect().top}; }""")
                    if last["bottom"] > last["barTop"] + 1:
                        fail("phone-nav", "%s: the last card is covered by the bar (%.0f > %.0f)" % (tag, last["bottom"], last["barTop"]))
                    p.evaluate("window.scrollTo(0, 0)")
                else:
                    if nav["left"] > 1 or nav["w"] > 100 or nav["h"] < nav["vh"] - 2:
                        fail("phone-nav", "%s: sideways, the bar must be a rail on the left edge (%s)" % (tag, nav))
                    tb = p.evaluate("document.querySelector('.menubar.zx-topbar').getBoundingClientRect().height")
                    if tb > 50:
                        fail("phone-nav", "%s: the top bar is %.0fpx high sideways, expected the slim 44px bar" % (tag, tb))
                if p.evaluate("getComputedStyle(document.getElementById('sidemenuBtn')).display") != "none":
                    fail("phone-nav", "%s: the burger at the top is still there" % tag)
                shot(p, "phone-%s-home.png" % tag)
                # the More sheet: the whole menu, inside the screen, one scroller (the sheet)
                p.click("#zxBottomNav [data-key=more]")
                p.wait_for_timeout(400)
                m = p.evaluate("""() => { const t = document.querySelector('.toolbar'); const r = t.getBoundingClientRect(); return {bottom: r.bottom, top: r.top, vh: innerHeight, h: r.height, shown: r.height > 0, items: document.querySelectorAll('#mainmenu a.item[tag]').length} }""")
                if not m["shown"] or m["bottom"] > m["vh"] + 1 or m["h"] > m["vh"] * 0.93:
                    fail("phone-more", "%s: the More sheet is not a bottom sheet inside the screen: %s" % (tag, m))
                small = p.evaluate(PH_SMALL_TARGETS, ".toolbar .menugroup-header, .toolbar .zx-more-head__close")
                if small:
                    fail("phone-targets", "%s: More sheet targets under 44px: %s" % (tag, small[:4]))
                shot(p, "phone-%s-more.png" % tag)
                p.keyboard.press("Escape")
                p.wait_for_timeout(300)
                if p.evaluate("document.body.classList.contains('zx-more-open')"):
                    fail("phone-more", "%s: Escape does not close the More sheet" % tag)
                # the quick rate limit sheet
                host = PH_SITES[0][0]
                p.click('.ph-site[data-host="%s"] .ph-limit' % host)
                p.wait_for_selector(".ph-sheet--limit", timeout=4000)
                p.wait_for_timeout(300)
                lm = p.evaluate("""() => { const r = document.querySelector('.ph-sheet--limit').getBoundingClientRect(); return {bottom: r.bottom, vh: innerHeight, top: r.top} }""")
                if lm["bottom"] > lm["vh"] + 1 or lm["top"] < 0:
                    fail("phone-sheet", "%s: the limit sheet does not fit the screen: %s" % (tag, lm))
                small = p.evaluate(PH_SMALL_TARGETS, ".ph-sheet--limit button, .ph-sheet--limit input:not([type=checkbox])")
                if small:
                    fail("phone-targets", "%s: limit sheet targets under 44px: %s" % (tag, small[:6]))
                shot(p, "phone-%s-limit.png" % tag)
                p.keyboard.press("Escape")
            finally:
                c.close()

    # the 748 / 749 boundary and the desktop
    for (w, mobile, want_bar) in ((748, False, True), (749, False, False), (1366, False, False)):
        current["page"] = "phone/boundary-%d" % w
        c, p = new_phone(w, 900, 1, PH_ANDROID, "light", mobile=mobile, routes=glance_route, name="w%d" % w)
        try:
            p.goto(args.url + "/", wait_until="networkidle")
            p.wait_for_selector("#mainmenu .item", state="attached")
            p.wait_for_timeout(800)
            shown = p.evaluate("getComputedStyle(document.getElementById('zxBottomNav')).display !== 'none'")
            if shown != want_bar:
                fail("phone-boundary", "width %d: bottom bar shown=%s, expected %s" % (w, shown, want_bar))
            h = p.evaluate("location.hash")
            if w >= 749 and h != "#home":
                fail("phone-landing", "width %d (desktop): landed on %s, expected #home" % (w, h))
            if w == 748 and h != "#home":
                fail("phone-landing", "width 748: landed on %s, expected #home" % h)
            check_horizontal(p, "w%d" % w)
            if w >= 749:
                mt = p.evaluate("getComputedStyle(document.getElementById('mainmenu')).marginTop")
                if mt != "0px":
                    fail("phone-desktop", "width %d: the page menu starts %s lower than before (the hidden More header must not change the desktop layout)" % (w, mt))
            if w == 1366 and p.evaluate("getComputedStyle(document.getElementById('sidemenuBtn')).display") != "none":
                fail("phone-boundary", "desktop shows the burger")
        finally:
            c.close()
    # Home on a computer is the dashboard (details in phone_home_responsive): here only that it is reachable and has no phone note
    current["page"] = "phone/desktop-home"
    c, p = new_phone(1366, 800, 1, PH_ANDROID, "light", mobile=False, routes=glance_route, name="desk")
    try:
        p.goto(args.url + "/#home", wait_until="networkidle")
        p.wait_for_selector("#phPage [data-host]", timeout=15000)
        r = p.evaluate("""() => ({mode: document.querySelector('#phPage').dataset.mode, note: !!document.querySelector('.ph-desktopnote'), menu: !!document.querySelector('#mainmenu [data-tag=home], #mainmenu .item[tag=home]') || document.getElementById('mainmenu').textContent.includes('Home')})""")
        if r["mode"] != "desktop" or r["note"] or not r["menu"]:
            fail("phone-home", "on a desktop window Home must be the dashboard, reachable from the menu, without the phone note (%s)" % r)
        shot(p, "phone-desktop-home.png")
    finally:
        c.close()


def phone_home_flows(br, new_phone, open_home, shot, glance_route, pg, post, glance_fixture):
    host_on, host_long, host_off = PH_SITES[0][0], PH_SITES[1][0], PH_SITES[2][0]
    current["page"] = "phone/home-flows"
    seen = []
    toggle_fail = {"on": False}
    me = json.dumps({"ip": "203.0.113.9", "direct": "203.0.113.9"})
    blocked = json.dumps({"items": [
        {"seq": 901, "t": 1700000000, "ip": "198.51.100.20", "country": "DE", "host": host_on, "reason": "ratelimit", "ref": "AAAA1111"},
        {"seq": 902, "t": 1700000000, "ip": "10.8.0.5", "country": "", "host": host_on, "reason": "blacklist", "ref": "BBBB2222"},
        {"seq": 903, "t": 1700000000, "ip": "203.0.113.9", "country": "NL", "host": host_on, "reason": "waf", "ref": "CCCC3333"},
        {"seq": 904, "t": 1700000000, "ip": "198.51.100.77", "country": "FR", "host": host_on, "reason": "bot", "ref": "DDDD4444"}], "total": 4})
    allow_fix = {"canFix": True, "fixes": [{"id": "access-ip-allow", "label": "Allow 198.51.100.20 in Default", "preview": "After this: 198.51.100.20 is on the allow list of Default. Other addresses unchanged.", "previewId": "pv1"}]}

    def routes(p):
        glance_route(p)
        p.route("**/api/info/myaddress*", lambda r: r.fulfill(status=200, content_type="application/json", body=me))
        p.route("**/api/blocked/list*", lambda r: r.fulfill(status=200, content_type="application/json", body=blocked))
        def explain(r):
            seq = re.search(r"seq=(\d+)", r.request.url).group(1)
            body = json.dumps(allow_fix) if seq == "901" else json.dumps({"canFix": False, "fixes": []})
            r.fulfill(status=200, content_type="application/json", body=body)
        p.route("**/api/blocked/explain*", explain)
        def fix(r):
            seen.append(("fix", r.request.post_data))
            r.fulfill(status=200, content_type="application/json", body='{"undoToken":"tok-1","label":"Allow 198.51.100.20"}')
        p.route("**/api/blocked/fix*", fix)
        def undo(r):
            seen.append(("undo", r.request.post_data))
            r.fulfill(status=200, content_type="application/json", body='{"ok":true}')
        p.route("**/api/blocked/undo*", undo)
        def toggle(r):
            seen.append(("toggle", r.request.post_data, r.request.headers.get("x-csrf-token", "")))
            if toggle_fail["on"]:
                r.fulfill(status=500, content_type="application/json", body='{"error":"unable to save updated rule"}')
            else:
                r.continue_()
        p.route("**/api/proxy/toggle*", toggle)
        p.route("**/api/blacklist/ip/*", lambda r: (seen.append(("blacklist", r.request.url.split("/")[-1], r.request.post_data)), r.fulfill(status=200, content_type="application/json", body='"OK"')))

    c, p = new_phone(412, 915, 3.5, PH_ANDROID, "light", routes=routes, name="home-flows")
    try:
        open_home(p)
        # health numbers match the fixture: 2 sites on, one down (phone-a), blocked today 37, one certificate warning
        # (beta.19: the "Sites up" tile moved into the verdict card: a site that does not answer is the first thing it asks for)
        blk_t = p.inner_text("#phTileBlocked .ph-tile__num")
        if blk_t != "37":
            fail("phone-home", "the blocked number does not match the fixture: %s" % blk_t)
        more = p.locator("#phNeedsMore")
        if more.count() and more.is_visible():
            more.click()
            p.wait_for_timeout(200)
        need_txt = p.inner_text("#phNeedsList").lower()
        if "phone-a.example.com is not answering" not in need_txt:
            fail("phone-home", "the verdict card does not name the site that is down: %s" % need_txt[:200])
        if "certificate" not in need_txt:
            fail("phone-home", "the expiring certificate is missing from the verdict card")
        # the long host name wraps and is fully readable
        card = p.locator('.ph-site[data-host="%s"]' % host_long)
        if host_long not in card.inner_text().replace("\n", ""):
            fail("phone-home", "a long host name is cut")
        # search filters, 100 ms debounce
        p.fill("#phSearch", "phone-off")
        p.wait_for_timeout(400)
        names = p.evaluate("[...document.querySelectorAll('#phSiteList .ph-site:not(.ph-site--root)')].map(e => e.dataset.host)")
        if names != [host_off]:
            fail("phone-home", "search did not filter to the matching site: %s" % names)
        p.fill("#phSearch", "")
        p.wait_for_timeout(300)
        # the default site is shown and has no switch
        root = p.locator("#phSiteList .ph-site--root")
        if root.count() != 1 or root.locator("input").count() != 0:
            fail("phone-home", "the default site card must exist without a switch")
        # the down site's button opens its editor
        p.locator('#phNeedsList [data-need="sites-down"] button', has_text="Open site").click()
        p.wait_for_selector(".zx-drawer, .hrp-nav", timeout=8000)
        p.keyboard.press("Escape")
        p.wait_for_timeout(300)
        # the editor opens on the Sites page; Home is where the next steps live
        p.evaluate("openTabById('home')")
        p.wait_for_selector("#phPage .ph-site", state="visible", timeout=8000)
        # --- switching a site on: one request with the right body and the CSRF header
        seen.clear()
        sw = p.locator('.ph-site[data-host="%s"] input.zx-switch' % host_off)
        sw.dispatch_event("click")
        p.wait_for_timeout(700)
        t = [s for s in seen if s[0] == "toggle"]
        if len(t) != 1 or "ep=" not in t[0][1] or "enable=true" not in t[0][1] or not t[0][2]:
            fail("phone-toggle", "turning a site on must send ONE toggle with ep, enable=true and the CSRF header: %s" % t)
        # --- switching off asks first
        seen.clear()
        sw = p.locator('.ph-site[data-host="%s"] input.zx-switch' % host_off)
        sw.dispatch_event("click")
        p.wait_for_selector(".ph-sheet--confirm", timeout=3000)
        txt = p.inner_text(".ph-sheet--confirm")
        if "Visitors will see an error until you turn it back on" not in txt:
            fail("phone-toggle", "the turn-off question lacks the warning: %s" % txt)
        if txt.count(host_off) != 1:
            fail("phone-toggle", "the turn-off question names the site twice (title and text): %s" % txt)
        shot(p, "phone-confirm-off.png")
        p.click(".ph-sheet--confirm .zx-btn--secondary")
        p.wait_for_timeout(400)
        if any(s[0] == "toggle" for s in seen) or not p.locator('.ph-site[data-host="%s"] input.zx-switch' % host_off).is_checked():
            fail("phone-toggle", "Cancel must leave the site on and send nothing")
        # --- a failed toggle flips back and shows the server message
        toggle_fail["on"] = True
        p.locator('.ph-site[data-host="%s"] input.zx-switch' % host_off).dispatch_event("click")
        p.wait_for_selector(".ph-sheet--confirm")
        p.click(".ph-sheet--confirm .zx-btn--danger")
        p.wait_for_timeout(900)
        if not p.locator('.ph-site[data-host="%s"] input.zx-switch' % host_off).is_checked():
            fail("phone-toggle", "after a failed toggle the switch must flip back")
        if "unable to save updated rule" not in p.inner_text(".zx-toasts"):
            fail("phone-toggle", "the server message is not shown after a failed toggle")
        toggle_fail["on"] = False
        # put it back off for real (confirm sheet, real request)
        p.locator('.ph-site[data-host="%s"] input.zx-switch' % host_off).dispatch_event("click")
        p.wait_for_selector(".ph-sheet--confirm")
        p.click(".ph-sheet--confirm .zx-btn--danger")
        p.wait_for_timeout(800)

        # --- rate limit: only rootname / rate / ratenum (/ rateburst) change, everything else is untouched
        def detail():
            return p.evaluate("""h => fetch('/api/proxy/detail?type=host&epname=' + encodeURIComponent(h)).then(r => r.json())""", host_on)
        before = detail()
        p.click('.ph-site[data-host="%s"] .ph-limit' % host_on)
        p.wait_for_selector(".ph-sheet--limit")
        for bad, expect in (("0", "at least 1"), ("-1", "whole number"), ("1000000000", "at most"), ("abc", "whole number")):
            p.fill("#phLimitNum", bad)
            p.wait_for_timeout(120)
            msg = p.inner_text("#phLimitErr")
            if expect not in msg or not p.locator("#phLimitSave").is_disabled():
                fail("phone-limit", "%r should be refused with a plain message containing %r, got %r (save disabled=%s)" % (bad, expect, msg, p.locator("#phLimitSave").is_disabled()))
        p.fill("#phLimitNum", "42")
        p.click("#phLimitSave")
        try:
            p.wait_for_selector(".zx-toasts >> text=Limit saved", timeout=15000)  # the answer of the save, however long it takes
        except Exception:
            pass  # the checks below say what is missing
        p.wait_for_timeout(200)
        after = detail()
        keys_changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        if after.get("RateLimit") != 42 or not after.get("RequireRateLimit"):
            fail("phone-limit", "the limit was not saved: %s" % {k: after.get(k) for k in ("RequireRateLimit", "RateLimit")})
        if set(keys_changed) - {"RateLimit"}:
            fail("phone-limit", "the quick limit changed more than the limit: %s" % keys_changed)
        if "42/s" not in p.inner_text('.ph-site[data-host="%s"] .ph-limit' % host_on):
            fail("phone-limit", "the card chip did not update to 42/s")
        if "Limit saved for " + host_on not in p.inner_text(".zx-toasts"):
            fail("phone-limit", "no 'Limit saved' toast")
        post(p, "/api/proxy/edit", {"rootname": host_on, "rate": "true", "ratenum": "100"})

        # --- blocked: cards, Allow with preview + Undo, Block with Undo, the guards
        cards = p.locator("#phBlockedList .ph-blk")
        if cards.count() != 4:
            fail("phone-blocked", "expected 4 blocked cards, got %d" % cards.count())
        p.wait_for_timeout(500)
        if p.locator('.ph-blk[data-seq="902"] .ph-blk__allow').count() != 0 or "Open details" not in p.inner_text('.ph-blk[data-seq="902"]'):
            fail("phone-blocked", "an entry without an allow fix must show Open details instead of Allow")
        seen.clear()
        p.click('.ph-blk[data-seq="901"] .ph-blk__allow')
        p.wait_for_selector(".ph-sheet--confirm")
        if "198.51.100.20 is on the allow list of Default" not in p.inner_text(".ph-sheet--confirm"):
            fail("phone-blocked", "the Allow sheet must show the server's preview text")
        shot(p, "phone-allow.png")
        p.click(".ph-sheet--confirm .zx-btn--primary")
        p.wait_for_selector(".zx-toast__undo", timeout=3000)
        fx = [s for s in seen if s[0] == "fix"]
        if len(fx) != 1 or "access-ip-allow" not in fx[0][1] or "pv1" not in fx[0][1]:
            fail("phone-blocked", "the fix request is wrong: %s" % fx)
        p.click(".zx-toast__undo")
        p.wait_for_timeout(500)
        if not [s for s in seen if s[0] == "undo" and "tok-1" in s[1]]:
            fail("phone-blocked", "Undo did not send the undo token")
        seen.clear()
        p.click('.ph-blk[data-seq="904"] .ph-blk__block')
        p.wait_for_selector(".ph-sheet--confirm")
        p.click(".ph-sheet--confirm .zx-btn--danger")
        p.wait_for_selector(".zx-toast__undo", timeout=3000)
        bl = [s for s in seen if s[0] == "blacklist"]
        if len(bl) != 1 or bl[0][1] != "add" or "198.51.100.77" not in bl[0][2] or "default" not in bl[0][2]:
            fail("phone-blocked", "Block must add the address to the default rule: %s" % bl)
        p.click(".zx-toast__undo")
        p.wait_for_timeout(500)
        if not [s for s in seen if s[0] == "blacklist" and s[1] == "remove"]:
            fail("phone-blocked", "Undo of Block did not remove the address")
        # private range: a second, plainer warning
        seen.clear()
        p.click('.ph-blk[data-seq="902"] .ph-blk__block')
        p.wait_for_selector(".ph-sheet--confirm")
        if "inside your own network" not in p.inner_text(".ph-sheet--confirm"):
            fail("phone-blocked", "a private address needs the 'inside your own network' warning")
        p.click(".ph-sheet--confirm .zx-btn--secondary")
        p.wait_for_selector(".ph-sheet--confirm", state="detached")   # the sheet leaves with a short animation
        # own address: refused
        p.click('.ph-blk[data-seq="903"] .ph-blk__block')
        p.wait_for_selector(".ph-sheet--confirm")
        if "This is you" not in p.inner_text(".ph-sheet--confirm"):
            fail("phone-blocked", "Block on your own address must say 'This is you'")
        p.click(".ph-sheet--confirm .zx-btn--secondary")
        p.wait_for_timeout(300)
        if any(s[0] == "blacklist" for s in seen):
            fail("phone-blocked", "your own address or a cancelled block was sent to the server")
        shot(p, "phone-blocked.png")
    finally:
        c.close()

    # --- a read-only account: everything off, with the words
    current["page"] = "phone/viewer"
    def viewer_routes(p):
        glance_route(p)
        p.route("**/api/auth/role*", lambda r: r.fulfill(status=200, content_type="application/json", body='"viewer"'))
        p.route("**/api/updater/badge*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"auto_check":true,"update_available":true,"latest":"v9.9.9","current":"v1.0.0"}'))
    c, p = new_phone(412, 915, 3, PH_ANDROID, "light", routes=viewer_routes, name="viewer")
    try:
        open_home(p)
        p.wait_for_timeout(600)
        dis = p.evaluate("""() => ({sw: [...document.querySelectorAll('#phSiteList input.zx-switch')].every(e => e.disabled), lim: [...document.querySelectorAll('#phSiteList .ph-limit')].every(e => e.disabled), note: document.getElementById('phReadonly').hidden, upd: document.getElementById('phUpdate').hidden})""")
        if not dis["sw"] or not dis["lim"] or dis["note"] or not dis["upd"]:
            fail("phone-viewer", "a read-only account must see disabled controls, the read-only text and no update banner: %s" % dis)
        if "Your account is read-only." not in p.inner_text("#phPage"):
            fail("phone-viewer", "the read-only text is missing")
    finally:
        c.close()

    phone_update_flow(br, new_phone, open_home, shot, glance_route)


def phone_update_flow(br, new_phone, open_home, shot, glance_route):
    status = {"i": 0, "mode": "ok"}
    started = []

    def routes(p):
        glance_route(p)
        p.route("**/api/updater/badge*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"auto_check":true,"update_available":true,"latest":"v9.9.9","current":"v1.0.0"}'))
        def info(r):
            blocked = "Docker installs update by pulling a new image." if status["mode"] == "blocked" else ""
            r.fulfill(status=200, content_type="application/json", body=json.dumps({"settings": {"backup_first": True}, "preflight": {"app_blocked": blocked, "rollback_available": status["mode"] == "fail"}, "current": {"version": "9.9.9" if status["i"] > 99 else "1.0.0", "tag": "v9.9.9" if status["i"] > 99 else "v1.0.0"}, "status": {"state": "idle"}}))
        p.route("**/api/updater/info*", info)
        def start(r):
            started.append(r.request.post_data)
            status["i"] = 0
            r.fulfill(status=200, content_type="application/json", body='{"ok":true}')
        p.route("**/api/updater/start*", start)
        def st(r):
            status["i"] += 1
            i = status["i"]
            if status["mode"] == "fail" and i >= 3:
                r.fulfill(status=200, content_type="application/json", body='{"state":"failed","op":"app","stage":"Downloading","error":"download failed: connection reset"}')
            elif i <= 2:
                r.fulfill(status=200, content_type="application/json", body='{"state":"running","op":"app","stage":"Downloading dunree","done":1000,"total":2000}')
            elif i <= 5:
                r.abort("connectionrefused")   # the restart gap: the poll fails three times
            else:
                status["i"] = 100
                r.fulfill(status=200, content_type="application/json", body='{"state":"idle"}')
        p.route("**/api/updater/status*", st)

    for mode in ("ok", "fail", "blocked"):
        current["page"] = "phone/update-" + mode
        status["mode"] = mode
        status["i"] = 0
        del started[:]
        c, p = new_phone(412, 915, 3, PH_ANDROID, "light", routes=routes, name="update-" + mode)
        try:
            open_home(p)
            p.wait_for_selector("#phUpdate:not([hidden]) #phUpdateNow", timeout=6000)
            if "9.9.9" not in p.inner_text("#phUpdate"):
                fail("phone-update", "the update banner does not name the version")
            if mode == "ok":
                shot(p, "phone-update-banner.png")
            p.click("#phUpdateNow")
            p.wait_for_selector("#phUpdateGo", timeout=5000)
            if mode == "blocked":
                if not p.locator("#phUpdateGo").is_disabled() or "Docker installs update" not in p.inner_text(".ph-sheet--full"):
                    fail("phone-update", "AppBlocked: the button must be off and the reason shown")
                p.wait_for_timeout(500)
                shot(p, "phone-update-blocked.png")
                continue
            p.wait_for_timeout(500)   # the sheet slides in: no picture of a half-faded panel
            shot(p, "phone-update-sheet.png")
            p.click("#phUpdateGo")
            p.wait_for_selector(".ph-sheet--confirm")
            if "Dunree will restart for a few seconds" not in p.inner_text(".ph-sheet--confirm"):
                fail("phone-update", "the confirm sheet lacks the restart sentence")
            p.click(".ph-sheet--confirm .zx-btn--primary")
            p.wait_for_selector("#phSteps .up-step", timeout=5000)
            if not started or "action=app" not in started[0] or "confirm=true" not in started[0]:
                fail("phone-update", "start request wrong: %s" % started)
            if p.evaluate("window.__wake") < 1:
                fail("phone-update", "the screen wake lock was not requested")
            if mode == "ok":
                saw_restart = False
                for _ in range(60):
                    t = p.inner_text("#phProgressMsg") if p.locator("#phProgressMsg").count() else ""
                    if "Restarting" in t:
                        saw_restart = True
                        shot(p, "phone-update-restart.png")
                    if t.startswith("Updated to"):
                        break
                    p.wait_for_timeout(300)
                if not saw_restart:
                    fail("phone-update", "the restart gap must show 'Restarting...' (not an error)")
                if not p.inner_text("#phProgressMsg").startswith("Updated to 9.9.9"):
                    fail("phone-update", "no 'Updated to 9.9.9' at the end: %s" % p.inner_text("#phProgressMsg"))
            else:
                p.wait_for_function("document.getElementById('phProgressMsg').textContent.includes('connection reset')", timeout=15000)
                # the failure text comes first; the Roll back button follows after the page asked /api/updater/info (not a race for the test)
                try:
                    p.wait_for_selector(".ph-sheet--full .zx-drawer__foot .zx-btn:has-text('Roll back')", timeout=8000)
                except Exception:
                    fail("phone-update", "a failed update with rollback available must offer Roll back")
                if p.locator(".ph-sheet--full .zx-drawer__foot .zx-btn", has_text="Roll back").count() != 1:
                    fail("phone-update", "exactly one Roll back button expected")
                shot(p, "phone-update-failed.png")
        finally:
            c.close()


def phone_navigation(br, new_phone, open_home, shot, glance_route, pg, post):
    current["page"] = "phone/navigation"
    c, p = new_phone(390, 780, 3, PH_IPHONE, "light", routes=glance_route, name="nav")
    try:
        open_home(p)
        def cur():
            return p.evaluate("(document.querySelector('#zxBottomNav [aria-current=page]') || {dataset: {}}).dataset.key || ''")
        if cur() != "home":
            fail("phone-nav", "Home is not marked on Home (%s)" % cur())
        p.click("#zxBottomNav [data-key=sites]")
        p.wait_for_timeout(600)
        if cur() != "sites" or p.evaluate("location.hash") != "#httprp":
            fail("phone-nav", "Sites: marked %s, hash %s" % (cur(), p.evaluate("location.hash")))
        p.click("#zxBottomNav [data-key=security]")
        p.wait_for_timeout(600)
        if cur() != "security":
            fail("phone-nav", "Security is not marked (%s)" % cur())
        p.click("#zxBottomNav [data-key=blocked]")
        p.wait_for_timeout(900)
        if cur() != "blocked":
            fail("phone-nav", "Blocked is not marked on the Blocked view (%s)" % cur())
        shot(p, "phone-navigation-blocked.png")
        p.go_back()
        p.wait_for_timeout(700)
        if cur() not in ("security", "more"):
            fail("phone-nav", "after Back the bar still says %s" % cur())
        p.evaluate("openTabById('utm')")
        p.wait_for_timeout(500)
        if cur() != "more":
            fail("phone-nav", "a page that is not on the bar must mark More (%s)" % cur())
        # More lists every page; the filter and the recent list keep working
        p.click("#zxBottomNav [data-key=more]")
        p.wait_for_timeout(300)
        tags = p.evaluate("ZxNav.pages().map(x => x.tag)")
        missing = [t for t in tags if p.locator('#mainmenu a.item[tag="%s"]' % t).count() == 0]
        if missing:
            fail("phone-more", "pages missing from the More sheet: %s" % missing)
        p.fill("#navFilterInput", "cert")
        p.wait_for_timeout(300)
        p.click(".zx-more-head__close")
        p.click("#zxBottomNav [data-key=more]")
        p.wait_for_timeout(300)
        if p.input_value("#navFilterInput") != "cert":
            fail("phone-more", "the menu filter text is lost when the sheet is closed and reopened")
        p.fill("#navFilterInput", "")
        p.wait_for_timeout(200)
        p.click('.toolbar .menugroup-header[data-group="certs"]')
        p.wait_for_timeout(300)
        p.click('#mainmenu a.item[tag="acme"]')
        p.wait_for_timeout(600)
        if p.evaluate("document.body.classList.contains('zx-more-open')") or p.evaluate("location.hash") != "#acme":
            fail("phone-more", "choosing a page must close the sheet and open it")
        p.click("#zxBottomNav [data-key=more]")
        p.wait_for_timeout(300)
        if "TLS" not in p.text_content("#group-recent") and "ACME" not in p.text_content("#group-recent"):
            fail("phone-more", "the recent list does not show the page just opened: %s" % p.text_content("#group-recent"))
        # the Back button closes the sheet, it does not leave the page
        h = p.evaluate("location.hash")
        p.go_back()
        p.wait_for_timeout(500)
        if p.evaluate("document.body.classList.contains('zx-more-open')") or p.evaluate("location.hash") != h:
            fail("phone-back", "Back with the More sheet open must close only the sheet (hash %s -> %s)" % (h, p.evaluate("location.hash")))
        # the bar steps aside while the keyboard is open (simulated: the visible height shrinks while a field has the focus)
        p.evaluate("openTabById('home')")
        p.wait_for_timeout(600)
        p.focus("#phSearch")
        p.evaluate("""() => { const vv = window.visualViewport; Object.defineProperty(vv, 'height', {configurable: true, get: () => 420}); vv.dispatchEvent(new Event('resize')); }""")
        p.wait_for_timeout(400)
        if "hidden" != p.evaluate("getComputedStyle(document.getElementById('zxBottomNav')).visibility"):
            fail("phone-nav", "the bar must hide while the keyboard is open")
        p.evaluate("""() => { delete window.visualViewport.height; window.visualViewport.dispatchEvent(new Event('resize')); document.activeElement.blur(); }""")
        p.wait_for_timeout(400)
        if p.evaluate("getComputedStyle(document.getElementById('zxBottomNav')).visibility") != "visible":
            fail("phone-nav", "the bar must come back when the keyboard closes")
        # long translated labels: German, nothing clipped
        p.evaluate("i18n.setLanguage('de')")
        p.wait_for_timeout(1500)
        clip = p.evaluate("[...document.querySelectorAll('.zx-bottomnav__label')].filter(l => l.scrollWidth > l.clientWidth + 1).map(l => l.textContent)")
        if clip:
            fail("phone-nav", "bar labels clipped in German: %s" % clip)
        shot(p, "phone-nav-german.png")
        p.evaluate("i18n.setLanguage('en')")
        p.wait_for_timeout(800)
        # every page opens at this width without sideways scrolling
        for t in p.evaluate("ZxNav.pages().map(x => x.tag).filter(t => t !== 'qstart')"):
            current["page"] = "phone/page-" + t
            p.evaluate("t => openTabById(t)", t)
            p.wait_for_timeout(450)
            check_horizontal(p, "iphone390/" + t)
        current["page"] = "phone/navigation"
    finally:
        c.close()

    # tables are cards at 390, 600 and 748 (a row is a block, or a grid for the rebuilt pages); no legacy wrapper scrolls sideways
    for w in (390, 600, 748):
        c, p = new_phone(w, 900, 2, PH_ANDROID, "light", mobile=(w < 600), routes=glance_route, name="cards%d" % w)
        try:
            p.goto(base_url(p) + "/", wait_until="networkidle")
            p.wait_for_selector("#mainmenu .item", state="attached")
            for t in ("httprp", "access", "cert", "redirectset", "utm", "vdir", "stats", "visitors"):
                current["page"] = "phone/cards-%d-%s" % (w, t)
                p.evaluate("t => openTabById(t)", t)
                p.wait_for_timeout(900)
                bad = p.evaluate("""() => [...document.querySelectorAll('.functiontab:not([style*="display: none"]) table.zx-table')].filter(t => t.offsetParent !== null && t.querySelector('tbody tr') && !['block', 'grid'].includes(getComputedStyle(t.querySelector('tbody tr')).display)).length""")
                if bad:
                    fail("phone-cards", "%d px: %d table(s) on %s are not cards" % (w, bad, t))
                sc = p.evaluate(PH_SCROLLERS)
                sc = [s for s in sc if "[x]" in s]
                if sc:
                    fail("phone-cards", "%d px, %s: sideways scroller: %s" % (w, t, sc))
                check_horizontal(p, "cards%d/%s" % (w, t))
            if w == 600:
                p.evaluate("openTabById('httprp')")
                p.wait_for_timeout(700)
                shot(p, "phone-cards-600-httprp.png")
        finally:
            c.close()

    # site editor: a full-screen sheet with one scroller, Save bar in reach, the bar out of the way, Back asks before discarding
    for (w, h, land) in ((390, 780, False), (844, 390, True)):
        tag = "editor-%dx%d" % (w, h)
        current["page"] = "phone/" + tag
        c, p = new_phone(w, h, 3, PH_IPHONE, "light", routes=glance_route, name=tag)
        try:
            p.goto(args.url + "/#httprp", wait_until="networkidle")
            p.wait_for_selector("#httpProxyTable", state="attached")
            p.wait_for_timeout(900)
            host = PH_SITES[0][0]
            p.evaluate("""x => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => { initHttpProxyRuleEditorModal(l.filter(e => e.RootOrMatchingDomain === x)[0]); })""", host)
            p.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=10000)
            p.wait_for_timeout(1500)
            if p.evaluate("getComputedStyle(document.getElementById('zxBottomNav')).visibility") != "hidden":
                fail("phone-editor", "%s: the bottom bar must be hidden while the editor is open" % tag)
            r = p.evaluate("""() => { const m = document.getElementById('httprpEditModal').getBoundingClientRect(); return {w: m.width, h: m.height, vw: innerWidth, vh: innerHeight} }""")
            if r["w"] < r["vw"] - 1 or r["h"] < r["vh"] - 1:
                fail("phone-editor", "%s: the editor is not full screen: %s" % (tag, r))
            check_horizontal(p, tag)
            p.click("#httprpEditModal button:has-text('Advanced')")   # Easy mode has no section navigation
            p.wait_for_timeout(900)
            sc = [s for s in p.evaluate(PH_SCROLLERS) if "hrp-main" not in s and "httprpEditModal" not in s]
            if sc:
                fail("phone-editor", "%s: more than one scroller in the editor: %s" % (tag, sc))
            frames = p.evaluate("""() => [...document.querySelectorAll('#httprpEditModal iframe.wrapper_frame')].filter(f => f.offsetParent !== null && f.closest('[data-hrp-card]')).map(f => { try { const d = f.contentDocument; return d.documentElement.scrollHeight > f.clientHeight + 4; } catch (e) { return false; } })""")
            if any(frames):
                fail("phone-editor", "%s: an embedded editor has a scrollbar of its own" % tag)
            nav_items = p.evaluate("[...document.querySelectorAll('#httprpEditModal .hrp-nav__item')].filter(e => e.offsetParent !== null).map(e => { const r = e.getBoundingClientRect(); return [r.left >= 0 && r.right <= innerWidth, r.height >= 43.5]; })")
            if not nav_items or not all(a and b for a, b in nav_items):
                fail("phone-editor", "%s: the section navigation is not fully reachable (%s)" % (tag, nav_items))
            shot(p, "phone-%s.png" % tag)
            # a change shows the Save bar inside the screen
            # a real tap, as a person does it: the editor stops re-reading late loaded values once the user touches a control
            # (a scripted element.click() has no pointer events, so a late ajax answer could re-baseline and swallow the change)
            p.evaluate("HrpEditor.setMode('advanced')")   # the Load balancing card shows in Easy mode only once it has non-default settings
            p.click("#httprpEditModal #hrpTab-upstreams")
            p.wait_for_timeout(300)
            p.locator('#httprpEditModal .ui.checkbox:has(input[name$="UseStickySession"])').click()
            p.wait_for_timeout(700)
            sb = p.evaluate("""() => { const b = document.querySelector('#httprpEditModal .zx-savebar:not([hidden])'); if (!b) return null; const r = b.getBoundingClientRect(); return {bottom: r.bottom, vh: innerHeight, h: r.height}; }""")
            if not sb or sb["bottom"] > sb["vh"] + 1:
                fail("phone-editor", "%s: the Save bar is not visible inside the screen: %s" % (tag, sb))
            # Back with unsaved changes asks; it does not silently close
            p.go_back()
            p.wait_for_timeout(900)
            if not p.evaluate("document.getElementById('httprpEditModalWrapper').offsetParent !== null"):
                fail("phone-editor", "%s: Back with unsaved changes closed the editor without asking" % tag)
            asked = p.locator("#confirmBox:visible, .zx-dialog:visible").count()
            if not asked:
                fail("phone-editor", "%s: Back with unsaved changes did not ask about discarding" % tag)
            small = p.evaluate(PH_SMALL_TARGETS, "#httprpEditModal .zx-savebar .zx-btn")
            if small:
                fail("phone-targets", "%s: Save bar buttons under 44px: %s" % (tag, small))
            shot(p, "phone-%s-savebar.png" % tag)
        finally:
            c.close()
    # without changes, Back closes the editor
    current["page"] = "phone/editor-back"
    c, p = new_phone(390, 780, 3, PH_IPHONE, "light", routes=glance_route, name="editor-back")
    try:
        p.goto(args.url + "/#httprp", wait_until="networkidle")
        p.wait_for_selector("#httpProxyTable", state="attached")
        p.wait_for_timeout(900)
        p.evaluate("""x => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => { initHttpProxyRuleEditorModal(l.filter(e => e.RootOrMatchingDomain === x)[0]); })""", PH_SITES[0][0])
        p.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=10000)
        p.wait_for_timeout(800)
        p.go_back()
        p.wait_for_timeout(900)
        if p.evaluate("document.getElementById('httprpEditModalWrapper').offsetParent !== null"):
            fail("phone-editor", "Back did not close an unchanged editor")
        if p.evaluate("location.hash") != "#httprp":
            fail("phone-editor", "Back left the page (hash %s)" % p.evaluate("location.hash"))
    finally:
        c.close()


def base_url(p):
    return args.url


def phone_safe_areas(br, new_phone, open_home, shot, glance_route):
    for (name, w, h, land, insets) in (("portrait", 390, 844, False, {"top": 47, "bottom": 34, "left": 0, "right": 0}), ("landscape", 844, 390, True, {"top": 0, "bottom": 21, "left": 47, "right": 47})):
        current["page"] = "phone/safe-" + name
        c, p = new_phone(w, h, 3, PH_IPHONE, "light", routes=glance_route, name="safe-" + name)
        try:
            cdp = c.new_cdp_session(p)
            used = "cdp"
            try:
                cdp.send("Emulation.setSafeAreaInsetsOverride", {"insets": insets})
            except Exception:
                used = "style"
            if used == "style":
                p.add_init_script("document.addEventListener('DOMContentLoaded', () => { const s = document.createElement('style'); s.textContent = ':root{--zx-safe-top:%dpx;--zx-safe-bottom:%dpx;--zx-safe-left:%dpx;--zx-safe-right:%dpx}'; document.head.appendChild(s); });" % (insets["top"], insets["bottom"], insets["left"], insets["right"]))
            open_home(p)
            p.wait_for_timeout(500)
            m = p.evaluate("""() => { const q = s => document.querySelector(s).getBoundingClientRect();
                const top = document.querySelector('.menubar.zx-topbar'); const cs = getComputedStyle(top);
                const items = [...document.querySelectorAll('.zx-top-actions button')].filter(b => b.offsetParent !== null).map(b => b.getBoundingClientRect());
                const bar = document.getElementById('zxBottomNav'), bcs = getComputedStyle(bar);
                const first = document.querySelector('#zxBottomNav .zx-bottomnav__item').getBoundingClientRect();
                const items2 = [...document.querySelectorAll('#zxBottomNav .zx-bottomnav__item')].map(b => b.getBoundingClientRect());
                return {padTop: parseFloat(cs.paddingTop), minItemTop: Math.min(...items.map(r => r.top)), maxItemRight: Math.max(...items.map(r => r.right)), vw: innerWidth,
                        barPadBottom: parseFloat(bcs.paddingBottom), barPadLeft: parseFloat(bcs.paddingLeft), barH: bar.getBoundingClientRect().height,
                        itemsBottom: Math.max(...items2.map(r => r.bottom)), itemsLeft: Math.min(...items2.map(r => r.left)), vh: innerHeight, topH: q('.menubar.zx-topbar').height,
                        safeTop: getComputedStyle(document.documentElement).getPropertyValue('--zx-safe-top')}; }""")
            if used == "cdp" and m["safeTop"].strip() == "":
                pass
            if not land:
                if m["padTop"] < insets["top"] - 1 or m["minItemTop"] < insets["top"] - 1:
                    fail("phone-safe", "%s: the top bar sits under the notch (padding %s, first button top %s, inset %d, via %s)" % (name, m["padTop"], m["minItemTop"], insets["top"], used))
                if m["barPadBottom"] < insets["bottom"] - 1 or m["itemsBottom"] > m["vh"] - insets["bottom"] + 1:
                    fail("phone-safe", "%s: the bar items reach into the home-gesture area (padding %s, items bottom %s of %s, via %s)" % (name, m["barPadBottom"], m["itemsBottom"], m["vh"], used))
            else:
                if m["itemsLeft"] < insets["left"] - 1 and m["barPadLeft"] < insets["left"] - 1:
                    fail("phone-safe", "%s: the rail sits under the left notch (%s)" % (name, m))
                if m["maxItemRight"] > m["vw"] - insets["right"] + 1:
                    fail("phone-safe", "%s: a top bar button sits under the right notch (%s)" % (name, m))
            shot(p, "phone-safe-%s.png" % name)
        finally:
            c.close()


# What the touch target really is: the box, or the invisible box a ::before adds around a switch / check box (the kit does that)
PH_HIT_TARGETS = """() => {
  const bad = [];
  const tab = [...document.querySelectorAll('.functiontab')].filter(t => t.offsetParent !== null);
  tab.forEach(t => t.querySelectorAll('button, input, select, textarea, summary, [role=button]').forEach(e => {
    const cs = getComputedStyle(e);
    if (cs.visibility === 'hidden' || cs.display === 'none' || e.offsetParent === null) return;
    if (e.matches('input[type=hidden], input.hidden, input.search, .ui.dropdown input, [tabindex="-1"], [aria-hidden=true]') || e.closest('[aria-hidden=true], .ui.dropdown')) return;
    const r = e.getBoundingClientRect(); if (r.width < 2 || r.height < 2) return;
    let w = r.width, h = r.height;
    const ps = getComputedStyle(e, '::before');
    if (ps.content !== 'none' && ps.position === 'absolute') { w = Math.max(w, parseFloat(ps.width) || 0); h = Math.max(h, parseFloat(ps.height) || 0); }
    // a box inside a label that has text: the whole label is what the finger hits
    const lb = e.matches('input[type=checkbox], input[type=radio]') ? e.closest('label') : null;
    if (lb && lb.textContent.trim()) { const q = lb.getBoundingClientRect(); w = Math.max(w, q.width); h = Math.max(h, q.height); }
    if (w < 43.5 || h < 43.5) bad.push((e.id ? '#' + e.id : e.tagName.toLowerCase() + '.' + String(e.className).split(' ').slice(0, 2).join('.')) + ' ' + Math.round(w) + 'x' + Math.round(h) + ' "' + (e.textContent || e.getAttribute('aria-label') || '').trim().slice(0, 20) + '"');
  }));
  return bad;
}"""


def phone_regressions(br, new_phone, open_home, shot, glance_route, pg, post):
    """Fixes found by review: touch targets on the other pages, no sideways scroller on Add-ons, a deep link to Status, Edit all settings,
    the quick limit presets, the turn-off question, one Back press per sheet, and the update banner that follows the running version."""
    host_a, host_off = PH_SITES[0][0], PH_SITES[2][0]
    # --- touch targets on the pages the bottom bar and More lead to (Home is checked elsewhere)
    current["page"] = "phone/targets-pages"
    c, p = new_phone(412, 915, 2, PH_ANDROID, "light", routes=glance_route, name="targets")
    try:
        for tab in ("httprp", "access", "rules", "cert", "acme", "updater", "appstore", "globalsettings", "secoverview", "seccenter", "trustproxy", "visitors"):
            p.goto(args.url + "/#" + tab, wait_until="networkidle")
            p.wait_for_timeout(1500)
            small = p.evaluate(PH_HIT_TARGETS)
            if small:
                fail("phone-targets", "#%s: touch targets under 44px: %s" % (tab, small[:8]))
            if tab == "httprp":
                shot(p, "phone-targets-sites.png")
            if tab == "appstore":
                p.wait_for_selector("#asCategoryList .as-cat-item", timeout=8000)
                sc = [x for x in p.evaluate(PH_SCROLLERS) if "as-cats" in x or "asCategoryList" in x]
                if sc:
                    fail("phone-appstore", "the category list scrolls inside the page: %s" % sc)
                dots = p.evaluate("[...document.querySelectorAll('.as-featured-dot')].filter(e => e.offsetParent).map(e => { const r = e.getBoundingClientRect(); return [Math.round(r.width), Math.round(r.height)]; })")
                if any(w < 43.5 or h < 43.5 for w, h in dots):
                    fail("phone-appstore", "the featured dots are under 44px: %s" % dots)
                shot(p, "phone-appstore.png")
    finally:
        c.close()
    # --- a deep link to Status stays on Status (a link without a page goes to Home)
    current["page"] = "phone/deeplink-status"
    c, p = new_phone(412, 915, 2, PH_ANDROID, "light", routes=glance_route, name="deeplink")
    try:
        p.goto(args.url + "/#status", wait_until="networkidle")
        p.wait_for_timeout(1500)
        if p.evaluate("location.hash") != "#status":
            fail("phone-landing", "a link to #status was rewritten to %s" % p.evaluate("location.hash"))
    finally:
        c.close()
    # --- the real buttons: Edit all settings, quick limit, turn-off question, Back
    current["page"] = "phone/regressions-home"
    c, p = new_phone(412, 915, 2, PH_ANDROID, "dark", routes=glance_route, name="regress")
    try:
        open_home(p)
        card = '.ph-site[data-host="%s"]' % host_a
        base_len = p.evaluate("history.length")
        p.click(card + " .ph-site__main")
        p.wait_for_selector(".ph-sheet", timeout=4000)
        p.wait_for_timeout(300)
        p.click(".ph-sheet >> text=Change the limit")
        p.wait_for_selector(".ph-sheet--limit", timeout=4000)
        p.wait_for_timeout(300)
        if p.evaluate("history.length") != base_len + 1:
            fail("phone-back", "sheet to sheet added %d history entries, expected 1" % (p.evaluate("history.length") - base_len))
        # the presets and steps turn the switch on, and what is saved is what was shown
        p.locator("#phLimitOn").uncheck()
        p.click(".ph-quick__chip >> text=50")
        if not p.locator("#phLimitOn").is_checked() or p.input_value("#phLimitNum") != "50":
            fail("phone-limit", "a preset must switch the limit on (switch %s, value %s)" % (p.locator("#phLimitOn").is_checked(), p.input_value("#phLimitNum")))
        p.locator("#phLimitOn").uncheck()
        p.click(".ph-step >> text=+1")
        if not p.locator("#phLimitOn").is_checked():
            fail("phone-limit", "a step button must switch the limit on")
        p.click(".ph-quick__chip >> text=50")
        p.click("#phLimitSave")
        p.wait_for_selector(".zx-toasts >> text=Limit saved", timeout=5000)
        got = p.evaluate("fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => l.filter(e => e.RootOrMatchingDomain === %s).map(e => [e.RequireRateLimit, e.RateLimit])[0])" % json.dumps(host_a))
        if got != [True, 50]:
            fail("phone-limit", "'Limit saved' but the site has %s, expected [True, 50]" % got)
        if "50/s" not in p.inner_text(card + " .ph-limit"):
            fail("phone-limit", "the chip does not show the saved limit: %s" % p.inner_text(card + " .ph-limit"))
        # one Back press closes the open sheet and stays on Home (no dead press)
        p.click(card + " .ph-site__main")
        p.wait_for_selector(".ph-sheet", timeout=4000)
        p.wait_for_timeout(300)
        p.click(".ph-sheet >> text=Change the limit")
        p.wait_for_selector(".ph-sheet--limit", timeout=4000)
        p.wait_for_timeout(300)
        p.go_back()
        p.wait_for_timeout(700)
        if p.locator(".ph-sheet").count() or p.evaluate("location.hash") != "#home" or p.evaluate("!!(history.state && history.state.zxSheet)"):
            fail("phone-back", "one Back press must close the sheet and leave a clean Home (sheets %d, hash %s, state %s)" % (p.locator(".ph-sheet").count(), p.evaluate("location.hash"), p.evaluate("JSON.stringify(history.state)")))
        # the turn-off question names the site once
        p.locator('.ph-site[data-host="%s"] input.zx-switch' % host_a).dispatch_event("click")
        p.wait_for_selector(".ph-sheet--confirm", timeout=3000)
        if p.inner_text(".ph-sheet--confirm .ph-sheet__text").strip() != "Visitors will see an error until you turn it back on.":
            fail("phone-toggle", "the turn-off text should only say what visitors see: %r" % p.inner_text(".ph-sheet--confirm .ph-sheet__text"))
        shot(p, "phone-confirm-off-dark.png")
        p.click(".ph-sheet--confirm .zx-btn--secondary")
        p.wait_for_timeout(500)
        # Edit all settings really opens the site editor of that site
        p.click(card + " .ph-site__main")
        p.wait_for_selector(".ph-sheet", timeout=4000)
        p.wait_for_timeout(300)
        p.click(".ph-sheet >> text=Edit all settings")
        try:
            p.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=12000)
        except Exception:
            fail("phone-editor", "'Edit all settings' did not open the site editor (hash %s)" % p.evaluate("location.hash"))
        else:
            title = p.evaluate("(document.querySelector('#httprpEditModal') || document.body).innerText")
            if host_a not in title:
                fail("phone-editor", "'Edit all settings' opened an editor that does not show %s" % host_a)
            shot(p, "phone-edit-all-settings.png")
    finally:
        c.close()
    # --- the update banner follows the version that runs now
    phone_update_banner(new_phone, open_home, shot, glance_route)


def phone_update_banner(new_phone, open_home, shot, glance_route):
    cfg = {"running": "9.9.9", "check": {"update_available": False, "latest": {"tag": "v9.9.9"}, "current": {"tag": "v9.9.9"}}}
    seed = "try { if (!sessionStorage.getItem('smokeSeeded')) { sessionStorage.setItem('smokeSeeded', '1'); localStorage.setItem('dunree.topbar.update', JSON.stringify({available: true, latest: 'v9.9.9', host: 'x', at: Date.now()})); } } catch (e) {}"

    def routes(p):
        glance_route(p)
        p.route("**/api/updater/badge*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"auto_check":false,"update_available":false}'))
        p.route("**/api/updater/info*", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"settings": {"backup_first": True}, "preflight": {}, "current": {"version": cfg["running"], "tag": "v" + cfg["running"]}, "status": {"state": "idle"}})))
        p.route("**/api/updater/check*", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"result": cfg["check"], "preflight": {}})))

    # 1. the stored record names the version that already runs (an update was applied): no banner, and the record is gone
    current["page"] = "phone/update-banner-stale"
    cfg["running"] = "9.9.9"
    c, p = new_phone(412, 915, 2, PH_ANDROID, "light", extra_init=seed, routes=routes, name="banner-stale")
    try:
        open_home(p)
        p.wait_for_timeout(1200)
        if p.evaluate("!document.getElementById('phUpdate').hidden"):
            fail("phone-update", "a stale 'Dunree 9.9.9 is available' banner shows although 9.9.9 runs now")
        # the init script seeds again on a reload, so look at the clearing before it: the page removed the record when it read it
        if p.evaluate("(window.zxStore && zxStore.get('dunree.topbar.update'))") is not None:
            fail("phone-update", "the obsolete update record was not cleared")
    finally:
        c.close()
    # 2. an older version runs: the banner shows; 'Check again' uses the answer of the check
    current["page"] = "phone/update-banner-check"
    cfg["running"] = "1.0.0"
    c, p = new_phone(412, 915, 2, PH_ANDROID, "light", extra_init=seed, routes=routes, name="banner-check")
    try:
        open_home(p)
        p.wait_for_selector("#phUpdate:not([hidden]) #phUpdateNow", timeout=6000)
        if "9.9.9" not in p.inner_text("#phUpdate"):
            fail("phone-update", "the banner does not name 9.9.9")
        cfg["check"] = {"update_available": True, "latest": {"tag": "v9.9.10"}, "current": {"tag": "v1.0.0"}}
        p.click("#phUpdate >> text=Check again")
        p.wait_for_function("document.getElementById('phUpdate').textContent.includes('9.9.10')", timeout=5000)
        cfg["check"] = {"update_available": False, "latest": {"tag": "v1.0.0"}, "current": {"tag": "v1.0.0"}}
        p.click("#phUpdate >> text=Check again")
        p.wait_for_function("document.getElementById('phUpdate').hidden", timeout=5000)
    finally:
        c.close()


# ---------------------------------------------------------------------------------------------------------------- Home follows the window size
HOME_WIDTHS = [(390, "phone"), (820, "tablet"), (1024, "tablet"), (1366, "desktop"), (1920, "desktop"), (2560, "desktop")]
HOME_LAYOUT = """() => {
  const vh = innerHeight, tile = document.querySelector('#phHealth .zxp-cell'), ct = null;
  const bx = s => { const e = document.querySelector(s); if (!e) return null; const b = e.getBoundingClientRect(); return {top: Math.round(b.top), bottom: Math.round(b.bottom), left: Math.round(b.left), right: Math.round(b.right)}; };
  const upd = document.getElementById('phUpdate');
  const r = s => { const e = document.querySelector(s); if (!e) return null; const b = e.getBoundingClientRect(); const cs = getComputedStyle(e);
    return {x: Math.round(b.x), y: Math.round(b.y), w: Math.round(b.width), h: Math.round(b.height), shown: cs.display !== 'none' && cs.visibility !== 'hidden' && b.width > 0}; };
  return {vh: vh, tileH: tile ? Math.round(tile.getBoundingClientRect().height) : 0, clusterH: ct ? Math.round(ct.getBoundingClientRect().height) : 0, clusterFs: ct ? parseFloat(getComputedStyle(ct).fontSize) : 0,
    summary: !!document.getElementById('phSummary'), blockedBox: bx('.ph-blocked'), chartBox: bx('#phChart'), sitesBox: bx('.ph-sites'), updBorder: upd ? getComputedStyle(upd).borderLeftWidth : '', updBg: upd ? getComputedStyle(upd).backgroundColor : '',
    primary: getComputedStyle(document.documentElement).getPropertyValue('--zx-primary').trim(), text: document.getElementById('phPage').innerText,
    mode: document.querySelector('#phPage').dataset.mode, page: r('#phPage'), sites: r('.ph-sites'), aside: r('.ph-blocked'), table: r('.ph-table'), cards: document.querySelectorAll('#phSiteList .ph-site:not(.ph-site--root)').length,
    rows: document.querySelectorAll('#phSiteList tr[data-host]').length, tiles: document.querySelectorAll('#phHealth .zxp-cell').length, bsites: r('#hbSites'), servers: r('#hbServers'), brows: document.querySelectorAll('#hbSiteRows .hb-site').length, cluster: !!document.querySelector('#phTileCluster'), updTile: !!document.querySelector('#phTileUpdate'),
    chart: r('#phChart'), steps: document.querySelectorAll('#phUpdate .up-step').length, update: r('#phUpdate'), updShown: !document.getElementById('phUpdate').hidden,
    note: !!document.querySelector('.ph-desktopnote'), search: document.getElementById('phSearch').value, spark: !!document.querySelector('#phChartBox svg'), req: document.querySelector('#phTileReq .ph-tile__num').textContent};
}"""


def phone_home_responsive(br, new_phone, shot, glance_route, pg, post, glance_fixture):
    """Home by window size: 390 / 820 / 1024 / 1366 / 1920 / 2560, light and dark, a live resize, the desktop popover and dialogs."""
    host_on, host_long = PH_SITES[0][0], PH_SITES[1][0]
    current["page"] = "phone/home-responsive"
    import time
    now = int(time.time())
    g = json.loads(glance_fixture)
    g["Rates"] = {"Minutes": 5, "RequestsPerMin": 42.5, "ErrorsPerMin": 1.2, "BlockedPerMin": 3.4, "ErrorRate": 0.03, "Series": [3, 8, 12, 9, 20, 31, 28, 40, 38, 52, 47, 60, 44, 39, 50, 66, 70, 58, 61, 49, 43, 55, 72, 80, 64, 59, 62, 70, 66, 74], "ErrorSeries": [], "BlockedSeries": []}
    g["BandwidthRx"] = 734003200
    g["BandwidthTx"] = 1932735283
    glance = json.dumps(g)
    blocked = json.dumps({"items": [
        {"seq": 911, "t": now - 120, "ip": "198.51.100.20", "country": "DE", "host": host_on, "reason": "ratelimit", "ref": "AAAA1111"},
        {"seq": 912, "t": now - 1500, "ip": "198.51.100.77", "country": "FR", "host": host_on, "reason": "bot", "ref": "DDDD4444"},
        {"seq": 913, "t": now - 7200, "ip": "192.0.2.14", "country": "US", "host": host_long, "reason": "waf", "ref": "EEEE5555"}], "total": 3})
    allow_fix = json.dumps({"canFix": True, "fixes": [{"id": "access-ip-allow", "label": "Allow", "preview": "After this: the address is on the allow list.", "previewId": "pvx"}]})
    cluster = json.dumps({"verdict": {"level": "attention", "title": "Working, but one thing needs you", "reason": "Sync failed: could not reach the primary. Check that the primary is running.", "fixAction": "sync_now", "fixLabel": "Sync now"}, "role": "follower", "nodes": [], "vip": {"state": "ok", "holders": 1}, "events": [], "now": 1700000000})
    summary = json.dumps({"TotalRequest": 128450, "ErrorRequest": 312, "ValidRequest": 128138})
    badge = json.dumps({"auto_check": True, "update_available": True, "latest": "v9.9.9", "current": "v1.0.0"})
    calls = {"cluster": 0, "summary": 0}

    def routes(p):
        j = lambda body: (lambda r: r.fulfill(status=200, content_type="application/json", body=body))
        p.route("**/api/stats/glance*", j(glance))
        p.route("**/api/blocked/list*", j(blocked))
        p.route("**/api/blocked/explain*", lambda r: r.fulfill(status=200, content_type="application/json", body=allow_fix if "seq=911" in r.request.url else '{"canFix":false,"fixes":[]}'))
        p.route("**/api/updater/badge*", j(badge))
        p.route("**/api/info/myaddress*", j('{"ip":"203.0.113.9","direct":"203.0.113.9"}'))

        def cl(r):
            calls["cluster"] += 1
            r.fulfill(status=200, content_type="application/json", body=cluster)
        p.route("**/api/cluster/dashboard*", cl)

        def sm(r):
            calls["summary"] += 1
            r.fulfill(status=200, content_type="application/json", body=summary)
        p.route("**/api/stats/summary*", sm)

    def look(p, w, mode, tag):
        p.wait_for_function("document.querySelectorAll('#phSiteList [data-host], #phSiteList .ph-empty, #hbSiteRows [data-host]').length > 0", timeout=15000)
        p.wait_for_function("document.querySelectorAll('#phBlockedList .ph-blk').length > 0", timeout=8000)
        p.wait_for_timeout(700)
        L = p.evaluate(HOME_LAYOUT)
        label = "home %s %d" % (tag, w)
        if L["mode"] != mode:
            fail("home-mode", "%s: data-mode is %s, expected %s" % (label, L["mode"], mode))
        if L["note"]:
            fail("home-mode", label + ": the old 'phone view' note is still there")
        check_horizontal(p, label)
        sc = p.evaluate(PH_SCROLLERS)
        if sc:
            fail("home-scroll", "%s: something scrolls inside the page: %s" % (label, sc))
        pw = L["page"]["w"]
        if mode == "desktop" and w >= 1920 and pw < w * 0.8:
            fail("home-width", "%s: the content is only %dpx of a %dpx window: a narrow column on a big monitor" % (label, pw, w))
        if re.search(r"\b1 sites\b", L["text"]):
            fail("home-plural", label + ": '1 sites' is on the page")
        if mode != "phone" and L["summary"]:
            fail("home-health", label + ": the sentence that repeats the tiles is still there")
        if mode != "phone" and L["updShown"] and (L["updBorder"] != "4px" or L["updBg"].replace(" ", "") in ("rgb(0,0,0)",) or "primary" in L["updBg"]):
            fail("home-update", "%s: the update is not the calm bordered panel (%s %s)" % (label, L["updBorder"], L["updBg"]))
        if mode == "phone":
            if L["table"] or L["rows"] or L["bsites"]["shown"] or L["tiles"] != 4 or L["cluster"]:
                fail("home-phone", "%s: the phone layout changed: %s" % (label, {k: L[k] for k in ("table", "rows", "tiles", "cluster")}))
            small = p.evaluate(PH_SMALL_TARGETS, "#phPage button, #phPage input.zx-input, #phPage a.ph-linkbtn")
            if small:
                fail("home-touch", "%s: touch targets under 44px: %s" % (label, small[:6]))
        else:
            # beta.19: the sites are the board table (#hbSites), the chart and the servers card show in every size
            if not L["bsites"]["shown"] or L["brows"] < 3:
                fail("home-mode", "%s: the sites card of the board is missing (%s)" % (label, L["bsites"]))
            if not L["chart"]["shown"]:
                fail("home-mode", "%s: the 24-hour chart is not shown" % label)
            if mode == "desktop":
                if L["servers"]["x"] < L["chart"]["x"] + L["chart"]["w"] - 2 or abs(L["servers"]["y"] - L["chart"]["y"]) > 4:
                    fail("home-columns", "%s: chart | servers on one row expected: %s %s" % (label, L["chart"], L["servers"]))
                if L["aside"]["shown"] and L["aside"]["y"] < L["bsites"]["y"] + L["bsites"]["h"] - 2:
                    fail("home-columns", "%s: Blocked visitors should sit below the grid: %s %s" % (label, L["bsites"], L["aside"]))
            else:
                if L["servers"]["y"] < L["bsites"]["y"] + L["bsites"]["h"] - 2:
                    fail("home-columns", "%s: one column expected on a tablet: %s %s" % (label, L["bsites"], L["servers"]))
        if mode == "desktop":
            if L["updTile"]:
                fail("home-health", label + ": the update tile is back (the panel below says it)")
            if L["tileH"] > 130:
                fail("home-health", "%s: tiles too tall (%d)" % (label, L["tileH"]))
            if L["chart"]["w"] < L["servers"]["w"] * 1.4 or L["chart"]["h"] < 200:
                fail("home-chart", "%s: the chart card is the wrong size: %s vs servers %s" % (label, L["chart"], L["servers"]))
            if L["bsites"]["h"] > 700:
                fail("home-fold", "%s: the Home sites card is not short (%dpx)" % (label, L["bsites"]["h"]))
            if L["brows"] < 3 or L["tiles"] != 4 or L["steps"] != 5 or not L["updShown"] or not L["spark"]:
                fail("home-desktop", "%s: dashboard parts missing %s" % (label, {k: L[k] for k in ("brows", "tiles", "cluster", "updTile", "steps", "updShown", "spark")}))
            if "128" not in L["req"].replace(",", "").replace(".", ""):
                fail("home-desktop", "%s: requests today not shown (%s)" % (label, L["req"]))
            if L["bsites"]["w"] < 300:
                fail("home-desktop", "%s: sites card only %dpx wide" % (label, L["bsites"]["w"]))
        return L

    # 1. every width, both themes
    for scheme in ("light", "dark"):
        for w, mode in HOME_WIDTHS:
            phone = mode == "phone"
            c, p = new_phone(w, 844 if phone else 900, 3 if phone else 1, PH_IPHONE if phone else PH_ANDROID, scheme, mobile=phone, routes=routes, name="home-%d-%s" % (w, scheme))
            try:
                p.goto(base_url(p) + "/#home", wait_until="networkidle")
                look(p, w, mode, scheme)
                shot(p, "phone-home-%d-%s.png" % (w, scheme))
                if mode == "desktop" and w == 1366:
                    p.screenshot(path=os.path.join(args.out, "phone-home-%d-%s-full.png" % (w, scheme)), full_page=True)
            finally:
                c.close()

    # 2. a live resize: the layout follows the window, the page does not reload, search and filter stay
    current["page"] = "phone/home-resize"
    c, p = new_phone(1366, 900, 1, PH_ANDROID, "light", mobile=False, routes=routes, name="home-resize")
    try:
        p.goto(base_url(p) + "/#home", wait_until="networkidle")
        look(p, 1366, "desktop", "resize")
        p.evaluate("window.__noReload = 42")
        before = p.evaluate("document.querySelectorAll('#hbSiteRows .hb-site').length")
        calls0 = dict(calls)
        for w, mode in ((820, "tablet"), (390, "phone"), (1920, "desktop"), (1100, "tablet"), (1101, "desktop")):
            p.set_viewport_size({"width": w, "height": 900})
            p.wait_for_function("document.querySelector('#phPage').dataset.mode === '%s'" % mode, timeout=4000)
            p.wait_for_timeout(250)
            L = p.evaluate(HOME_LAYOUT)
            if p.evaluate("window.__noReload") != 42:
                fail("home-resize", "resizing to %d reloaded the page" % w)
            if mode != "phone" and L["brows"] != before:
                fail("home-resize", "at %d the sites card has %d rows, was %d" % (w, L["brows"], before))
            check_horizontal(p, "home resize %d" % w)
            if p.evaluate(PH_SCROLLERS):
                fail("home-scroll", "resize %d: nested scroll %s" % (w, p.evaluate(PH_SCROLLERS)))
            if p.evaluate("!!document.querySelector('.ph-pop')"):
                fail("home-resize", "a popover is left over at %d" % w)
        if calls["cluster"] - calls0["cluster"] > 2 or calls["summary"] - calls0["summary"] > 2:
            fail("home-poll", "the resizes asked the cluster / summary endpoints too often: %s -> %s" % (calls0, calls))
        shot(p, "phone-home-resize-back.png")
        # beta.19: the phone board shows the 24 h chart and the servers too, so a phone window asks for them, but once
        c2, p2 = new_phone(390, 844, 3, PH_IPHONE, "light", routes=routes, name="home-phone-calls")
        try:
            seen2 = []
            p2.on("request", lambda rq: ("/api/cluster/dashboard" in rq.url or "/api/stats/day24" in rq.url) and seen2.append(rq.url))
            p2.goto(base_url(p2) + "/#home", wait_until="networkidle")
            p2.wait_for_timeout(800)
            if any(sum(1 for u in seen2 if k in u) > 2 for k in ("/api/cluster/dashboard", "/api/stats/day24")):
                fail("home-poll", "a phone window asked for the cluster or 24-hour data more than once: %s" % seen2)
        finally:
            c2.close()
        # 3. beta.19: the on/off switch and the rate-limit popover moved off the desktop Home (the board has a read-only sites table;
        #    both controls live on the Sites page and in the phone sheets, which the flows above cover).
        current["page"] = "phone/home-desktop-actions"
        p.set_viewport_size({"width": 1366, "height": 900})
        p.wait_for_function("document.querySelector('#phPage').dataset.mode === 'desktop'", timeout=4000)
        p.wait_for_timeout(300)
        if p.evaluate("document.querySelectorAll('#phPage .ph-limit, #phPage .ph-switch').length && [...document.querySelectorAll('#phPage .ph-limit, #phPage .ph-switch')].some(e => e.offsetParent !== null)"):
            fail("home-desktop", "the switch / limit controls are visible on the desktop Home again")
        # Block asks in a dialog too
        p.click("#phBlockedList .ph-blk__block >> nth=1")
        p.wait_for_selector(".zx-dialog")
        p.click(".zx-dialog [data-zx-cancel]")
        # the update banner opens a side panel with the steps
        p.click("#phUpdateNow")
        p.wait_for_selector(".zx-drawer #phUpdateGo", timeout=5000)
        shot(p, "phone-home-updatepanel.png")
        p.keyboard.press("Escape")
    finally:
        c.close()
