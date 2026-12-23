"""App install, service worker and offline scenario (phone mode). exec()'d by smoke.py (namespace: fail, current, args, os, json);
run alone with --pwa-only (pwa_run.sh). Chromium, service workers allowed, on http://127.0.0.1 (a secure context for a browser).

  any instance      manifest and installability (CDP), the worker registers and takes over, the cache holds only static files, an API GET is
                    always live, a POST is not touched, the rules of sw.js (table), the offline page (light, dark, safe areas, Try again),
                    the banner and inline message while the app is open, the install card (Android prompt, "Not now", standalone, iPhone steps,
                    plain-http address), the update prompt (Later keeps the old worker, Reload reloads exactly once, no prompt during an
                    update or with unsaved changes). On a -dev instance the worker only registers when localStorage pwaDev=1 (hot reload of
                    files must keep working); this scenario sets it.
  --pwa-auth-url    an instance WITH authentication and embedded files (not -dev): registers by default, log out empties the cache, an
                    asset asked for without a session (the login redirect) is never stored, /sw.js is public.
  --pwa-tls-url     an https instance started with -webui_tls auto: the "certificate your phone does not trust" message.
What the emulation cannot prove (a real install on Android, "Add to Home Screen" on Safari, the notch) is listed in docs/guides/use-on-your-phone.md."""

import re
import socket
import time as _time

PWA_ANDROID = "Mozilla/5.0 (Linux; Android 15; SM-S938B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
PWA_IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"

PWA_RULES = [
    # (path, cacheable)
    ("/api/proxy/list", False), ("/api/v1/hosts", False), ("/plugin.ui/abc/index.js", False), ("/plugin/x", False), ("/web.ssh/u/", False),
    ("/index.html", False), ("/components/status.html", False), ("/login.html", False), ("/script/page.html", False), ("/locales/de.html", False),
    ("/main.css", True), ("/darktheme.css", True), ("/script/jquery-3.6.0.min.js", True), ("/ui/zxui.css", True), ("/locales/de.json", True),
    ("/img/public/brand/dunree-mark.svg", True), ("/offline.html", True), ("/script/data.php", False), ("/manifest.webmanifest", False), ("/sw.js", False),
]



def settle(page, timeout=30000):
    """Wait until the page is quiet (network idle). The admin page makes a few hundred requests and some wait for slow
    answers, so on a busy machine Chromium sometimes never sees 500 ms of silence: after the timeout the checks that follow
    (which wait for their own selectors) are what decide, not this wait."""
    try:
        page.wait_for_load_state("networkidle", timeout=timeout)
    except Exception:
        pass


def pwa_ui(pg, ctx):
    br = ctx.browser
    base = args.url
    # the worker is only registered on a -dev instance when this switch is on; harmless elsewhere
    init = "try { localStorage.setItem('pwaDev', '1'); } catch (e) {}"
    quick = lambda r: r.fulfill(status=200, content_type="application/json", body='{"show":false,"dismissed":true}') if r.request.method == "GET" else r.continue_()

    def new_ctx(w=412, h=915, scheme="light", ua=PWA_ANDROID, url_base=None, offline=False, mobile=True, **kw):
        c = br.new_context(viewport={"width": w, "height": h}, device_scale_factor=2, is_mobile=mobile, has_touch=mobile, user_agent=ua, color_scheme=scheme, service_workers="allow", **kw)
        c.add_init_script(init)
        p = c.new_page()
        p.on("pageerror", lambda e: fail("pageerror", "pwa: " + str(e)))
        p.route("**/api/quickstart*", quick)
        return c, p

    def wait_sw(p, timeout=15000):
        p.wait_for_function("navigator.serviceWorker && navigator.serviceWorker.controller", timeout=timeout)

    def cache_report(p):
        return p.evaluate("""async () => { const out = {names: await caches.keys(), urls: [], bad: []};
            for (const n of out.names) { const c = await caches.open(n); for (const r of await c.keys()) { const res = await c.match(r); const u = new URL(r.url).pathname;
                out.urls.push(u); const ct = (res.headers.get('content-type') || '').toLowerCase();
                if (/^\\/(api|plugin|plugin\\.ui|web\\.ssh)\\//.test(u) || (/\\.html$/.test(u) && u !== '/offline.html') || (ct.includes('text/html') && u !== '/offline.html')) out.bad.push(u + ' ' + ct); } }
            return out; }""")

    # ------------------------------------------------------------------ 1. registered, manifest, cache
    current["page"] = "pwa/register"
    c, p = new_ctx()
    try:
        p.goto(base + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phPage", timeout=15000)
        p.wait_for_function("navigator.serviceWorker && navigator.serviceWorker.getRegistration().then(r => !!(r && r.active))", timeout=15000)
        p.reload(wait_until="load")
        settle(p)
        wait_sw(p)
        reg = p.evaluate("navigator.serviceWorker.getRegistration().then(r => ({scope: r.scope, active: !!r.active, url: r.active && r.active.scriptURL}))")
        if not reg["scope"].endswith("/") or not reg["active"] or not reg["url"].endswith("/sw.js"):
            fail("pwa-sw", "the worker is not active at scope /: %s" % reg)
        p.wait_for_timeout(1500)
        rep = cache_report(p)
        if len([n for n in rep["names"] if n.startswith("dunree-static-")]) != 1:
            fail("pwa-cache", "expected exactly one dunree-static-<build> cache, got %s" % rep["names"])
        if "/offline.html" not in rep["urls"]:
            fail("pwa-cache", "the offline page is not precached")
        if rep["bad"]:
            fail("pwa-cache", "the cache holds forbidden entries: %s" % rep["bad"])
        if not any(u.startswith("/script/") for u in rep["urls"]):
            fail("pwa-cache", "no static script was cached after two loads: %s" % rep["urls"][:5])
        # manifest and installability
        cdp = c.new_cdp_session(p)
        m = cdp.send("Page.getAppManifest")
        if m.get("errors"):
            fail("pwa-manifest", "manifest errors: %s" % m["errors"])
        data = json.loads(m.get("data") or "{}")
        if data.get("display") != "standalone" or not data.get("id") or len([i for i in data.get("icons", []) if i.get("purpose") == "maskable"]) < 2:
            fail("pwa-manifest", "manifest lacks standalone / id / maskable icons: %s" % {k: data.get(k) for k in ("display", "id")})
        ie = cdp.send("Page.getInstallabilityErrors").get("installabilityErrors", [])
        ie = [e for e in ie if e.get("errorId") not in ("not-offline-capable",)]   # the worker answers a page that fails with the offline page; Chrome's probe is for the start URL, which needs a session
        if ie:
            print("  note: installability errors reported by Chromium: %s" % [e.get("errorId") for e in ie])
            real = [e for e in ie if e.get("errorId") in ("no-icon-available", "manifest-missing-name-or-short-name", "start-url-not-valid", "manifest-display-not-supported", "not-from-secure-origin", "no-matching-service-worker")]
            if real:
                fail("pwa-manifest", "installability errors: %s" % real)
        # the rules of the worker, run on its own source
        res = p.evaluate("""async (rules) => { const src = await (await fetch('/sw.js')).text();
            const self_ = {location: {origin: location.origin}, addEventListener() {}, clients: {claim() {}}, skipWaiting() {}};
            const api = new Function('self', 'caches', 'fetch', src + '; return {isCacheable, isStorable};')(self_, caches, fetch);
            const wrong = rules.filter(r => api.isCacheable(new URL(r[0], location.origin)) !== r[1]).map(r => r[0]);
            const h = (o) => ({get: k => o[k.toLowerCase()] || null});
            const store = [
              [{ok: true, type: 'basic', redirected: false, headers: h({'content-type': 'text/css'})}, true],
              [{ok: true, type: 'basic', redirected: true, headers: h({'content-type': 'text/css'})}, false],
              [{ok: true, type: 'basic', redirected: false, headers: h({'content-type': 'text/html; charset=utf-8'})}, false],
              [{ok: true, type: 'basic', redirected: false, headers: h({'content-type': 'text/css', 'cache-control': 'no-store'})}, false],
              [{ok: false, type: 'basic', redirected: false, headers: h({'content-type': 'text/css'})}, false],
              [{ok: true, type: 'opaque', redirected: false, headers: h({'content-type': 'text/css'})}, false]];
            const wrongStore = store.filter(s => api.isStorable(s[0]) !== s[1]).map((s, i) => i);
            const cross = api.isCacheable(new URL('https://example.org/script/a.js'));
            return {wrong, wrongStore, cross}; }""", PWA_RULES)
        if res["wrong"] or res["wrongStore"] or res["cross"]:
            fail("pwa-rules", "the worker's rules are wrong: paths %s, storable cases %s, cross origin %s" % (res["wrong"], res["wrongStore"], res["cross"]))
        # an API GET is always live (the Date header moves), a POST is not touched, the cache stays as it was
        before = sorted(cache_report(p)["urls"])
        d1 = p.evaluate("fetch('/api/stats/glance', {cache: 'no-store'}).then(r => r.headers.get('date'))")
        p.wait_for_timeout(1300)
        d2 = p.evaluate("fetch('/api/stats/glance', {cache: 'no-store'}).then(r => r.headers.get('date'))")
        if d1 == d2:
            fail("pwa-api", "two API reads 1.3 s apart carry the same Date header: the second one was not live (%s)" % d1)
        r = p.evaluate("""() => new Promise(res => $.cjax({url: '/api/proxy/toggle', method: 'POST', data: {ep: 'does-not-exist.example', enable: 'true'}, success: x => res(['ok', String(x)]), error: x => res(['err', x.status])}))""")
        if r[0] == "err" and r[1] in (0, 405):
            fail("pwa-api", "a POST through the worker failed at the network level: %s" % r)
        if sorted(cache_report(p)["urls"]) != before:
            fail("pwa-cache", "an API call changed the cache: %s" % (set(cache_report(p)["urls"]) ^ set(before),))
    finally:
        c.close()

    # ------------------------------------------------------------------ 2. offline page, with the app open and at navigation
    for scheme in ("light", "dark"):
        current["page"] = "pwa/offline-" + scheme
        c, p = new_ctx(scheme=scheme)
        try:
            cdp = c.new_cdp_session(p)
            try:
                cdp.send("Emulation.setSafeAreaInsetsOverride", {"insets": {"top": 47, "bottom": 34, "left": 0, "right": 0}})
            except Exception:
                pass
            p.goto(base + "/#home", wait_until="load")
            settle(p)
            p.wait_for_selector("#phPage .ph-site, #phPage .ph-empty", timeout=15000)
            p.wait_for_function("navigator.serviceWorker && navigator.serviceWorker.getRegistration().then(r => !!(r && r.active))", timeout=15000)
            p.reload(wait_until="load")
            settle(p)
            wait_sw(p)
            p.wait_for_selector("#phPage .ph-site, #phPage .ph-empty", timeout=15000)
            p.wait_for_timeout(1200)
            sites_before = p.locator("#phSiteList .ph-card").count()
            if scheme == "light":
                # with the app open: an inline banner, the last data stays, nothing about it is stored
                c.set_offline(True)
                p.click("#phRefresh")
                p.wait_for_selector("#phOffline:not([hidden])", timeout=15000)
                if "Can't reach Dunree. Check your VPN." not in p.inner_text("#phOffline"):
                    fail("pwa-offline", "the in-app banner text is wrong: %s" % p.inner_text("#phOffline"))
                if p.locator("#phSiteList .ph-card").count() != sites_before:
                    fail("pwa-offline", "the last data must stay on screen while offline")
                shot_ = os.path.join(args.out, "pwa-offline-banner.png")
                p.screenshot(path=shot_)
                c.set_offline(False)   # the page also retries by itself when the network is back (the online event)
                try:
                    p.click("#phRetry", timeout=1500)
                except Exception:
                    pass
                p.wait_for_selector("#phOffline", state="hidden", timeout=15000)
                if cache_report(p)["bad"]:
                    fail("pwa-cache", "an API answer or page was stored: %s" % cache_report(p)["bad"])
            # a navigation with no network: the offline page
            c.set_offline(True)
            p.goto(base + "/index.html?offline=" + scheme, wait_until="domcontentloaded")
            p.wait_for_selector("#again", timeout=10000)
            body = p.inner_text("body")
            if "Can't reach Dunree." not in body or "Check your VPN." not in body or "Dunree does not keep your sites or settings on this phone." not in body:
                fail("pwa-offline", "%s: offline page text wrong: %r" % (scheme, body))
            bg = p.evaluate("getComputedStyle(document.body).backgroundColor")
            want = "rgb(18, 18, 20)" if scheme == "dark" else "rgb(250, 250, 250)"
            if bg != want:
                fail("pwa-offline", "%s: offline page background %s, expected %s" % (scheme, bg, want))
            pad = p.evaluate("parseFloat(getComputedStyle(document.body).paddingBottom)")
            if pad < 24:
                fail("pwa-offline", "%s: offline page has no safe-area padding (%s)" % (scheme, pad))
            p.screenshot(path=os.path.join(args.out, "pwa-offline-%s.png" % scheme))
            if scheme == "light":
                # Try again works once the network is back
                c.set_offline(False)
                p.click("#again")
                p.wait_for_selector("#mainmenu .item", state="attached", timeout=15000)
        finally:
            c.close()

    # ------------------------------------------------------------------ 3. install card
    current["page"] = "pwa/install"
    c, p = new_ctx()
    try:
        p.goto(base + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phInstall .zx-pwa-card", timeout=10000)
        p.evaluate("""() => { const e = new Event('beforeinstallprompt'); e.prompt = () => { window.__prompted = (window.__prompted || 0) + 1; }; e.userChoice = Promise.resolve({outcome: 'accepted'}); window.dispatchEvent(e); }""")
        p.wait_for_selector("#phInstall .zx-pwa-install", timeout=5000)
        p.screenshot(path=os.path.join(args.out, "pwa-install-android.png"))
        p.click("#phInstall .zx-pwa-install")
        p.wait_for_timeout(500)
        if p.evaluate("window.__prompted") != 1:
            fail("pwa-install", "the Install app button did not call prompt() once")
        p.evaluate("window.dispatchEvent(new Event('appinstalled'))")
        p.wait_for_timeout(400)
        if p.locator("#phInstall .zx-pwa-card").count() != 0:
            fail("pwa-install", "the card must go away after appinstalled")
    finally:
        c.close()
    c, p = new_ctx()
    try:
        p.goto(base + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phInstall .zx-pwa-dismiss", timeout=10000)
        p.click("#phInstall .zx-pwa-dismiss")
        p.wait_for_timeout(300)
        p.reload(wait_until="load")
        settle(p)
        p.wait_for_selector("#phPage", timeout=10000)
        p.wait_for_timeout(800)
        if p.locator("#phInstall .zx-pwa-card").count() != 0:
            fail("pwa-install", "'Not now' must hide the card for 30 days")
    finally:
        c.close()
    # an installed window: no card, a Reload item in the More menu
    c, p = new_ctx()
    try:
        # Chromium cannot emulate the display-mode media feature, so the installed window is told the way Safari tells it: navigator.standalone
        c.add_init_script("Object.defineProperty(navigator, 'standalone', {get: () => true});")
        p.goto(base + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phPage", timeout=10000)
        p.wait_for_timeout(800)
        if p.locator("#phInstall .zx-pwa-card").count() != 0:
            fail("pwa-install", "the card must be hidden in a standalone window")
        p.click("#zxMoreBtn")
        p.wait_for_selector('.zx-menu [data-act="reload"]', timeout=3000)
        p.screenshot(path=os.path.join(args.out, "pwa-standalone-more.png"))
    finally:
        c.close()
    # iPhone: the Share steps
    c, p = new_ctx(w=390, h=844, ua=PWA_IPHONE)
    try:
        p.goto(base + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phInstall .zx-pwa-card[data-pwa-kind]", timeout=10000)
        kind = p.evaluate("document.querySelector('#phInstall .zx-pwa-card').dataset.pwaKind")
        txt = p.inner_text("#phInstall")
        if kind != "ios" or "Share button" not in txt or "Add to Home Screen" not in txt:
            fail("pwa-install", "iPhone: expected the three Share steps, got kind=%s text=%r" % (kind, txt[:120]))
        p.screenshot(path=os.path.join(args.out, "pwa-install-ios.png"))
    finally:
        c.close()
    # an address that is not a secure context (the LAN address over plain http): shortcut only, with the guide
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        lan = s.getsockname()[0]
        s.close()
    except Exception:
        lan = ""
    host_port = re.sub(r"^https?://", "", base)
    if lan and not lan.startswith("127.") and base.startswith("http://127.0.0.1"):
        port = host_port.split(":")[-1]
        c, p = new_ctx()
        try:
            p.goto("http://%s:%s/#home" % (lan, port), wait_until="load", timeout=20000)
            settle(p)
            p.wait_for_selector("#phInstall .zx-pwa-card", timeout=10000)
            if p.evaluate("window.isSecureContext"):
                print("  note: %s is a secure context here; skipped the plain http check" % lan)
            else:
                t = p.inner_text("#phInstall")
                if "Install is not available on this address" not in t or "Add to Home screen" not in t:
                    fail("pwa-install", "plain http: the shortcut-only explanation is missing: %r" % t[:200])
                if p.locator("#phInstall .zx-pwa-install").count():
                    fail("pwa-install", "plain http must not offer an Install button")
                if "Read the guide" in t or p.locator("#phInstall a[href*='docs/']").count():
                    fail("pwa-install", "plain http: a link to a guide file that Dunree does not serve (it answers 404): %r" % t[:200])
                p.screenshot(path=os.path.join(args.out, "pwa-install-http.png"))
        except Exception as e:
            print("  note: the LAN address %s did not answer (%s); plain http check skipped" % (lan, str(e)[:80]))
        finally:
            c.close()
    else:
        print("  note: no LAN address to test plain http with; skipped")

    pwa_update_prompt(new_ctx, wait_sw, cache_report, base)
    pwa_fresh_code(new_ctx, wait_sw, base)
    if args.pwa_tls_url:
        pwa_tls(br, args.pwa_tls_url)
    if args.pwa_auth_url:
        pwa_auth(br, args.pwa_auth_url, cache_report)


def pwa_fresh_code(new_ctx, wait_sw, base):
    """After a server update the first load must run the NEW script and style, not the copy the worker kept (network first, cache as fallback)."""
    current["page"] = "pwa/fresh-code"
    web = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "web"))
    c, p = new_ctx()
    try:
        info = p.request.get(base + "/api/info/x").json()
    finally:
        c.close()
    if not os.path.isdir(web) or not info.get("Development"):
        print("  note: the fresh code check needs a -dev instance next to src/web; skipped")
        return
    probe = os.path.join(web, "script", "zz_pwa_probe_tmp.js")   # a scratch file, removed below
    c, p = new_ctx()
    try:
        with open(probe, "w") as f:
            f.write("window.__probe = 'v1';\n")
        p.goto(base + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phPage", timeout=15000)
        p.wait_for_function("navigator.serviceWorker && navigator.serviceWorker.getRegistration().then(r => !!(r && r.active))", timeout=15000)
        p.reload(wait_until="load")
        settle(p)
        wait_sw(p)
        v = p.evaluate("fetch('/script/zz_pwa_probe_tmp.js').then(r => r.text())")
        v = p.evaluate("fetch('/script/zz_pwa_probe_tmp.js').then(r => r.text())")
        if "v1" not in v or "/script/zz_pwa_probe_tmp.js" not in p.evaluate("caches.keys().then(ns => Promise.all(ns.map(n => caches.open(n).then(c => c.keys()).then(k => k.map(r => new URL(r.url).pathname))))).then(a => a.flat())"):
            fail("pwa-fresh", "the probe script was not cached by the worker (nothing to test): %r" % v)
        with open(probe, "w") as f:
            f.write("window.__probe = 'v2';\n")
        v = p.evaluate("fetch('/script/zz_pwa_probe_tmp.js').then(r => r.text())")
        if "v2" not in v:
            fail("pwa-fresh", "the first request after a server change got the old script from the worker cache: %r" % v)
    finally:
        c.close()
        try:
            os.remove(probe)
        except OSError:
            pass


def pwa_update_prompt(new_ctx, wait_sw, cache_report, base):
    """A new build waits for the person: Later keeps the old worker, Reload swaps it and reloads exactly once; never during an update or with unsaved changes."""
    current["page"] = "pwa/update-prompt"
    web = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "web"))
    target = os.path.join(web, "offline.html")
    if not os.path.isdir(web):
        print("  note: no src/web next to the smoke test; the update prompt check needs a -dev instance and was skipped")
        return
    info = None
    c, p = new_ctx()
    try:
        info = p.request.get(base + "/api/info/x").json()
    finally:
        c.close()
    if not info.get("Development"):
        print("  note: the update prompt check changes a file's time stamp and needs a -dev instance; skipped on this one")
        return
    c, p = new_ctx()
    navs = []
    try:
        p.goto(base + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phPage", timeout=15000)
        p.wait_for_function("navigator.serviceWorker && navigator.serviceWorker.getRegistration().then(r => !!(r && r.active))", timeout=15000)
        p.reload(wait_until="load")
        settle(p)
        wait_sw(p)
        old = p.evaluate("caches.keys()")
        old_build = [n for n in old if n.startswith("dunree-static-")][0]
        _time.sleep(1.1)
        os.utime(target, None)   # a different newest file time: a dev build gets a different build id, so sw.js changes
        p.evaluate("navigator.serviceWorker.getRegistration().then(r => r.update())")
        p.wait_for_function("navigator.serviceWorker.getRegistration().then(r => !!r.waiting)", timeout=15000)
        p.wait_for_selector("#zxPwaUpdate", timeout=40000)
        if "A new version of Dunree is ready. Reload to use it." not in p.inner_text("#zxPwaUpdate"):
            fail("pwa-update", "the banner text is wrong: %s" % p.inner_text("#zxPwaUpdate"))
        p.screenshot(path=os.path.join(args.out, "pwa-update-banner.png"))
        # Later: the banner goes, the old worker keeps running
        scripts = p.evaluate("navigator.serviceWorker.controller.scriptURL")
        p.click("#zxPwaUpdate .zx-btn--ghost")
        p.wait_for_timeout(300)
        if p.locator("#zxPwaUpdate").count() or not p.evaluate("navigator.serviceWorker.getRegistration().then(r => !!r.waiting)"):
            fail("pwa-update", "Later must hide the banner and leave the new worker waiting")
        if old_build not in p.evaluate("caches.keys()"):
            fail("pwa-update", "Later must keep the old cache")
        # a page opened while the new worker waits (same browser profile): no prompt during an update or with unsaved changes, then one prompt
        state = {"running": True}
        p2 = c.new_page()
        p2.on("pageerror", lambda e: fail("pageerror", "pwa update page: " + str(e)))
        p2.route("**/api/quickstart*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"show":false,"dismissed":true}') if r.request.method == "GET" else r.continue_())
        p2.route("**/api/updater/status*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"state":"running","op":"app","stage":"Downloading"}') if state["running"] else r.continue_())
        p2.add_init_script("window.addEventListener('DOMContentLoaded', () => { document.body.classList.add('zx-has-savebar'); });")
        p2.goto(base + "/#home", wait_until="load")
        settle(p2)
        p2.wait_for_selector("#phPage", timeout=15000)
        p2.wait_for_function("navigator.serviceWorker.getRegistration().then(r => !!r.waiting)", timeout=10000)
        p2.wait_for_timeout(6000)
        if p2.locator("#zxPwaUpdate").count():
            fail("pwa-update", "no reload prompt while a form has unsaved changes")
        p2.evaluate("document.body.classList.remove('zx-has-savebar')")
        p2.wait_for_timeout(17000)
        if p2.locator("#zxPwaUpdate").count():
            fail("pwa-update", "no reload prompt while an update is running")
        state["running"] = False
        p2.wait_for_selector("#zxPwaUpdate", timeout=40000)
        p2.on("framenavigated", lambda f: navs.append(f.url) if f == p2.main_frame else None)
        p2.click("#zxPwaUpdate .zx-btn--primary")
        p2.wait_for_function("navigator.serviceWorker.getRegistration().then(r => !r.waiting)", timeout=15000)
        settle(p2)
        p2.wait_for_timeout(2500)
        if len(navs) != 1:
            fail("pwa-update", "Reload must reload exactly once, saw %d navigations: %s" % (len(navs), navs))
        names = [n for n in p2.evaluate("caches.keys()") if n.startswith("dunree-static-")]
        if len(names) != 1 or names[0] == old_build:
            fail("pwa-update", "after the update the old cache must be gone and a new one exist: %s (old %s)" % (names, old_build))
    finally:
        c.close()


def pwa_tls(br, url):
    current["page"] = "pwa/tls-auto"
    c = br.new_context(viewport={"width": 412, "height": 915}, device_scale_factor=2, is_mobile=True, has_touch=True, user_agent=PWA_ANDROID, ignore_https_errors=True)
    p = c.new_page()
    p.route("**/api/quickstart*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"show":false,"dismissed":true}') if r.request.method == "GET" else r.continue_())
    try:
        p.goto(url + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phInstall .zx-pwa-card", timeout=15000)
        p.wait_for_timeout(1000)
        t = p.inner_text("#phInstall")
        if "uses a certificate your phone does not trust" not in t or "shortcut" not in t:
            fail("pwa-install", "self-signed address: the certificate message is missing: %r" % t[:240])
        p.screenshot(path=os.path.join(args.out, "pwa-install-selfsigned.png"))
    finally:
        c.close()


def pwa_auth(br, url, cache_report):
    current["page"] = "pwa/auth"
    USER, PW = "pwaadmin", "throwaway-Pass-123"
    c = br.new_context(viewport={"width": 412, "height": 915}, device_scale_factor=2, is_mobile=True, has_touch=True, user_agent=PWA_ANDROID, service_workers="allow")
    p = c.new_page()
    p.on("pageerror", lambda e: fail("pageerror", "pwa-auth: " + str(e)))
    try:
        # public without a login, and never a redirect to the login page
        for path, ctype in (("/sw.js", "javascript"), ("/manifest.webmanifest", "manifest+json"), ("/offline.html", "text/html")):
            r = c.request.get(url + path, max_redirects=0)
            if r.status != 200 or ctype not in r.headers.get("content-type", ""):
                fail("pwa-auth", "%s without a session: %s %s" % (path, r.status, r.headers.get("content-type")))
        # clickjacking: no admin answer (login page, public files, the redirect to the login page) may be framed by another origin
        for path in ("/login.html", "/sw.js", "/offline.html", "/index.html"):
            r = c.request.get(url + path, max_redirects=0)
            if r.headers.get("x-frame-options", "").upper() != "SAMEORIGIN" or "frame-ancestors 'self'" not in r.headers.get("content-security-policy", ""):
                fail("pwa-auth", "%s can be framed by another site: X-Frame-Options=%r CSP=%r" % (path, r.headers.get("x-frame-options"), r.headers.get("content-security-policy")))
        for path in ("/index.html", "/main.css", "/api/proxy/list"):
            r = c.request.get(url + path, max_redirects=0)
            if r.status not in (307, 401, 403):
                fail("pwa-auth", "%s without a session must stay closed, got %s" % (path, r.status))
        body = c.request.get(url + "/sw.js").text()
        if "__DUNREE_BUILD__" in body or not re.search(r'const BUILD = "[0-9A-Za-z.\-]+-[0-9a-f]{12}"', body):
            fail("pwa-auth", "an embedded build must carry <version>-<12 hex> in sw.js")
        p.goto(url + "/login.html", wait_until="load")
        settle(p)
        settle(p)
        p.wait_for_selector("#regsiterbtn:visible, #loginbtn:visible", timeout=20000)
        if p.locator("#regsiterbtn").is_visible():
            p.fill("#username", USER); p.fill("#magic", PW); p.fill("#repeatMagic", PW)
            p.click("#regsiterbtn")
            p.wait_for_selector("#loginbtn", state="visible", timeout=10000)
        p.fill("#username", USER); p.fill("#magic", PW)
        p.click("#loginbtn")
        p.wait_for_url(lambda u: "login.html" not in u, timeout=10000)
        p.goto(url + "/#home", wait_until="load")
        settle(p)
        p.wait_for_selector("#phPage", timeout=15000)
        # an embedded (not -dev) build registers by itself
        p.wait_for_function("navigator.serviceWorker && navigator.serviceWorker.getRegistration().then(r => !!(r && r.active))", timeout=20000)
        p.reload(wait_until="load")
        settle(p)
        p.wait_for_function("navigator.serviceWorker.controller", timeout=15000)
        p.wait_for_timeout(1500)
        rep = cache_report(p)
        if rep["bad"] or not rep["urls"]:
            fail("pwa-auth", "cache after login is wrong: %s" % rep)
        # log out: the cache is dropped, and what is asked for without a session (the login redirect) is never stored
        p.evaluate("$.cjax({url: '/api/auth/logout', method: 'POST'})")
        p.wait_for_timeout(1500)
        left = p.evaluate("caches.keys().then(ns => Promise.all(ns.map(n => caches.open(n).then(c => c.keys()).then(k => k.map(r => new URL(r.url).pathname)))))")
        allowed = {"/offline.html", "/img/public/brand/dunree-mark.svg", "/img/public/brand/dunree-mark-dark.svg", "/script/safestorage.js", "/script/i18n.js",
                   "/script/jquery-3.6.0.min.js", "/script/semantic/semantic.min.css", "/script/semantic/semantic.min.js"}
        flat = [u for names in left for u in names]
        if "/offline.html" not in flat:
            fail("pwa-auth", "log out must keep the offline page in the cache (nothing would put it back), entries: %s" % flat)
        if [u for u in flat if u not in allowed]:
            fail("pwa-auth", "log out must drop everything but what the install stored, entries left: %s" % [u for u in flat if u not in allowed])
        # the offline page survives a log out AND a new log in: the VPN-off case still shows the designed page, with its button
        c.set_offline(True)
        try:
            p.goto(url + "/index.html", wait_until="domcontentloaded")
        except Exception:
            pass
        p.wait_for_timeout(800)
        if "Try again" not in p.inner_text("body") or p.title() != "Can't reach Dunree":
            fail("pwa-auth", "after log out the network-off page must be the designed offline page, got title %r text %r" % (p.title(), p.inner_text("body")[:80]))
        c.set_offline(False)
        p.wait_for_timeout(1500)   # the offline page tries again by itself when the network is back
        p.goto(url + "/login.html", wait_until="load")
        settle(p)
        css = p.evaluate("fetch('/main.css').then(r => [r.status, r.redirected, (r.headers.get('content-type') || '')])")
        if "text/css" in css[2]:
            fail("pwa-auth", "/main.css without a session must not answer a style sheet: %s" % css)
        p.wait_for_timeout(800)
        rep = cache_report(p)
        if "/main.css" in rep["urls"] or rep["bad"]:
            fail("pwa-auth", "the login redirect was stored as a style sheet: %s" % rep)
        # a page without a session is passed through (the login page), not replaced by the offline page
        p.goto(url + "/index.html", wait_until="domcontentloaded")
        p.wait_for_timeout(1200)
        if "login.html" not in p.url:
            fail("pwa-auth", "a page without a session must lead to the login page, got %s" % p.url)
        p.screenshot(path=os.path.join(args.out, "pwa-auth-login.png"))
    finally:
        c.close()
