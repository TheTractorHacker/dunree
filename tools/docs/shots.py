"""Takes the screenshots of the in-app guides from a throw-away Dunree with made-up sites (see shots_run.sh).
Run it again after a screen changed: every picture in src/web/help/img is made here."""
import argparse, os, sys
from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--only", default="")
a = ap.parse_args()
os.makedirs(a.out, exist_ok=True)

SITES = ["photos.example.com", "files.example.com", "home.example.com"]


def main():
    with sync_playwright() as p:
        br = p.chromium.launch()
        pg = br.new_page(viewport={"width": 1280, "height": 800})
        errors = []
        # the pictures ship to everybody: never this machine's public address or name
        def own_network(route):
            res = route.fetch()
            body = res.json()
            if "ownip" in body:
                body["ownip"] = "203.0.113.10"
            route.fulfill(response=res, json=body)
        pg.route("**/api/proxy/ratelimit/local", own_network)
        pg.on("pageerror", lambda e: (errors.append(str(e)), print("page error:", e, flush=True)))
        pg.goto(a.url + "/", wait_until="networkidle")
        print("chromium", br.version, "base-select", pg.evaluate("CSS.supports('appearance', 'base-select')"))

        def post(path, data):
            return pg.evaluate("([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d, success: r => res(r), error: e => res({error: 'http ' + e.status})}))", [path, data])

        for h in SITES:
            post("/api/proxy/add", {"type": "host", "rootname": h, "ep": "192.0.2.10:8080", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false", "rate": "false"})

        def page(tag, wait):
            pg.evaluate("t => openTabById(t)", tag)
            pg.wait_for_selector(wait, state="visible", timeout=15000)
            pg.wait_for_timeout(900)

        def shot(name, selector=None, **kw):
            if a.only and name not in a.only.split(","):
                return
            path = os.path.join(a.out, name + ".png")
            if selector:
                pg.locator(selector).first.screenshot(path=path)
            else:
                # the content area only: the side menu shows the server's name and load
                box = pg.evaluate("(() => { const c = document.querySelector('.contentWindow'); return c ? c.getBoundingClientRect().left : 0; })()")
                full = pg.evaluate("(() => { const w = document.getElementById('httprpEditModalWrapper'); return !!w && getComputedStyle(w).display !== 'none'; })()")
                x = 0 if full else max(0, int(box))
                pg.screenshot(path=path, clip={"x": x, "y": 52, "width": 1280 - x, "height": 748}, **kw)
            print("shot", name)

        # ---- rate limiting
        page("httprp", "#httpProxyList tr.ptRow")
        shot("sites-list")
        pg.on("console", lambda m: print("console", m.type, m.text) if m.type == "error" else None)
        pg.click("#ptRateDefault")
        pg.wait_for_selector(".zx-dialog", state="visible", timeout=8000)
        pg.wait_for_timeout(400)
        shot("rate-defaults", ".zx-dialog")
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(500)
        pg.evaluate("h => ProxyTable.openEditor(h)", SITES[0])
        pg.wait_for_selector("#hrpTab-limits", state="visible")
        pg.click("#hrpTab-limits")
        pg.wait_for_selector("#httprpEditModal .RateLimit", state="visible")
        pg.check("#httprpEditModal .RequireRateLimit", force=True)
        pg.fill("#httprpEditModal .RateLimit", "50")
        pg.fill("#httprpEditModal .RateLimitBurst", "300")
        pg.locator("#hrpc-ratelimit").scroll_into_view_if_needed()
        pg.wait_for_timeout(1200)
        shot("rate-limit")
        for name, tag, wait in (("game-servers", "streamproxy", "#streamProxyPage"), ("dns-cleanup", "dnscleanup", "#dcAccess"), ("cluster", "cluster", "#clusterPage"),
                                ("floating-ip", "floatingip", "#floatingipPage"), ("api-tokens", "apitokens", "#apiTokensPage"), ("install-app", "settings", "#settingsPage")):
            pg.on("dialog", lambda d: d.accept())
            pg.goto(a.url + "/", wait_until="load")   # fresh: no unsaved editor to ask about
            pg.wait_for_selector("#httpProxyList, #mainmenu", state="attached")
            pg.wait_for_timeout(800)
            page(tag, wait)
            # a note about this machine's own floating IP service is not part of the page a reader sees
            pg.evaluate("() => document.querySelectorAll('#floatingipPage .zx-callout').forEach(e => { if (e.textContent.includes('runs a floating IP')) e.remove(); })")
            shot(name)
        pg.evaluate("openTabById('httprp')")
        pg.keyboard.press("Control+K")
        pg.wait_for_timeout(500)
        pg.keyboard.type("rate limit")
        pg.wait_for_timeout(1500)
        shot("search-rate-limit", ".zx-palette")
        for e in errors:
            print("page error:", e)
        br.close()
        return 1 if errors else 0


sys.exit(main())
