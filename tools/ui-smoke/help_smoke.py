"""Smoke scenario of the built-in help: the "?" popovers (popover on a computer, sheet on a phone), the Help page and its search, the
guide text (safe rendering, same keys as en.json), Help > API, and the Burst traffic panel of the site editor and of Status > Tune.
exec()'d by smoke.py (namespace: fail, current, args, os, re); run alone with --helpkit-only (see help_run.sh).
It seeds two rules (one with a rate limit of 30 per second and burst 30 that gets one 118 request page load from one visitor, one
quiet), checks light and dark at 1366 and 390 px, and removes its rules."""

import http.client
import http.server
import json
import socketserver
import ssl
import threading

HS_BUSY, HS_QUIET = "helpbusy.demo.test", "helpquiet.demo.test"


def help_ui(pg, ctx):
    base = int(args.url.rsplit(":", 1)[1].split("/")[0])
    proxy_port, up_port = base + 1, base + 2

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        wbufsize = 65536  # headers and body leave in one segment (no 40 ms Nagle wait per request)

        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b"x"
            self.send_response(200)
            self.send_header("Content-Length", "1")
            self.end_headers()
            self.wfile.write(body)

    class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = S(("127.0.0.1", up_port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def js(expr, arg=None):
        return pg.evaluate(expr, arg) if arg is not None else pg.evaluate(expr)

    def post(path, data):
        return js("""([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d, success: r => res(r), error: e => res({error: 'http ' + e.status})}))""", [path, data])

    def shot(name):
        pg.screenshot(path=os.path.join(args.out, name), full_page=False)

    def overflow(tag):
        if js("document.documentElement.scrollWidth > document.documentElement.clientWidth + 1"):
            fail("help", f"{tag}: the page scrolls sideways")

    def go(hash_):
        """open a page of the admin UI by its hash (a same-document navigation never reaches 'networkidle' while a page polls)"""
        js("h => { if (location.hash === h) { window.dispatchEvent(new HashChangeEvent('hashchange')); } else { location.hash = h; } }", hash_)
        pg.wait_for_timeout(700)

    def theme(want):
        dark = js("document.body.classList.contains('darkTheme')")
        if dark != (want == "dark"):
            js("toggleTheme()")
            pg.wait_for_timeout(300)

    def page_load(host, n=118):
        """one visitor loads a page of n requests: 12 parallel connections, all inside one second"""
        codes, lock = {}, threading.Lock()
        tls_mode = {"v": None}

        def conn(tls):
            return (http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=8, context=ssl._create_unverified_context()) if tls
                    else http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=8))

        for tls in (False, True):   # which scheme the proxy port speaks
            try:
                c = conn(tls)
                c.request("GET", "/probe", headers={"Host": "probe.invalid"})
                r = c.getresponse()
                r.read()
                c.close()
                if r.status != 400:
                    tls_mode["v"] = tls
                    break
            except Exception:
                continue
        if tls_mode["v"] is None:
            return {}
        go = threading.Barrier(12)

        def worker(k):
            try:
                c = conn(tls_mode["v"])
                c.connect()
                go.wait(timeout=10)
                for i in range(k, n, 12):
                    c.request("GET", "/asset%d.js" % i, headers={"Host": host})
                    r = c.getresponse()
                    r.read()
                    with lock:
                        codes[r.status] = codes.get(r.status, 0) + 1
                c.close()
            except Exception:
                pass

        ts = [threading.Thread(target=worker, args=(k,)) for k in range(12)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        return codes

    current["page"] = "help"
    pg.set_viewport_size({"width": 1366, "height": 900})
    try:
        for h in (HS_BUSY, HS_QUIET):
            post("/api/proxy/del", {"ep": h})
            r = post("/api/proxy/add", {"type": "host", "rootname": h, "ep": "127.0.0.1:%d" % up_port, "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
            if isinstance(r, dict) and r.get("error"):
                fail("help", f"seeding {h} failed: {r}")
                return
        post("/api/proxy/edit", {"rootname": HS_BUSY, "rate": "true", "ratenum": "30", "rateburst": "30", "ratedry": "false"})
        post("/api/proxy/edit", {"rootname": HS_QUIET, "rate": "true", "ratenum": "30", "rateburst": "200", "ratedry": "false"})
        go("#help")
        pg.wait_for_selector("#helpPage .hp-card", timeout=15000)
        pg.wait_for_timeout(500)

        # ---- the page load that fills the panel: 118 requests of one visitor; about 30 pass, the rest get a 429 ----
        print("help: page is up, sending the page load", flush=True)
        pg.on("crash", lambda *a: print("help: THE PAGE CRASHED", flush=True))
        codes = page_load(HS_BUSY)
        if codes.get(429, 0) < 50 or codes.get(200, 0) < 20:
            fail("help", f"the seeded page load did not meet the limit as planned: {codes}")
        print("help: page load answered", codes)
        pg.wait_for_timeout(10500)   # the slot of that page load closes within 10 seconds

        # ---- 1. Help page: guide cards, search, deep link, safe rendering ----
        cards = js("document.querySelectorAll('#helpPage .hp-card').length")
        if cards < 6:
            fail("help", f"the Help page lists {cards} cards, 5 guides and the API are expected")
        titles = js("[...document.querySelectorAll('#helpPage .hp-card b')].map(b => b.textContent.trim())")
        if "Rate limiting" not in titles or "Burst traffic" not in titles:
            fail("help", f"guide titles missing: {titles}")
        pg.wait_for_function("[...document.querySelectorAll('#helpPage .hp-mins')].every(e => e.textContent.trim() !== '')", timeout=8000)
        cats = js("[...document.querySelectorAll('#helpPage .hp-cat')].map(e => e.textContent.trim())")
        mins = js("[...document.querySelectorAll('#helpPage .hp-mins')].map(e => e.textContent.trim())")
        if cats[:3] != ["Start here", "Security", "Network"] or len(mins) < 8 or not all(m.endswith("minute") or m.endswith("minutes") for m in mins):
            fail("help", f"guides must be grouped (Start here, Security, Network) with a reading time each: {cats} {mins}")
        longest = js("Math.max(...[...document.querySelectorAll('#helpPage .hp-card span')].map(e => e.textContent.length))")
        if longest > 135:
            fail("help", f"a guide card shows more than one short line ({longest} characters)")
        pg.fill("#hpQ", "burst")
        pg.wait_for_selector("#helpPage .hp-result", timeout=8000)
        res = js("[...document.querySelectorAll('#helpPage .hp-result')].map(b => b.innerText.replace(/\\s+/g, ' '))")
        if not any("Rate limiting" in r for r in res) or not any("Burst traffic" in r for r in res):
            fail("help", f"searching burst must find both guides: {res}")
        pg.fill("#hpQ", "zzzzqq")
        pg.wait_for_selector("#helpPage .hp-empty", timeout=8000)
        pg.fill("#hpQ", "429")
        pg.wait_for_selector("#helpPage .hp-result", timeout=8000)
        pg.click("#helpPage .hp-result")
        pg.wait_for_selector("#helpPage .hp-article h2", timeout=8000)
        pg.wait_for_timeout(500)
        shot("help-guide-1366-light.png")
        go("#help/rate-limiting.burst")
        pg.wait_for_selector("#help-burst", timeout=10000)
        pg.wait_for_timeout(500)
        top = js("document.getElementById('help-burst').getBoundingClientRect().top")
        if not (0 <= top < 300):
            fail("help", f"the deep link #help/rate-limiting.burst must scroll to the section (top {top})")
        # same keys as en.json, so a translation can find every block
        miss = js("""async () => { const en = (await (await fetch('/locales/en.json')).json()).strings, out = [];
            for (const g of ZxHelp.GUIDES) { const md = await (await fetch('/help/' + g.id + '.md')).text(); for (const k of ZxHelp.keys(md)) { if (!(k in en)) out.push(g.id + ': ' + k.slice(0, 60)); } } return out; }""")
        if miss:
            fail("help", f"guide text missing from en.json (run tools/i18n/extract.py): {miss[:5]}")
        # safe rendering: raw HTML and bad links in a guide never become elements
        bad = js("""() => { window.__xss = 0; const box = document.createElement('div'); document.body.appendChild(box);
            ZxHelp.render(ZxHelp.parse('# T\\n\\nHello <img src=x onerror="window.__xss=1"> and [bad](javascript:alert(1)) and [ok](https://example.com) and [guide](burst-traffic.md#burst-panel)\\n\\n<script>window.__xss=2</script>\\n\\n- <b>x</b>'), box, {});
            const r = {img: box.querySelectorAll('img').length, script: box.querySelectorAll('script').length, b: box.querySelectorAll('b').length,
              hrefs: [...box.querySelectorAll('a')].map(a => a.getAttribute('href')), rel: box.querySelector('a[href^="https"]').rel, xss: window.__xss, text: box.textContent};
            box.remove(); return r; }""")
        if bad["img"] or bad["script"] or bad["b"] or bad["xss"] or any((h or "").startswith("javascript") for h in bad["hrefs"]) or "noopener" not in bad["rel"]:
            fail("help", f"a guide must render as text only: {bad}")
        if "<img" not in bad["text"]:
            fail("help", "raw HTML of a guide must be shown as text")

        # ---- 2. the site editor: ? buttons and the Burst traffic panel ----
        def open_editor(host):
            js("openTabById('httprp')")
            pg.wait_for_timeout(500)
            js("""x => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => { initHttpProxyRuleEditorModal(l.filter(e => e.RootOrMatchingDomain === x)[0]); })""", host)
            pg.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=10000)
            pg.wait_for_timeout(900)
            js("HrpEditor.setMode('advanced')")
            pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=limits]")
            pg.wait_for_timeout(700)
            js("""() => { const c = document.querySelector('#httprpEditModal [data-hrp-card="ratelimit"]'); if (c) c.scrollIntoView({block: 'start'}); }""")
            pg.wait_for_timeout(600)

        def close_editor():
            js("""() => { const b = document.querySelector('#httprpEditModal button.httpProxyEditClosePC, #httprpEditModal .httpProxyEditClosePC'); if (b) b.click(); }""")
            pg.wait_for_timeout(400)

        for (w, h) in ((1366, 900), (390, 844)):
            pg.set_viewport_size({"width": w, "height": h})
            for th in ("light", "dark"):
                tag = f"{w}-{th}"
                theme(th)
                open_editor(HS_BUSY)
                buttons = js("[...document.querySelectorAll('#httprpEditModal [data-hrp-card=\"ratelimit\"] .zx-helpbtn')].map(b => b.dataset.help)")
                for want in ("rate-limiting#rate-limit", "rate-limiting#rate", "rate-limiting#burst", "rate-limiting#dry-run"):
                    if want not in buttons:
                        fail("help", f"{tag}: the rate limit card needs a ? button for {want}, has {buttons}")
                # the ? must really show: on a phone it is drawn by ::after, whose font size must not be 0
                glyph = js("""() => [...document.querySelectorAll('#httprpEditModal [data-hrp-card="ratelimit"] .zx-helpbtn')].map(b => { const a = getComputedStyle(b, '::after'), r = getComputedStyle(b); return (a.content && a.content !== 'none' && a.content !== 'normal') ? parseFloat(a.fontSize) : parseFloat(r.fontSize); })""")
                if not glyph or min(glyph) < 10:
                    fail("help", f"{tag}: the ? glyph must be visible (font sizes {glyph})")
                lw = js("() => { const l = document.querySelector('#httprpEditModal .hrp-dryrow .ui.checkbox label'); return l ? l.getBoundingClientRect().width : 0; }")
                if w <= 748 and lw < 200:
                    fail("help", f"{tag}: the dry run label is only {lw}px wide on a phone")
                # the burst button opens the explanation
                sel = '#httprpEditModal [data-help="rate-limiting#burst"]'
                pg.click(sel)
                pg.wait_for_selector(".zx-helppop", timeout=5000)
                pg.wait_for_timeout(300)
                info = js("""() => { const p = document.querySelector('.zx-helppop'), r = p.getBoundingClientRect(); return {text: p.innerText, sheet: p.classList.contains('is-sheet'), left: r.left, right: r.right, top: r.top, bottom: r.bottom,
                    vw: innerWidth, vh: innerHeight, title: (p.querySelector('.zx-helppop__title') || {}).textContent, expanded: document.querySelector('%s').getAttribute('aria-expanded'), role: p.getAttribute('role')}; }""" % sel)
                if info["title"] != "Burst" or "bucket" not in info["text"] or "Read the full guide" not in info["text"]:
                    fail("help", f"{tag}: the burst help must explain burst with the bucket and link to the guide: {info['text'][:120]!r}")
                if info["sheet"] != (w <= 748):
                    fail("help", f"{tag}: sheet is {info['sheet']}, a phone gets a sheet and a computer a popover")
                if info["left"] < -1 or info["right"] > info["vw"] + 1 or info["top"] < -1 or info["bottom"] > info["vh"] + 1:
                    fail("help", f"{tag}: the help is partly off the screen {info}")
                if info["expanded"] != "true" or info["role"] != "dialog":
                    fail("help", f"{tag}: aria-expanded / role wrong {info}")
                shot(f"help-popover-{tag}.png")
                pg.keyboard.press("Escape")
                pg.wait_for_timeout(200)
                if js("document.querySelector('.zx-helppop') !== null"):
                    fail("help", f"{tag}: Escape must close the help")
                if js("document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.help : ''") != "rate-limiting#burst":
                    fail("help", f"{tag}: the focus must go back to the ? button")
                # a click outside closes it too
                pg.click(sel)
                pg.wait_for_selector(".zx-helppop", timeout=5000)
                js("document.querySelector('#httprpEditModal [data-hrp-card=\"ratelimit\"] .zx-card__desc').dispatchEvent(new MouseEvent('click', {bubbles: true}))")
                pg.wait_for_timeout(200)
                if js("document.querySelector('.zx-helppop') !== null"):
                    fail("help", f"{tag}: a click outside must close the help")

                # the Burst traffic panel (the quiet rule below has none yet)
                pg.click("#httprpEditModal #hrpTab-limits")   # the editor is a drawer with tabs: the burst panel lives on Limits
                pg.wait_for_selector("#httprpEditModal .zx-burst .zx-burst__stats", timeout=15000)
                pn = js("""() => { const b = document.querySelector('#httprpEditModal .zx-burst'); const stats = {}; b.querySelectorAll('.zx-burst__stat').forEach(s => { stats[s.querySelector('dt').textContent] = s.querySelector('dd').textContent; });
                    const svg = b.querySelector('svg'); const r = b.getBoundingClientRect();
                    return {stats, bars: b.querySelectorAll('rect.bar').length, over: b.querySelectorAll('rect.bar.over').length, line: !!b.querySelector('line.setting'), label: (b.querySelector('.setting-label') || {}).textContent,
                      advice: (b.querySelector('.zx-burst__advice') || {}).innerText, apply: !!b.querySelector('.zx-burst__advice button'), aria: svg.getAttribute('aria-label'), left: r.left, right: r.right,
                      table: b.querySelectorAll('tbody tr').length, vw: innerWidth, help: !!b.querySelector('.zx-helpbtn')}; }""")
                peak = int((pn["stats"].get("Highest burst seen", "0").split()[0]).replace(",", "") or 0)
                if peak < 50 or peak > 118:
                    fail("help", f"{tag}: the highest burst seen should be about 118 (50 to 118 when the second boundary split it), got {pn['stats']}")
                if "Visitors loaded up to" not in (pn["advice"] or "") or "We suggest a burst of" not in pn["advice"] or not pn["apply"]:
                    fail("help", f"{tag}: the panel needs the plain suggestion with a Use button: {pn['advice']!r}")
                if pn["bars"] < 1 or pn["over"] < 1 or not pn["line"] or pn["label"] != "Burst 30" or pn["table"] < 1 or not pn["help"]:
                    fail("help", f"{tag}: chart parts missing {pn}")
                if pn["right"] > pn["vw"] + 1 or pn["left"] < -1:
                    fail("help", f"{tag}: the burst panel is wider than the screen {pn}")
                overflow(tag + " editor")
                pg.evaluate("document.querySelector('#httprpEditModal .zx-burst').scrollIntoView({block: 'center'})")
                pg.wait_for_timeout(300)
                shot(f"help-burst-panel-{tag}.png")
                if (w, th) == (1366, "light"):
                    # Use 200 only fills the field: nothing is saved, the editor knows it has changes
                    before = js("fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => l.filter(e => e.RootOrMatchingDomain === '%s')[0].RateLimitBurst)" % HS_BUSY)
                    pg.click("#httprpEditModal .zx-burst__advice button")
                    pg.wait_for_timeout(500)
                    val = js("document.querySelector('#httprpEditModal [data-hrp-card=\"ratelimit\"] .RateLimitBurst').value")
                    after = js("fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => l.filter(e => e.RootOrMatchingDomain === '%s')[0].RateLimitBurst)" % HS_BUSY)
                    if val != "200":
                        fail("help", f"Use must fill the burst field with the suggestion, it holds {val!r}")
                    if after != before:
                        fail("help", f"Use must never save by itself: burst was {before}, is {after}")
                    line = js("document.querySelector('#httprpEditModal .zx-burst .setting-label').textContent")
                    if line != "Burst 200":
                        fail("help", f"the chart line must follow the field, it says {line!r}")
                    if "Filled in" not in js("document.querySelector('#httprpEditModal .zx-burst__advice').innerText"):
                        fail("help", "after Use the panel must say that nothing is saved until Save")
                close_editor()
                if js("document.querySelector('#httprpEditModal') && document.querySelector('#httprpEditModal').offsetParent !== null"):
                    # an editor with unsaved changes asks first: leave it by reloading the page state
                    go("#httprp")
                    pg.wait_for_timeout(500)

        # the quiet rule: calm "no data yet"
        pg.set_viewport_size({"width": 1366, "height": 900})
        theme("light")
        open_editor(HS_QUIET)
        pg.wait_for_selector("#httprpEditModal .zx-burst__empty", timeout=15000)
        txt = js("document.querySelector('#httprpEditModal .zx-burst__empty').innerText")
        if "No visitors measured yet" not in txt:
            fail("help", f"a site without traffic must say so calmly: {txt!r}")
        shot("help-burst-panel-nodata.png")
        go("#httprp")
        pg.wait_for_timeout(500)

        # ---- 3. Status > Tune: a button per row opens the same panel under it ----
        for (w, h) in ((1366, 900), (390, 844)):
            pg.set_viewport_size({"width": w, "height": h})
            go("#status")
            pg.wait_for_timeout(800)
            if w < 750:
                # the Status page of a phone has no map: Tune is a computer feature
                continue
            if pg.is_visible("#diagramTuneBtn"):
                if js("document.getElementById('tunePanel').hidden"):
                    pg.click("#diagramTuneBtn")
                pg.wait_for_selector("#tunePanel .tuneRow:not(.tuneHead)", timeout=15000)
                pg.click('#tunePanel button[aria-label="Burst traffic: %s"]' % HS_BUSY)
                try:
                    pg.wait_for_selector("#tunePanel .zx-burst .zx-burst__stats", timeout=15000)
                except Exception:
                    shot("help-tune-burst-missing.png")
                    fail("help", "Tune: the Burst traffic panel did not show numbers: " + js("document.getElementById('tunePanel').innerText.slice(0, 600)"))
                    return
                pg.wait_for_timeout(6500)   # the table refreshes every 5 seconds: the open panel must survive it
                if not js("!!document.querySelector('#tunePanel .zx-burst .zx-burst__stats')"):
                    fail("help", "the Burst traffic panel of Tune must stay open when the table refreshes")
                if not js("!!document.querySelector('#tunePanel .zx-helpbtn')"):
                    fail("help", "Tune needs its ? button")
                overflow("tune")
                shot(f"help-tune-burst-{w}.png")
            else:
                fail("help", "the Tune button is not on the Status page")

        # ---- 4. Help > API ----
        for (w, h) in ((1366, 900), (390, 844)):
            pg.set_viewport_size({"width": w, "height": h})
            for th in ("light", "dark"):
                tag = f"api-{w}-{th}"
                theme(th)
                go("#helpapi")
                js("() => { const q = document.getElementById('haQ'); if (q && q.value) { q.value = ''; q.dispatchEvent(new Event('input')); } }")
                try:
                    pg.wait_for_selector("#helpApiPage .ha-op", timeout=15000)
                except Exception:
                    shot("help-api-missing.png")
                    fail("help", "the API page shows no calls: hash %s, page text %r" % (js("location.hash"), js("(document.getElementById('haOps') || {innerText: 'no list'}).innerText.slice(0, 300)")))
                    return
                pg.wait_for_timeout(400)
                api = js("""() => { const first = document.getElementById('haFirst').textContent, ops = document.querySelectorAll('#helpApiPage .ha-op').length;
                    return {first, ops, origin: location.origin, text: document.getElementById('helpApiPage').innerText, tok: /zrx_[A-Za-z0-9]{8,}/.test(document.getElementById('helpApiPage').innerHTML),
                      analytics: [...document.querySelectorAll('#helpApiPage .ha-path')].some(e => e.textContent === '/api/v1/proxy/ratelimit/analytics')}; }""")
                if api["origin"] not in api["first"] or "YOUR_TOKEN" not in api["first"]:
                    fail("help", f"{tag}: the first example must use this address and the placeholder: {api['first']!r}")
                if api["ops"] < 15 or not api["analytics"]:
                    fail("help", f"{tag}: the API page must list the calls ({api['ops']}) including the burst analytics")
                if api["tok"]:
                    fail("help", f"{tag}: the API page must never show a token")
                if "Create a token" not in api["text"] or "Open API tokens" not in api["text"]:
                    fail("help", f"{tag}: the token step is missing")
                overflow(tag)
                # an example uses this host and the copy button works
                pg.fill("#haQ", "ratelimit/analytics")
                pg.wait_for_timeout(300)
                vis = js("[...document.querySelectorAll('#helpApiPage .ha-op')].filter(d => !d.hidden).length")
                if vis != 1:
                    fail("help", f"{tag}: searching ratelimit/analytics must leave one call, {vis} shown")
                js("document.querySelector('#helpApiPage .ha-op:not([hidden])').open = true")
                ex = js("document.querySelector('#helpApiPage .ha-op:not([hidden]) pre').textContent")
                if api["origin"] not in ex or "host=app.example.com" not in ex or "YOUR_TOKEN" not in ex:
                    fail("help", f"{tag}: the analytics example must carry this address, the host and the placeholder: {ex!r}")
                ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=args.url)
                pg.click("#helpApiPage .ha-op:not([hidden]) button[data-ha-copy]")
                pg.wait_for_timeout(300)
                clip = js("navigator.clipboard.readText().catch(() => '')")
                if clip != ex:
                    fail("help", f"{tag}: the copy button must put the example on the clipboard")
                overflow(tag + " open")
                shot(f"help-api-{tag}.png")

        # ---- 5. Help page on a phone and in the dark ----
        for (w, h) in ((390, 844), (1366, 900)):
            pg.set_viewport_size({"width": w, "height": h})
            for th in ("light", "dark"):
                theme(th)
                go("#help/burst-traffic")
                pg.wait_for_selector("#helpPage .hp-article h2", timeout=10000)
                pg.wait_for_timeout(500)
                overflow(f"help-{w}-{th}")
                if js("document.querySelector('#helpPage .hp-article').scrollWidth > document.querySelector('#helpPage .hp-article').clientWidth + 1"):
                    fail("help", f"help-{w}-{th}: the guide scrolls sideways inside its card")
                shot(f"help-guide-{w}-{th}.png")
        # the menu has the Help group (Guides and API)
        theme("light")
        pg.set_viewport_size({"width": 1366, "height": 900})
        go("#status")
        pg.wait_for_timeout(500)
        # Help sits inside the collapsed Advanced group, so its text is not visible: read the menu data and the DOM text
        menu = js("document.getElementById('navTree').textContent").lower()
        pages = js("(window.ZxNav && ZxNav.find('help') && ZxNav.find('helpapi')) ? [ZxNav.find('help').group.label, ZxNav.find('help').item.label, ZxNav.find('helpapi').item.label] : []")
        if "guides" not in menu or [str(x).lower() for x in pages] != ["advanced", "guides", "api"]:   # the boards draw one flat Advanced list
            fail("help", f"the Advanced list needs Guides and API: {pages} {menu[:200]!r}")
    finally:
        for h in (HS_BUSY, HS_QUIET):
            post("/api/proxy/del", {"ep": h})
        srv.shutdown()
