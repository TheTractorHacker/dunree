"""Smoke scenario of the Edit site window layout: (1) the window must clear the top bar (a gap above it) on short and tall screens, and
(2) the embedded editors (aliases, tags, header rules, access rule) must size to their content: no scrollbar of their own inside the
scrolling window. exec()'d by smoke.py (namespace: fail, current, args, os); run alone with --editor-layout-only. It makes its own rule and
removes it."""

import json

EL_HOST = "layout.demo.test"


def editor_layout_ui(pg, ctx):
    def js(expr, arg=None):
        return pg.evaluate(expr, arg) if arg is not None else pg.evaluate(expr)

    def post(url, data):
        return js("""([u, d]) => new Promise(res => $.cjax({url: u, method: 'POST', data: d, success: r => res(r), error: x => res({error: 'HTTP ' + x.status}), dataType: 'json'}))""", [url, data])

    def shot(name):
        pg.screenshot(path=os.path.join(args.out, name), full_page=False)

    current["page"] = "editor-layout"
    base = {"type": "host", "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false", "bpgtls": "false", "cred": "", "ssl": "false"}
    post("/api/proxy/del", {"ep": EL_HOST})
    if post("/api/proxy/add", dict(base, rootname=EL_HOST)) != "OK":
        fail("editor-layout", "could not add " + EL_HOST)
        return
    try:
        for layout in ("sections", "tabs"):
            js("localStorage.setItem('dunree_site_editor_layout', %s)" % json.dumps(layout))
            for (w, h) in ((1366, 600), (1366, 900), (800, 560)):
                pg.set_viewport_size({"width": w, "height": h})
                js("openTabById('httprp')")
                pg.wait_for_timeout(700)
                js("""x => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => { initHttpProxyRuleEditorModal(l.filter(e => e.RootOrMatchingDomain === x)[0]); })""", EL_HOST)
                pg.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=10000)
                pg.wait_for_timeout(1500)
                tag = "%s-%dx%d" % (layout, w, h)

                # 1. the editor is a drawer on the board: it starts under the top bar and runs to the bottom of the screen; it must neither cover the bar nor go past the screen
                r = js("""() => { const m = document.getElementById('httprpEditModal').getBoundingClientRect();
                    const bb = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--zx-topbar-h')) || 52;
                    return {top: m.top, bottom: m.bottom, barBottom: bb, vh: window.innerHeight, left: m.left, right: m.right, vw: window.innerWidth}; }""")
                if r["top"] < r["barBottom"] - 1:
                    fail("editor-layout", "%s: the Edit site window covers the top bar (window top %.0f, bar bottom %.0f)" % (tag, r["top"], r["barBottom"]))
                if r["bottom"] > r["vh"] + 1:
                    fail("editor-layout", "%s: the Edit site window runs past the bottom edge (bottom %.0f of %d)" % (tag, r["bottom"], r["vh"]))
                if r["left"] < 0 or r["right"] > r["vw"]:
                    fail("editor-layout", "%s: the Edit site window is wider than the screen" % tag)

                # 2. embedded editors: no scrollbar of their own. Every section / tab is visited, in Easy and Advanced mode, and every
                # embedded editor that is visible in it is measured (content height against the frame's height).
                seen = set()
                seen_easy = set()
                modes = ["Easy", "Advanced"] if layout == "sections" else [None]
                for mode in modes:
                    if mode:
                        js("(m) => { const b = [...document.querySelectorAll('#httprpEditModal button')].find(e => e.textContent.trim() === m); if (b) b.click(); }", mode)
                        pg.wait_for_timeout(700)
                    ntab = js("document.querySelectorAll('#hrpNav button[role=tab]').length")
                    for i in range(ntab):
                        js("(i) => { const t = document.querySelectorAll('#hrpNav button[role=tab]')[i]; if (t && t.offsetParent !== null) t.click(); }", i)
                        pg.wait_for_timeout(1300)  # the embedded pages load and report their height
                        frames = js("""() => [...document.querySelectorAll("#httprpEditModal [data-hrp-card] .zx-card__body > .wrapper_frame")].map(f => {
                            const card = f.closest('[data-hrp-card]').getAttribute('data-hrp-card'); const vis = f.offsetParent !== null && f.offsetHeight > 0;
                            let doc = 0; try { doc = f.contentDocument.body.scrollHeight; } catch (e) { doc = -1; }
                            return {card, vis, doc, shown: f.clientHeight}; })""")
                        for f in frames:
                            if not f["vis"] or f["doc"] < 0:
                                continue
                            seen.add(f["card"])
                            if mode == "Easy":
                                seen_easy.add(f["card"])
                            print("editor-layout %s %s tab%d: %s content %dpx in a %dpx frame" % (tag, mode or "", i, f["card"], f["doc"], f["shown"]))
                            if f["doc"] > f["shown"] + 4:
                                fail("editor-layout", "%s %s: the %s editor has its own scrollbar (content %dpx in a %dpx frame)" % (tag, mode or "", f["card"], f["doc"], f["shown"]))
                        if layout == "sections" and (w, h) == (1366, 600) and mode == "Advanced" and any(f["card"] == "headers" and f["vis"] for f in frames):
                            js("""() => { const c = document.querySelector("#httprpEditModal [data-hrp-card='headers']"); if (c) c.scrollIntoView({block: 'start'}); }""")
                            pg.wait_for_timeout(600)
                            shot("editor-layout-headers-1366x600.png")
                if layout == "sections" and "headers" not in seen_easy:
                    fail("editor-layout", "%s: the Header rewrite rules card must be available in Easy mode for every rule (a rule with no custom header, HSTS or permission policy looked as if the section was missing)" % tag)
                if "headers" not in seen:
                    fail("editor-layout", "%s: the Headers editor was never visible, so it could not be measured" % tag)
                js("""() => { const b = document.querySelector('#httprpEditModal .hrp-head button:last-child'); if (b) b.click(); }""")
                try:
                    pg.wait_for_selector("#httprpEditModalWrapper", state="hidden", timeout=4000)
                except Exception:
                    js("() => { if (typeof hideHttpProxyRuleEditorModal === 'function') hideHttpProxyRuleEditorModal(); }")
                    pg.wait_for_timeout(500)
        # the Header rewrite rules editor itself, light and dark, desktop and phone width (Easy mode: it is always there)
        js("localStorage.setItem('dunree_site_editor_layout', 'sections'); localStorage.setItem('dunree_site_editor_mode', 'easy')")
        for theme in ("light", "dark"):
            for (w, h) in ((1366, 720), (390, 780)):
                js("setDarkTheme(%s)" % ("true" if theme == "dark" else "false"))
                pg.set_viewport_size({"width": w, "height": h})
                js("openTabById('httprp')")
                pg.wait_for_timeout(700)
                js("""x => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => { initHttpProxyRuleEditorModal(l.filter(e => e.RootOrMatchingDomain === x)[0]); })""", EL_HOST)
                pg.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=10000)
                pg.wait_for_timeout(1800)
                # the mode lives in memory once changed in this page, so switch it the way a user does
                js("() => { const b = [...document.querySelectorAll('#httprpEditModal button')].find(e => e.textContent.trim() === 'Easy'); if (b) b.click(); }")
                pg.wait_for_timeout(900)
                pg.click("#httprpEditModal #hrpTab-advanced")   # the Headers card sits on the Advanced tab of the tabbed editor
                pg.wait_for_timeout(400)
                js("""() => { const c = document.querySelector("#httprpEditModal [data-hrp-card='headers']"); if (c) c.scrollIntoView({block: 'start'}); }""")
                pg.wait_for_timeout(700)
                shot("headers-editor-%s-%d.png" % (theme, w))
                bad = js("""() => { const f = document.querySelector("#httprpEditModal [data-hrp-card='headers'] .wrapper_frame"); if (!f) return 'no frame';
                    if (f.offsetParent === null || f.clientWidth < 100) return 'the Headers card is not on screen in Easy mode';
                    const d = f.contentDocument; const o = d.documentElement; return o.scrollWidth > o.clientWidth + 1 ? 'the editor page scrolls sideways (' + o.scrollWidth + ' > ' + o.clientWidth + ')' : ''; }""")
                if bad:
                    fail("editor-layout", "headers editor %s %dpx: %s" % (theme, w, bad))
                js("() => { if (typeof hideHttpProxyRuleEditorModal === 'function') hideHttpProxyRuleEditorModal(); }")
                pg.wait_for_timeout(500)
    finally:
        js("localStorage.removeItem('theme'); localStorage.removeItem('dunree_site_editor_mode')")
        js("localStorage.removeItem('dunree_site_editor_layout')")
        post("/api/proxy/del", {"ep": EL_HOST})


def input_ring_ui(pg, ctx):
    """Two small control checks, light/dark and desktop/390px: (1) the number inputs in the Edit site window's cards (rate limit, burst,
    WebSocket timeout, ...) keep a real width (>= 80px; Semantic's '.ui.fluid.input > input { width: 0 !important }' once squeezed them to
    28px and clipped '1000'), and (2) a keyboard-focused 'Search engines you let through' chip shows exactly one focus ring (the chip's;
    the checkbox inside adds none). Computed style, not pixels. exec()'d by smoke.py."""

    def js(expr, arg=None):
        return pg.evaluate(expr, arg) if arg is not None else pg.evaluate(expr)

    def post(url, data):
        return js("""([u, d]) => new Promise(res => $.cjax({url: u, method: 'POST', data: d, success: r => res(r), error: x => res({error: 'HTTP ' + x.status}), dataType: 'json'}))""", [url, data])

    host = "ringw.demo.test"
    current["page"] = "input-ring"
    post("/api/proxy/del", {"ep": host})
    if post("/api/proxy/add", {"type": "host", "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false", "bpgtls": "false", "cred": "", "ssl": "false", "rootname": host}) != "OK":
        fail("input-ring", "could not add " + host)
        return
    try:
        for theme in ("light", "dark"):
            for (w, h) in ((1366, 800), (390, 780)):
                tag = "%s-%d" % (theme, w)
                js("setDarkTheme(%s)" % ("true" if theme == "dark" else "false"))
                pg.set_viewport_size({"width": w, "height": h})
                # 1. number inputs of the Edit site window
                js("localStorage.setItem('dunree_site_editor_layout', 'sections'); localStorage.setItem('dunree_site_editor_mode', 'advanced')")
                js("openTabById('httprp')")
                pg.wait_for_timeout(700)
                js("""x => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => { initHttpProxyRuleEditorModal(l.filter(e => e.RootOrMatchingDomain === x)[0]); })""", host)
                pg.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=10000)
                pg.wait_for_timeout(1500)
                js("() => { const b = [...document.querySelectorAll('#httprpEditModal button')].find(e => e.textContent.trim() === 'Advanced'); if (b) b.click(); }")
                pg.wait_for_timeout(800)
                js("() => { const t = [...document.querySelectorAll('#hrpNav button[role=tab]')].find(e => e.textContent.trim() === 'Limits'); if (t) t.click(); }")
                pg.wait_for_timeout(900)
                js("""() => { const c = document.querySelector("#httprpEditModal [data-hrp-card='ratelimit']"); if (c) c.scrollIntoView({block: 'center'}); }""")
                pg.wait_for_timeout(500)
                r = js("""() => [...document.querySelectorAll('#httprpEditModal .ui.input > input:not([type=checkbox]):not([type=radio]):not([type=hidden])')].map(i => {
                    const b = i.getBoundingClientRect(); return {cls: i.className || i.type, w: b.width, vis: i.offsetParent !== null && b.width > 0 || (i.offsetParent !== null && getComputedStyle(i).display !== 'none'),
                    clipped: i.type === 'number' && (() => { const st = getComputedStyle(i); const c = document.createElement('canvas').getContext('2d'); c.font = st.font;
                        return c.measureText('1000').width + parseFloat(st.paddingLeft) + parseFloat(st.paddingRight) > b.width; })()}; })""")
                seen = {x["cls"] for x in r if x["vis"]}
                for need in ("RateLimit", "RateLimitBurst"):
                    if need not in seen:
                        fail("input-ring", "%s: the %s input is not visible in the Edit site window" % (tag, need))
                for x in r:
                    if x["vis"] and x["w"] < 80:
                        fail("input-ring", "%s: the input %s is only %.0fpx wide (needs >= 80px)" % (tag, x["cls"], x["w"]))
                    if x["vis"] and x["clipped"]:
                        fail("input-ring", "%s: a value like 1000 does not fit in %s" % (tag, x["cls"]))
                print("input-ring %s: %d inputs measured, min %.0fpx" % (tag, len(r), min([x["w"] for x in r if x["vis"]] or [0])))
                pg.screenshot(path=os.path.join(args.out, "input-ratelimit-%s.png" % tag))
                js("() => { if (typeof hideHttpProxyRuleEditorModal === 'function') hideHttpProxyRuleEditorModal(); }")
                pg.wait_for_timeout(500)

                # 2. chip focus ring
                js("openTabById('seccenter')")
                pg.wait_for_timeout(700)
                pg.dispatch_event("#secTabs .item[data-sec='bots']", "click")
                try:
                    pg.wait_for_selector("#brGood label.zx-chip input.gb", state="attached", timeout=8000)
                except Exception:
                    fail("input-ring", "%s: no search engine chips on the Bot rules tab" % tag)
                    continue
                pg.wait_for_timeout(600)
                js("() => document.querySelector('#brGood label.zx-chip').scrollIntoView({block: 'center'})")
                pg.focus("#brGood label.zx-chip input.gb")
                pg.keyboard.press("Shift+Tab")
                pg.keyboard.press("Tab")  # a keyboard move, so :focus-visible applies
                info = js("""() => { const inp = document.activeElement; const chip = inp && inp.closest && inp.closest('label.zx-chip');
                    if (!chip || !inp.matches(':focus-visible')) return {err: 'focus is not on a chip checkbox'};
                    const ring = (el) => { const s = getComputedStyle(el); let n = 0;
                        if (s.boxShadow && s.boxShadow !== 'none') n++;
                        if (s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0) n++; return n; };
                    const unfocused = (() => { const c2 = [...document.querySelectorAll('#brGood label.zx-chip')].find(c => c !== chip); return c2 ? ring(c2.querySelector('input')) : 0; })();
                    return {chip: ring(chip), box: ring(inp) - unfocused}; }""")
                if info.get("err"):
                    fail("input-ring", "%s: %s" % (tag, info["err"]))
                elif info["chip"] + max(info["box"], 0) != 1:
                    fail("input-ring", "%s: a focused chip must show exactly one focus ring, found chip=%d + checkbox=%d" % (tag, info["chip"], info["box"]))
                pg.screenshot(path=os.path.join(args.out, "chip-focus-%s.png" % tag))
    finally:
        js("setDarkTheme(false); localStorage.removeItem('dunree_site_editor_mode'); localStorage.removeItem('dunree_site_editor_layout')")
        post("/api/proxy/del", {"ep": host})
        pg.set_viewport_size({"width": 1366, "height": 800})
