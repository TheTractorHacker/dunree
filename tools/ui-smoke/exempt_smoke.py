"""Smoke scenario of "Never rate limit these visitors": the refused visitors list under Burst traffic (Exempt this visitor, Exempt for 24
hours, Exempt their network with its second question), the exemption list of the site editor (add, remove, paths, long lived streams, the
NetBird fill-in, secret), real traffic through the proxy before and after, the ? help, and the NetBird preset. Light and dark at 1366 and 390.
exec()'d by smoke.py (namespace: fail, current, args, os, re); run alone with --exempt-only (see exempt_run.sh). Needs the proxy port = UI port + 1
and UI port + 2 free. Seeds one rule and removes it."""

import http.client
import http.server
import json
import socketserver
import ssl
import threading

EX_HOST = "exempt.demo.test"


def exempt_ui(pg, ctx):
    base = int(args.url.rsplit(":", 1)[1].split("/")[0])
    proxy_port, up_port = base + 1, base + 2

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        wbufsize = 65536

        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "1")
            self.end_headers()
            self.wfile.write(b"x")

    class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = S(("127.0.0.1", up_port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def js(expr, arg=None):
        return pg.evaluate(expr, arg) if arg is not None else pg.evaluate(expr)

    def post(path, data):
        return js("""([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d, success: r => res(r), error: e => res({error: 'http ' + e.status})}))""", [path, data])

    def api(extra=""):
        return js("""h => fetch('/api/proxy/ratelimit/exempt?host=' + encodeURIComponent(h), {cache: 'no-store'}).then(r => r.json())""", EX_HOST)

    def shot(name):
        pg.screenshot(path=os.path.join(args.out, name), full_page=False)

    def overflow(tag):
        if js("document.documentElement.scrollWidth > document.documentElement.clientWidth + 1"):
            fail("exempt", f"{tag}: the page scrolls sideways")

    def theme(want):
        dark = js("document.body.classList.contains('darkTheme')")
        if dark != (want == "dark"):
            js("toggleTheme()")
            pg.wait_for_timeout(300)

    tls_mode = {"v": None}

    def conn():
        if tls_mode["v"] is None:
            for tls in (False, True):
                try:
                    c = (http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=8, context=ssl._create_unverified_context()) if tls
                         else http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=8))
                    c.request("GET", "/probe", headers={"Host": "probe.invalid"})
                    r = c.getresponse(); r.read(); c.close()
                    if r.status != 400:
                        tls_mode["v"] = tls
                        break
                except Exception:
                    continue
        tls = tls_mode["v"]
        return (http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=8, context=ssl._create_unverified_context()) if tls
                else http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=8))

    def traffic(n=118, path="/asset%d.js", headers=None):
        """n requests from this machine (127.0.0.1) inside about a second; returns {status: count}"""
        codes, lock = {}, threading.Lock()
        conn()  # find the scheme first
        gate = threading.Barrier(12)

        def worker(k):
            try:
                c = conn(); c.connect(); gate.wait(timeout=10)
                for i in range(k, n, 12):
                    h = {"Host": EX_HOST}
                    h.update(headers or {})
                    c.request("GET", (path % i) if "%d" in path else path, headers=h)
                    r = c.getresponse(); r.read()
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

    def open_editor():
        js("openTabById('httprp')")
        pg.wait_for_timeout(500)
        js("""x => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => { initHttpProxyRuleEditorModal(l.filter(e => e.RootOrMatchingDomain === x)[0]); })""", EX_HOST)
        pg.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=10000)
        pg.wait_for_timeout(900)
        js("HrpEditor.setMode('advanced')")
        pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=limits]")
        pg.wait_for_timeout(700)

    def scroll_to(sel):
        js("s => { const e = document.querySelector(s); if (e) e.scrollIntoView({block: 'center'}); }", sel)
        pg.wait_for_timeout(300)

    def confirm(yes=True):
        pg.wait_for_selector("#confirmBox .questionToConfirm", state="visible", timeout=5000)
        q = js("document.querySelector('#confirmBox .questionToConfirm').textContent")
        pg.click("#confirmBox .ui.green.button" if yes else "#confirmBox .ui.red.button")
        pg.wait_for_timeout(250)
        return q

    def confirm_saved():
        """Yes, and wait for the answer of the save: a fixed pause read the old state when the server or the machine was slow"""
        with pg.expect_response(lambda r: "/api/proxy/ratelimit/exempt" in r.url and r.request.method == "POST", timeout=30000):
            q = confirm(True)
        return q

    def refused_row():
        pg.wait_for_selector("#httprpEditModal .zx-ex--refused .zx-ex__row", timeout=10000)

    def click_in(scope, text):
        pg.locator(f"{scope} button", has_text=text).first.click()

    current["page"] = "exempt"
    pg.set_viewport_size({"width": 1366, "height": 900})
    try:
        post("/api/proxy/del", {"ep": EX_HOST})
        r = post("/api/proxy/add", {"type": "host", "rootname": EX_HOST, "ep": "127.0.0.1:%d" % up_port, "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
        if isinstance(r, dict) and r.get("error"):
            fail("exempt", f"seeding failed: {r}")
            return
        post("/api/proxy/edit", {"rootname": EX_HOST, "rate": "true", "ratenum": "30", "rateburst": "30", "ratedry": "false"})

        codes = traffic()
        if codes.get(429, 0) < 50:
            fail("exempt", f"the seeded page load did not meet the limit as planned: {codes}")
        print("exempt: seeded", codes)

        # ---- the API first: refused list, nothing is exempt yet ----
        d = api()
        if d.get("error") or not d["refused"] or d["refused"][0]["ip"] != "127.0.0.1" or d["refused"][0]["network"] != "127.0.0.0/24":
            fail("exempt", f"the refused list must show 127.0.0.1 with its /24: {d}")
        if d["exempt"]["entries"] or d["exempt"]["hasSecret"]:
            fail("exempt", f"a new site has no exemptions: {d['exempt']}")

        for (w, h) in ((1366, 900), (390, 844)):
            pg.set_viewport_size({"width": w, "height": h})
            for th in ("light", "dark"):
                tag = f"{w}-{th}"
                theme(th)
                traffic()   # keep 127.0.0.1 on the refused list
                open_editor()
                refused_row()
                scroll_to("#httprpEditModal .zx-ex--refused")
                info = js("""() => { const r = document.querySelector('#httprpEditModal .zx-ex--refused .zx-ex__row'); return {text: r.innerText, buttons: [...r.querySelectorAll('button')].map(b => b.textContent), w: r.getBoundingClientRect().width, vw: innerWidth}; }""")
                if info["buttons"] != ["Exempt this visitor", "Exempt for 24 hours", "Exempt their network"] or "127.0.0.1" not in info["text"]:
                    fail("exempt", f"{tag}: the refused row needs the three buttons and the address: {info}")
                overflow(tag)
                shot(f"exempt-refused-{tag}.png")

                # nothing is saved by itself, and saying No adds nothing
                click_in("#httprpEditModal .zx-ex--refused", "Exempt this visitor")
                q = confirm(False)
                if "127.0.0.1" not in q or "as many requests" not in q:
                    fail("exempt", f"{tag}: the question must say who and what happens: {q!r}")
                if api()["exempt"]["entries"]:
                    fail("exempt", f"{tag}: No must not add anything")

                # 24 hours
                click_in("#httprpEditModal .zx-ex--refused", "Exempt for 24 hours")
                q = confirm_saved()
                if "24 hours" not in q:
                    fail("exempt", f"{tag}: the 24 hour question must say 24 hours: {q!r}")
                pg.wait_for_timeout(900)
                d = api()
                ens = d["exempt"]["entries"]
                if len(ens) != 1 or ens[0]["Network"] != "127.0.0.1" or not ens[0].get("Expires") or abs(ens[0]["Expires"] - d["now"] - 86400) > 120:
                    fail("exempt", f"{tag}: one entry for 127.0.0.1 that lasts 24 hours expected: {ens}")
                if any(v["ip"] == "127.0.0.1" for v in d["refused"]):
                    fail("exempt", f"{tag}: an exempt visitor leaves the refused list")
                scroll_to("#httprpEditModal .zx-ex--editor")
                if "127.0.0.1" not in js("document.querySelector('#httprpEditModal .zx-ex--editor').innerText") or "until" not in js("document.querySelector('#httprpEditModal .zx-ex--editor').innerText"):
                    fail("exempt", f"{tag}: the editor list must show the entry and its end time")
                overflow(tag)
                shot(f"exempt-list-{tag}.png")
                codes = traffic()
                if codes.get(429):
                    fail("exempt", f"{tag}: an exempt visitor must not get a 429: {codes}")
                d = api()
                if d["exemptRequests"] < 100:
                    fail("exempt", f"{tag}: the counter must count the skipped requests: {d['exemptRequests']}")

                # remove it again from the editor list
                click_in("#httprpEditModal .zx-ex--editor .zx-ex__row", "Remove")
                confirm_saved()
                pg.wait_for_timeout(900)
                if api()["exempt"]["entries"]:
                    fail("exempt", f"{tag}: Remove must take the entry off")
                codes = traffic()
                if codes.get(429, 0) < 30:
                    fail("exempt", f"{tag}: limited again after Remove: {codes}")

                # permanent, from the refused list
                pg.wait_for_selector("#httprpEditModal .zx-ex--refused .zx-ex__row", timeout=10000)
                click_in("#httprpEditModal .zx-ex--refused", "Exempt this visitor")
                confirm_saved()
                pg.wait_for_timeout(900)
                ens = api()["exempt"]["entries"]
                if len(ens) != 1 or ens[0].get("Expires"):
                    fail("exempt", f"{tag}: a permanent entry has no end: {ens}")
                click_in("#httprpEditModal .zx-ex--editor .zx-ex__row", "Remove")
                confirm_saved()
                pg.wait_for_timeout(900)

                # the network needs two questions and is limited to 24 hours
                traffic()
                pg.wait_for_selector("#httprpEditModal .zx-ex--refused .zx-ex__row", timeout=10000)
                click_in("#httprpEditModal .zx-ex--refused", "Exempt their network")
                q1 = confirm(True)
                if "127.0.0.0/24" not in q1 or "Everyone on that network" not in q1:
                    fail("exempt", f"{tag}: the first network question must warn: {q1!r}")
                if api()["exempt"]["entries"]:
                    fail("exempt", f"{tag}: nothing may be saved after the first question")
                q2 = confirm(False)
                if "ANYONE" not in q2:
                    fail("exempt", f"{tag}: the second question must warn again: {q2!r}")
                if api()["exempt"]["entries"]:
                    fail("exempt", f"{tag}: No at the second question must add nothing")
                click_in("#httprpEditModal .zx-ex--refused", "Exempt their network")
                confirm(True); confirm_saved()
                pg.wait_for_timeout(900)
                ens = api()["exempt"]["entries"]
                if len(ens) != 1 or ens[0]["Network"] != "127.0.0.0/24" or not ens[0].get("Expires"):
                    fail("exempt", f"{tag}: the network entry (24 hours) expected: {ens}")
                click_in("#httprpEditModal .zx-ex--editor .zx-ex__row", "Remove")
                confirm_saved()
                pg.wait_for_timeout(900)

                # adding by hand, with a bad value first
                scroll_to("#httprpEditModal .zx-ex--editor .zx-ex__form")
                pg.fill("#httprpEditModal .zx-ex__form input[type=text] >> nth=0", "0.0.0.0/0")
                click_in("#httprpEditModal .zx-ex__form", "Add")
                confirm_saved()
                pg.wait_for_timeout(700)
                if api()["exempt"]["entries"]:
                    fail("exempt", f"{tag}: 0.0.0.0/0 must be refused")
                pg.fill("#httprpEditModal .zx-ex__form input[type=text] >> nth=0", "203.0.113.0/24")
                pg.fill("#httprpEditModal .zx-ex__form input[type=text] >> nth=1", "my phone")
                click_in("#httprpEditModal .zx-ex__form", "Add")
                confirm_saved()
                pg.wait_for_timeout(900)
                ens = api()["exempt"]["entries"]
                if len(ens) != 1 or ens[0]["Network"] != "203.0.113.0/24" or ens[0]["Note"] != "my phone":
                    fail("exempt", f"{tag}: hand added entry expected: {ens}")
                click_in("#httprpEditModal .zx-ex--editor .zx-ex__row", "Remove")
                confirm_saved()
                pg.wait_for_timeout(700)

                # the NetBird fill-in saves nothing until Save, then gRPC and websocket calls pass
                scroll_to("#httprpEditModal .zx-ex--editor textarea")
                click_in("#httprpEditModal .zx-ex--editor", "Fill in the NetBird settings")
                ta = js("document.querySelector('#httprpEditModal .zx-ex--editor textarea').value")
                if "/management.ManagementService/" not in ta or "/relay" not in ta:
                    fail("exempt", f"{tag}: the NetBird fill-in: {ta!r}")
                if not js("document.querySelector('#httprpEditModal .zx-ex__check input').checked"):
                    fail("exempt", f"{tag}: the NetBird fill-in ticks the streams box")
                if api()["exempt"]["paths"]:
                    fail("exempt", f"{tag}: the fill-in must not save")
                click_in("#httprpEditModal .zx-ex--editor", "Save these paths")
                confirm_saved()
                pg.wait_for_timeout(900)
                d = api()["exempt"]
                if "/relay" not in d["paths"] or not d["skipStreams"]:
                    fail("exempt", f"{tag}: paths saved: {d}")
                traffic(60)  # empty the bucket of 127.0.0.1
                grpc = traffic(100, "/management.ManagementService/Login")
                stream = traffic(100, "/anything", {"Content-Type": "application/grpc"})
                plain = traffic(100, "/anything")
                if grpc.get(429) or stream.get(429) or not plain.get(429):
                    fail("exempt", f"{tag}: NetBird paths and gRPC must pass and a plain path must still be limited: {grpc} {stream} {plain}")
                shot(f"exempt-paths-{tag}.png")
                overflow(tag)
                # clear them again
                pg.fill("#httprpEditModal .zx-ex--editor textarea", "")
                js("() => { const c = document.querySelector('#httprpEditModal .zx-ex__check input'); if (c.checked) c.click(); }")
                click_in("#httprpEditModal .zx-ex--editor", "Save these paths")
                confirm_saved()
                pg.wait_for_timeout(900)
                d = api()["exempt"]
                if d["paths"] or d["skipStreams"]:
                    fail("exempt", f"{tag}: paths cleared: {d}")

                # the secret is shown once and is not in the list
                scroll_to("#httprpEditModal .zx-ex--editor details")
                js("document.querySelector('#httprpEditModal .zx-ex--editor details').open = true")
                click_in("#httprpEditModal .zx-ex--editor details", "Make a secret")
                confirm_saved()
                pg.wait_for_selector("#httprpEditModal .zx-ex__secret", timeout=5000)
                sec = js("document.querySelector('#httprpEditModal .zx-ex__secret').value")
                d = api()
                if len(sec) != 64 or not d["exempt"]["hasSecret"] or sec in json.dumps(d):
                    fail("exempt", f"{tag}: the secret is 64 characters, shown once and never returned by the list")
                traffic(60)
                withsec = traffic(100, "/anything", {"X-Dunree-Exempt": sec})
                wrong = traffic(100, "/anything", {"X-Dunree-Exempt": "0" * 64})
                if withsec.get(429) or not wrong.get(429):
                    fail("exempt", f"{tag}: the secret header: {withsec} {wrong}")
                shot(f"exempt-secret-{tag}.png")
                click_in("#httprpEditModal .zx-ex--editor details", "Remove the secret")
                confirm_saved()
                pg.wait_for_timeout(900)
                if api()["exempt"]["hasSecret"]:
                    fail("exempt", f"{tag}: the secret must go")

                # the help buttons
                for want in ("rate-limiting#exempt", "netbird-and-streaming-apps#paths"):
                    sel = f'#httprpEditModal [data-help="{want}"]'
                    if not js("s => !!document.querySelector(s)", sel):
                        fail("exempt", f"{tag}: ? button for {want} missing")
                        continue
                    scroll_to(sel)
                    pg.click(sel)
                    pg.wait_for_selector(".zx-helppop", timeout=5000)
                    txt = js("document.querySelector('.zx-helppop').innerText")
                    if (want.startswith("rate") and "exempt" not in txt.lower()) or (want.startswith("netbird") and "narrowest" not in txt):
                        fail("exempt", f"{tag}: help {want} text: {txt[:150]!r}")
                    if w <= 748:
                        shot(f"exempt-help-{tag}.png") if want.startswith("netbird") else None
                    pg.keyboard.press("Escape")
                    pg.wait_for_timeout(200)
                js("""() => { const b = document.querySelector('#httprpEditModal .httpProxyEditClosePC'); if (b) b.click(); }""")
                pg.wait_for_timeout(300)

        # ---- the NetBird template ----
        tpl = js("""() => fetch('/api/proxy/templates/list').then(r => r.json())""")
        nb = [t for t in (tpl if isinstance(tpl, list) else tpl.get("templates", [])) if t.get("Name") == "NetBird and streaming apps"]
        if not nb or not nb[0].get("RateLimitExempt", {}).get("SkipStreams") or "/relay" not in nb[0]["RateLimitExempt"]["Paths"]:
            fail("exempt", f"the NetBird preset is missing from the template list: {nb}")
        pg.set_viewport_size({"width": 1366, "height": 900})
        theme("light")
        js("openTabById('httprp')")
        pg.wait_for_timeout(800)
        js("openRuleTemplateManager()")
        pg.wait_for_timeout(900)
        if "NetBird" not in js("document.body.innerText"):
            fail("exempt", "the template manager must list the NetBird preset")
        shot("exempt-template.png")

        # ---- Status > Tune shows the same refused list under a site's Burst traffic panel ----
        traffic()
        pg.goto(args.url + "/#status")   # a fresh page: the template window of the step before is still open on the old one
        pg.reload()
        pg.wait_for_timeout(1500)
        if pg.is_visible("#diagramTuneBtn"):
            if js("document.getElementById('tunePanel').hidden"):
                pg.click("#diagramTuneBtn")
            pg.wait_for_selector("#tunePanel .tuneRow:not(.tuneHead)", timeout=15000)
            pg.click('#tunePanel button[aria-label="Burst traffic: %s"]' % EX_HOST)
            try:
                pg.wait_for_selector("#tunePanel .zx-ex--refused .zx-ex__row", timeout=15000)
                names = js("[...document.querySelectorAll('#tunePanel .zx-ex--refused .zx-ex__row button')].map(b => b.textContent)")
                if names != ["Exempt this visitor", "Exempt for 24 hours", "Exempt their network"]:
                    fail("exempt", f"Tune: the refused list needs the three buttons: {names}")
                shot("exempt-tune.png")
            except Exception:
                fail("exempt", "Tune: the refused visitors list did not show under the Burst traffic panel")
        else:
            fail("exempt", "the Tune button is not on the Status page")
    finally:
        post("/api/proxy/del", {"ep": EX_HOST})
        srv.shutdown()
