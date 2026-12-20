#!/usr/bin/env python3
"""UI + traffic smoke for "Visitors on my own network skip rate limits" (a throw-away -noauth Dunree that counts as an EXISTING install,
see ratelocal_run.sh). Real requests come from 127.0.0.1 through the proxy listener to a fake upstream on 127.0.0.1.
  - the seeded site has a limit of 5 per second: before the option is on, a burst from this machine gets 429
  - Home then offers "Your own network is being rate limited" (suggestion) and its button turns the option on
  - the same burst now passes; the Settings card (Listeners > Headers) shows the switch on, the counters, no sideways scroll
  - the site editor has the per-site choice: "Limit them like everybody else" brings the 429s back, "Never limit them" works with the global option off
  - a forged X-Forwarded-For from this (local) peer is treated as an untrusted proxy: still limited (the warning shows in Settings)
  - light and dark, 1366 and 390 wide, no JavaScript errors
Usage: ratelocal_smoke.py --url http://127.0.0.1:24991 [--out dir]   (run it with tools/ui-smoke/ratelocal_run.sh; proxy port = UI port + 1, upstream = UI port + 2)"""
import argparse
import http.client
import http.server
import json
import os
import socketserver
import ssl
import threading

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:24991")
ap.add_argument("--out", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "ratelocal-smoke"))
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
failures, errors = [], []
HOST = "own-net.demo.lan"
base = int(args.url.rsplit(":", 1)[1].split("/")[0])
PROXY, UP = base + 1, base + 2


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        failures.append(msg)


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "1")
        self.end_headers()
        self.wfile.write(b"x")


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


threading.Thread(target=S(("127.0.0.1", UP), H).serve_forever, daemon=True).start()


_tls = {"v": None}


def new_conn():
    """the proxy listener speaks HTTP or HTTPS depending on the instance: find out once"""
    if _tls["v"] is None:
        for tls in (False, True):
            try:
                c = (http.client.HTTPSConnection("127.0.0.1", PROXY, timeout=8, context=ssl._create_unverified_context()) if tls
                     else http.client.HTTPConnection("127.0.0.1", PROXY, timeout=8))
                c.request("GET", "/probe", headers={"Host": "probe.invalid"})
                r = c.getresponse(); r.read(); c.close()
                if r.status != 400:
                    _tls["v"] = tls
                    break
            except Exception:
                continue
    if _tls["v"]:
        return http.client.HTTPSConnection("127.0.0.1", PROXY, timeout=8, context=ssl._create_unverified_context())
    return http.client.HTTPConnection("127.0.0.1", PROXY, timeout=8)


def burst(n=40, headers=None, host=None):
    codes = {}
    for i in range(n):
        try:
            c = new_conn()
            h = {"Host": host or HOST}
            h.update(headers or {})
            c.request("GET", "/a%d" % i, headers=h)
            r = c.getresponse(); r.read(); c.close()
            codes[r.status] = codes.get(r.status, 0) + 1
        except Exception:
            codes["err"] = codes.get("err", 0) + 1
    return codes


with sync_playwright() as pw:
    browser = pw.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1366, "height": 900})
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("dialog", lambda d: d.dismiss())
    pg.goto(args.url + "/")
    pg.wait_for_selector("#phNeedsHead, #mainmenu, .functiontab", state="attached", timeout=30000)

    def post(path, data):
        return pg.evaluate("""([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d, success: r => res(r), error: e => res({error: 'http ' + e.status})}))""", [path, data])

    def getj(path):
        return pg.evaluate("p => fetch(p, {cache: 'no-store'}).then(r => r.json())", path)

    def no_sideways(what):
        w = pg.evaluate("[document.documentElement.scrollWidth, window.innerWidth]")
        check(w[0] <= w[1] + 1, f"{what}: no sideways scrolling ({w[0]} > {w[1]})")

    def theme(want):
        dark = pg.evaluate("document.body.classList.contains('darkTheme')")
        if dark != (want == "dark"):
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)

    post("/api/proxy/del", {"ep": HOST})
    r = post("/api/proxy/add", {"type": "host", "rootname": HOST, "ep": "127.0.0.1:%d" % UP, "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
    check(not (isinstance(r, dict) and r.get("error")), f"seeded the site {r}")
    post("/api/proxy/edit", {"rootname": HOST, "rate": "true", "ratenum": "5", "rateburst": "5", "ratedry": "false"})
    pg.wait_for_timeout(500)

    st = getj("/api/proxy/ratelimit/local")
    check(st.get("enabled") is False and st.get("decided") is False, f"an existing install starts with the option off, undecided: {st}")
    codes = burst()
    check(codes.get(429, 0) > 10, f"before the option: a burst from the own machine is limited {codes}")
    st = getj("/api/proxy/ratelimit/local")
    check(st.get("suggest") == "enable" and st.get("refused", 0) > 10, f"the refusals are counted and the switch is suggested: {st}")

    # Home offers the switch
    pg.goto(args.url + "/#home")
    pg.reload()  # a fresh page load reads the counters again (Home keeps what it read for 20 seconds)
    pg.wait_for_timeout(1500)
    pg.evaluate("openTabById('home')")
    pg.wait_for_timeout(2500)
    more = pg.locator("#phNeeds a, #phNeeds button", has_text="Show ")
    if more.count():
        more.first.click()
        pg.wait_for_timeout(600)
    card = pg.locator("#phNeedsList", has_text="Your own network is being rate limited")
    check(card.count() > 0, "Home 'Needs you' offers: Your own network is being rate limited")
    pg.screenshot(path=os.path.join(args.out, "home-suggestion.png"))
    btn = pg.locator("#phNeedsList button", has_text="Turn it on")
    if btn.count():
        btn.first.click()
        pg.wait_for_timeout(1200)
    st = getj("/api/proxy/ratelimit/local")
    check(st.get("enabled") is True and st.get("decided") is True, f"the button turned the option on: {st}")
    codes = burst()
    check(codes.get(429, 0) == 0 and codes.get(200, 0) == 40, f"with the option on, the own network passes {codes}")

    # a forged forwarded header from a local peer: an untrusted proxy in front, so limited
    codes = burst(40, {"X-Forwarded-For": "203.0.113.50"})
    check(codes.get(429, 0) > 10, f"forwarded headers from a local peer are not believed to be local {codes}")
    st = getj("/api/proxy/ratelimit/local")
    check(st.get("ambiguous", 0) > 0 and "Trusted Proxies" in (st.get("warning") or ""), f"the owner is told about it: {st.get('warning')}")

    # the Settings card
    for (w, h) in ((1366, 900), (390, 844)):
        pg.set_viewport_size({"width": w, "height": h})
        for th in ("light", "dark"):
            theme(th)
            pg.evaluate("openTabById('globalsettings')")
            pg.wait_for_selector("#lsLocalCard", state="attached", timeout=15000)
            pg.evaluate("document.querySelector('[data-zx-view-btn=ip]').click()")
            pg.wait_for_selector("#lsLocalCard", state="visible", timeout=10000)
            pg.wait_for_timeout(600)
            check(pg.evaluate("document.querySelector('#lsLocalSkip input').checked") is True, f"{w}-{th}: the switch shows on")
            check(pg.evaluate("document.querySelector('#lsLocalWarn').hidden") is False, f"{w}-{th}: the untrusted proxy note shows")
            no_sideways(f"{w}-{th} settings")
            pg.locator("#lsLocalCard").scroll_into_view_if_needed()
            pg.screenshot(path=os.path.join(args.out, f"settings-{w}-{th}.png"))
    theme("light")
    pg.set_viewport_size({"width": 1366, "height": 900})

    # turn it off in Settings and back, via the page
    pg.evaluate("openTabById('globalsettings')")
    pg.wait_for_selector("#lsLocalCard", state="attached", timeout=15000)
    pg.evaluate("document.querySelector('[data-zx-view-btn=ip]').click()")
    pg.wait_for_selector("#lsLocalSkip", state="visible", timeout=10000)
    pg.locator("#lsLocalSkip").click()
    pg.wait_for_selector("#globalsettings .zx-savebar:visible", timeout=4000)   # staged: nothing changes until Save
    check(getj("/api/proxy/ratelimit/local").get("enabled") is True, "the switch alone changes nothing on the server")
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_timeout(1200)
    st = getj("/api/proxy/ratelimit/local")
    check(st.get("enabled") is False, f"the switch turns it off: {st}")
    check(burst().get(429, 0) > 10, "off again: limited")

    # per site: never limit them, with the global option off
    post("/api/proxy/edit", {"rootname": HOST, "ratelocal": "skip"})
    pg.wait_for_timeout(400)
    codes = burst()
    check(codes.get(429, 0) == 0, f"the site says never limit the own network {codes}")
    rule = pg.evaluate("h => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => l.filter(e => e.RootOrMatchingDomain === h)[0])", HOST)
    check(rule.get("RateLimitLocal") == "skip", f"the choice is stored with the site: {rule.get('RateLimitLocal')}")
    r = post("/api/proxy/edit", {"rootname": HOST, "ratelocal": "bogus"})
    check(isinstance(r, dict) and r.get("error"), f"an unknown choice is refused: {r}")
    post("/api/proxy/ratelimit/local", {"enable": "true"})
    post("/api/proxy/edit", {"rootname": HOST, "ratelocal": "limit"})
    pg.wait_for_timeout(400)
    check(burst().get(429, 0) > 10, "the site says limit like everybody else, even with the global option on")

    # the site editor shows the choice
    pg.evaluate("openTabById('httprp')")
    pg.wait_for_timeout(500)
    pg.evaluate("""x => fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => { initHttpProxyRuleEditorModal(l.filter(e => e.RootOrMatchingDomain === x)[0]); })""", HOST)
    pg.wait_for_selector("#httprpEditModalWrapper .hrp-main", state="visible", timeout=10000)
    pg.wait_for_timeout(900)
    pg.evaluate("HrpEditor.setMode('advanced')")
    pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=security]")
    pg.wait_for_timeout(700)
    sel = pg.locator("#httprpEditModal .RateLimitLocal")
    check(sel.count() == 1 and sel.input_value() == "limit", "the site editor shows the stored choice (Limit them like everybody else)")
    sel.scroll_into_view_if_needed()
    pg.screenshot(path=os.path.join(args.out, "site-editor.png"))


    # beta.17: a 429 never bans by default, a ban is per site, and Home offers to turn the detector off on an existing install
    HOST2 = "other-net.demo.lan"
    post("/api/proxy/del", {"ep": HOST2})
    r = post("/api/proxy/add", {"type": "host", "rootname": HOST2, "ep": "127.0.0.1:%d" % UP, "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
    check(not (isinstance(r, dict) and r.get("error")), f"seeded the second site {r}")
    pg.wait_for_timeout(400)

    def abuse_cfg(rate_on, **extra):
        c = getj("/api/abuse/config")
        c.pop("RemoteTokenSet", None); c.pop("AllKinds", None)
        c.update(extra)
        c["Detectors"]["rate_limited"] = {"Enabled": rate_on, "Threshold": 3, "WindowSec": 60}
        return post("/api/abuse/setConfig", {"config": json.dumps(c)})

    cfg0 = getj("/api/abuse/config")
    check(cfg0.get("BanScope") == "site", f"an install that never chose is per site: {cfg0.get('BanScope')!r}")
    check(cfg0["Detectors"]["rate_limited"]["Enabled"] is False, "hitting a rate limit does not count toward a ban by default")
    abuse_cfg(False, Enabled=True, BanPrivate=True, BanSeconds=300, EscalationFactor=1)
    check(burst(30).get(429, 0) > 10, "the site rate limits the own machine again")
    bans = getj("/api/abuse/list").get("Bans") or []
    check(not [b for b in bans if b["IP"] == "127.0.0.1"], f"429 answers do not ban while the detector is off: {bans}")
    pg.reload(); pg.wait_for_timeout(1500)
    check(pg.locator("#phNeedsList", has_text="Rate-limited visitors are banned").count() == 0, "Home says nothing while the detector is off")

    abuse_cfg(True)
    burst(20)
    bans = [b for b in (getj("/api/abuse/list").get("Bans") or []) if b["IP"] == "127.0.0.1"]
    check(len(bans) == 1 and bans[0].get("Scope") == HOST and bans[0].get("Source") == "rate_limited", f"the ban is on the site that rate limited, not global: {bans}")
    check(burst(5, host=HOST2).get(200, 0) == 5, "the second site still answers a visitor banned on the first")
    check(burst(3).get(403, 0) == 3, "the first site refuses the banned visitor (403, not 429)")

    pg.reload(); pg.wait_for_timeout(1500)
    pg.evaluate("openTabById('home')")
    pg.wait_for_timeout(2500)
    more = pg.locator("#phNeeds a, #phNeeds button", has_text="Show ")
    while more.count() and more.first.is_visible():
        more.first.click(); pg.wait_for_timeout(500)
        break
    card = pg.locator("#phNeedsList li", has_text="Rate-limited visitors are banned automatically")
    check(card.count() == 1, "Home offers: Rate-limited visitors are banned automatically. Turn this off?")
    pg.screenshot(path=os.path.join(args.out, "home-ratelimit-ban.png"))
    if card.count():
        card.locator("button", has_text="Turn it off").click()
        pg.wait_for_timeout(1500)
    check(getj("/api/abuse/config")["Detectors"]["rate_limited"]["Enabled"] is False, "the button turns the detector off")
    check(getj("/api/abuse/config")["Detectors"]["not_found"] == cfg0["Detectors"]["not_found"], "no other detector changed")
    # the explicit "all sites" choice makes the card say so
    abuse_cfg(True, BanScope="all")
    pg.reload(); pg.wait_for_timeout(1500)
    pg.evaluate("openTabById('home')")
    pg.wait_for_timeout(2500)
    more = pg.locator("#phNeeds a, #phNeeds button", has_text="Show ")
    if more.count() and more.first.is_visible():
        more.first.click(); pg.wait_for_timeout(500)
    check(pg.locator("#phNeedsList li", has_text="banned on all your sites").count() == 1, "with the scope all sites the card says so")
    for b in getj("/api/abuse/list").get("Bans") or []:
        post("/api/abuse/unban", {"ip": b["IP"], "scope": b.get("Scope", "")})
    abuse_cfg(False, Enabled=False, BanPrivate=False, BanScope="site")
    post("/api/proxy/del", {"ep": HOST2})
    post("/api/proxy/del", {"ep": HOST})
    browser.close()

check(not errors, f"no JavaScript errors {errors[:2]}")
print("FAILURES:", len(failures))
raise SystemExit(1 if failures else 0)
