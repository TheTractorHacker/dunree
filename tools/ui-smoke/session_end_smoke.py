#!/usr/bin/env python3
"""Automatic sign-out scenario (Playwright). Needs an instance WITH authentication (session_run.sh SMOKE=session_end_smoke.py).

The session cookie is removed while an admin page is open (what an expired session looks like to the server). Checks, at 1366 and
390 wide: the short "Taking you to sign in" banner, the automatic move to /login.html?ended=1&next=..., the plain notice there,
that signing in lands back on the page the person was on, that a failing fetch() (not only jQuery) ends the session too, that unsaved
work keeps the banner with a Sign-in button (no redirect), that the return path cannot point off-site, that nothing loops, and the
pure rules of window.ZxSession (plugin 401s, /api/auth/*, JSON errors do not end the session).
Exit code 0 = pass, 1 = failures."""
import argparse, os, sys
from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:18790")
ap.add_argument("--out", default=os.path.expanduser("~/session-end-shots"))
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
USER, PW = "smokeadmin", "throwaway-Pass-123"
failures = []


def check(cond, what, detail=""):
    if cond:
        print("ok  ", what)
    else:
        failures.append(f"{what}: {detail}")
        print("FAIL", what, detail)


def login(pg, wait=True):
    pg.wait_for_selector("#loginbtn", state="visible", timeout=8000)
    pg.fill("#username", USER)
    pg.fill("#magic", PW)
    pg.click("#loginbtn")
    if wait:
        pg.wait_for_url(lambda u: "login.html" not in u, timeout=8000)


def noscroll(pg):
    return not pg.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth + 1")


with sync_playwright() as p:
    br = p.chromium.launch()
    errors = []
    ctx = br.new_context()
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(args.url + "/login.html")
    pg.wait_for_selector("#regsiterbtn", state="visible", timeout=8000)
    pg.fill("#username", USER); pg.fill("#magic", PW); pg.fill("#repeatMagic", PW)
    pg.click("#regsiterbtn")
    login(pg, wait=False)
    pg.wait_for_url(lambda u: "login.html" not in u, timeout=8000)

    # ---- pure rules
    pg.goto(args.url + "/")
    pg.wait_for_load_state("networkidle")
    rules = pg.evaluate("""() => { const Z = window.ZxSession, o = location.origin, u = 'Unauthorized\\n';
      return {
        plain: Z.isEnd({status: 401, url: '/api/proxy/list', body: u}),
        plain2: Z.isEnd({status: 401, url: '/api/x', body: '401 - Unauthorized'}),
        plugin: Z.isEnd({status: 401, url: '/plugin.ui/abc/x', body: u}),
        pluginJson: Z.isEnd({status: 401, url: '/api/proxy/list', body: '{"error":"no"}'}),
        auth: Z.isEnd({status: 401, url: '/api/auth/login', body: u}),
        redirect: Z.isEnd({status: 200, url: '/api/proxy/list', responseURL: o + '/login.html'}),
        loginItself: Z.isEnd({status: 200, url: '/login.html', responseURL: o + '/login.html'}),
        ok: Z.isEnd({status: 200, url: '/api/proxy/list', responseURL: o + '/api/proxy/list'}),
        n1: Z.safeNext('//evil.com/x', o), n2: Z.safeNext('/\\\\evil.com', o), n3: Z.safeNext('https://evil.com', o),
        n4: Z.safeNext('javascript:alert(1)', o), n5: Z.safeNext('/login.html', o), n6: Z.safeNext('/?a=1#status', o) };
    }""")
    check(rules["plain"] and rules["plain2"] and rules["redirect"], "plain 401 and a redirect to login end the session", str(rules))
    check(not (rules["plugin"] or rules["pluginJson"] or rules["auth"] or rules["loginItself"] or rules["ok"]), "plugin 401, JSON errors, /api/auth/* and normal answers do not", str(rules))
    check(rules["n1"] == "" and rules["n2"] == "" and rules["n3"] == "" and rules["n4"] == "" and rules["n5"] == "" and rules["n6"] == "/?a=1#status", "return path accepts only same-origin relative paths", str(rules))

    for label, vp in (("1366", {"width": 1366, "height": 800}), ("390", {"width": 390, "height": 800})):
        pg.set_viewport_size(vp)
        pg.goto(args.url + "/?v=" + label + "#status")
        pg.wait_for_load_state("networkidle")
        ctx.clear_cookies()
        pg.evaluate("() => $.get('/api/proxy/list')")
        pg.wait_for_selector(".zx-session-banner", timeout=4000)
        txt = pg.inner_text(".zx-session-banner")
        check("Taking you to sign in" in txt, f"{label}: short banner before the redirect", txt)
        check(pg.locator(".zx-session-banner a").count() == 0, f"{label}: no button needed when nothing is unsaved")
        check(noscroll(pg), f"{label}: banner has no sideways scroll")
        pg.screenshot(path=f"{args.out}/ended-banner-{label}.png")
        pg.wait_for_url("**/login.html**", timeout=6000)
        check("ended=1" in pg.url and "next=" in pg.url, f"{label}: login url carries notice and return path", pg.url)
        pg.wait_for_selector("#endnote", state="visible", timeout=4000)
        check("signed out because your session ended" in pg.inner_text("#endnote"), f"{label}: plain notice on the login page")
        check(noscroll(pg), f"{label}: login page notice has no sideways scroll")
        pg.screenshot(path=f"{args.out}/ended-login-{label}.png")
        pg.wait_for_timeout(2500)
        check("login.html" in pg.url, f"{label}: login page stays put (no loop)", pg.url)
        login(pg)
        pg.wait_for_load_state("networkidle")
        check(f"?v={label}" in pg.url and pg.url.endswith("#status"), f"{label}: signing in returns to the same place", pg.url)

    # ---- fetch() users end the session too
    ctx.clear_cookies()
    pg.evaluate("() => fetch('/api/proxy/list', {credentials: 'same-origin'}).catch(() => {})")
    pg.wait_for_url("**/login.html**", timeout=6000)
    check("ended=1" in pg.url, "a failing fetch() signs out too", pg.url)
    login(pg)

    # ---- unsaved work: keep the page, say so, button instead of redirect
    pg.goto(args.url + "/#status")
    pg.wait_for_load_state("networkidle")
    pg.evaluate("() => { window.localStorage.removeItem('zxSessionEnds'); ZxUI.unsaved.register({id: 'smoke', isDirty: () => true, summary: () => 'smoke'}); }")
    ctx.clear_cookies()
    pg.evaluate("() => $.get('/api/proxy/list')")
    pg.wait_for_selector(".zx-session-banner a", timeout=4000)
    pg.wait_for_timeout(2500)
    check("login.html" not in pg.url, "unsaved edits: page is not taken away", pg.url)
    check("may be lost" in pg.inner_text(".zx-session-banner"), "unsaved edits: banner warns work may be lost")
    pg.set_viewport_size({"width": 390, "height": 800})
    check(noscroll(pg), "unsaved banner: no sideways scroll at 390")
    pg.screenshot(path=f"{args.out}/ended-unsaved-390.png")
    pg.click(".zx-session-banner a")
    pg.wait_for_url("**/login.html**")
    check("ended=1" in pg.url, "Sign-in button goes to the login page with the notice", pg.url)

    # ---- return path cannot leave the site, and cannot point at the login page
    for bad in ("//evil.example/x", "/%5Cevil.example", "https://evil.example/", "/login.html"):
        pg.goto(args.url + "/login.html?ended=1&next=" + bad)
        login(pg)
        pg.wait_for_load_state("domcontentloaded")
        check(pg.url.startswith(args.url) and "login.html" not in pg.url and "evil" not in pg.url, f"bad return path {bad!r} lands on the dashboard", pg.url)
        ctx.clear_cookies()

    # ---- login page with no session: calls to /api/auth/* never end a session or loop
    reqs = []
    pg.on("request", lambda r: reqs.append(r.url) if "/api/auth/" in r.url else None)
    pg.goto(args.url + "/login.html")
    pg.wait_for_timeout(2500)
    check("login.html" in pg.url and len(reqs) < 8, "login page without a session does not loop", f"{pg.url} {len(reqs)}")

    # ---- loop guard: too many endings in a short time keep the page and the button
    login(pg)
    pg.goto(args.url + "/")
    pg.wait_for_load_state("networkidle")
    pg.evaluate("() => localStorage.setItem('zxSessionEnds', JSON.stringify([Date.now(), Date.now(), Date.now()]))")
    ctx.clear_cookies()
    pg.evaluate("() => $.get('/api/proxy/list')")
    pg.wait_for_selector(".zx-session-banner a", timeout=4000)
    pg.wait_for_timeout(2500)
    check("login.html" not in pg.url, "loop guard: after repeated endings the page is not redirected again", pg.url)
    pg.evaluate("() => localStorage.removeItem('zxSessionEnds')")

    check(not errors, "no JavaScript errors", "; ".join(errors[:3]))
    ctx.close()
    br.close()

print("FAILURES:", len(failures))
sys.exit(1 if failures else 0)
