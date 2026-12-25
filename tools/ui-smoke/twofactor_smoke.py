#!/usr/bin/env python3
"""Two-step sign-in and admin HTTPS (Playwright). Run through twofactor_run.sh.

--new is a new installation (must answer HTTPS and redirect http), --old an existing one (plain HTTP).
Sets two-step sign-in up through the page, signs in with a code and a recovery code, turns it off; switches HTTPS on
for the existing installation and off again. Exit code 0 = pass, 1 = failures."""
import argparse
import base64
import hashlib
import hmac
import http.client
import os
import struct
import sys
import time

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--new", required=True, help="host:port of the new installation")
ap.add_argument("--old", required=True, help="host:port of the existing installation")
ap.add_argument("--out", default=os.path.expanduser("~/twofactor-smoke-shots"))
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


def totp(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


used = 0


def next_code(secret):
    """a code the server has not accepted yet (a code works once)"""
    global used
    while True:
        step = int(time.time()) // 30
        for s in (step, step + 1):
            if s > used:
                used = s
                return totp(secret, s)
        time.sleep(2)


def register(pg, base):
    pg.goto(base + "/login.html")
    pg.wait_for_selector("#regsiterbtn", state="visible", timeout=15000)
    pg.fill("#username", USER)
    pg.fill("#magic", PW)
    pg.fill("#repeatMagic", PW)
    pg.click("#regsiterbtn")
    pg.wait_for_selector("#loginbtn", state="visible", timeout=15000)


def password(pg, base):
    pg.goto(base + "/login.html")
    pg.wait_for_selector("#loginbtn", state="visible", timeout=15000)
    pg.fill("#username", USER)
    pg.fill("#magic", PW)
    pg.click("#loginbtn")


def signed_in(pg):
    pg.wait_for_url(lambda u: "login.html" not in u, timeout=15000)
    pg.wait_for_function("typeof openTabById === 'function' && !!document.querySelector('#asTwoFactor')", timeout=30000)


def security_page(pg):
    pg.wait_for_timeout(500)
    pg.evaluate("openTabById('utils'); ZxUtils.go('security')")
    pg.wait_for_selector("#asTfBody .zx-btn", state="visible", timeout=10000)


def signed_out(ctx):
    ctx.clear_cookies()


def status(host, path="/"):
    c = http.client.HTTPConnection(host, timeout=5)
    c.request("GET", path)
    r = c.getresponse()
    return r.status, r.getheader("Location") or ""


with sync_playwright() as p:
    br = p.chromium.launch()
    errors = []

    def context(**kw):
        ctx = br.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900}, **kw)
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errors.append(str(e)))
        return ctx, pg

    # ---- a new installation
    https = "https://" + args.new
    code, loc = status(args.new, "/login.html")
    check(code == 308 and loc == https + "/login.html", "new installation: http is redirected to https", f"{code} {loc}")
    ctx, pg = context()
    register(pg, https)
    password(pg, https)
    signed_in(pg)
    security_page(pg)
    check(pg.inner_text("#asTfBadge").strip() == "Off", "two-step sign-in starts off")
    check("HTTPS" in pg.inner_text("#asWebBody"), "HTTPS card says the panel is encrypted")
    posture = pg.evaluate("fetch('/api/security/posture').then(r => r.json())")
    by = {c["id"]: c for c in posture["checks"]}
    check(by.get("admin.2fa", {}).get("status") == "warn", "Security Center recommends two-step sign-in", by.get("admin.2fa"))
    check(by.get("admin.tls", {}).get("status") == "ok", "Security Center: HTTPS ok", by.get("admin.tls"))
    pg.screenshot(path=f"{args.out}/security-off.png", full_page=True)

    pg.click("#asTfBody [data-start='setup']")
    pg.fill("#asTfPw", "wrong-password")
    pg.click("#asTfBody [data-go]")
    pg.wait_for_selector("#asTfBody .as-err:not([hidden])", timeout=8000)
    check(True, "setup asks for the right password")
    pg.fill("#asTfPw", PW)
    pg.click("#asTfBody [data-go]")
    pg.wait_for_selector("#asTfBody .as-qr", timeout=8000)
    check(pg.evaluate("(() => { const i = document.querySelector('#asTfBody .as-qr'); return i.src.startsWith('data:image/png') && i.naturalWidth === 240; })()"), "QR code drawn locally")
    secret = pg.inner_text("#asTfBody .as-key").replace(" ", "")
    pg.screenshot(path=f"{args.out}/setup-qr.png", full_page=True)
    pg.fill("#asTfCode", next_code(secret))
    pg.click("#asTfBody [data-go]")
    pg.wait_for_selector("#asTfBody .as-codes li", timeout=8000)
    codes = pg.eval_on_selector_all("#asTfBody .as-codes li", "els => els.map(e => e.textContent)")
    check(len(codes) == 10, "ten recovery codes", codes)
    check(pg.is_disabled("#asTfBody [data-go]"), "Done waits until the codes are saved")
    pg.screenshot(path=f"{args.out}/setup-codes.png", full_page=True)
    pg.check("#asTfBody .as-saved")
    pg.click("#asTfBody [data-go]")
    pg.wait_for_selector("#asTfBody [data-start='disable']", timeout=8000)
    check(pg.inner_text("#asTfBadge").strip() == "On", "two-step sign-in on, and this session still works")

    signed_out(ctx)
    password(pg, https)
    pg.wait_for_selector("#lgCode", state="visible", timeout=8000)
    check(pg.evaluate("fetch('/api/auth/checkLogin').then(r => r.text())").strip() == "false", "the password alone is no session")
    pg.screenshot(path=f"{args.out}/login-code.png")
    pg.fill("#lgCode", "abcd-abcd-abcd-abcd")
    pg.click("#codebtn")
    pg.wait_for_selector("#errmsg", state="visible", timeout=8000)
    check(True, "a wrong code is refused with a message")
    pg.fill("#lgCode", next_code(secret))
    pg.press("#lgCode", "Enter")
    signed_in(pg)
    check(True, "signed in with a code")

    signed_out(ctx)
    password(pg, https)
    pg.wait_for_selector("#lgCode", state="visible", timeout=8000)
    pg.fill("#lgCode", codes[0])
    pg.click("#codebtn")
    signed_in(pg)
    check(True, "signed in with a recovery code")
    security_page(pg)
    check("9" in pg.inner_text("#asTfBody"), "one recovery code used up", pg.inner_text("#asTfBody"))

    # phone width: the card must not scroll sideways
    pg.set_viewport_size({"width": 390, "height": 800})
    pg.wait_for_timeout(500)
    check(pg.evaluate("document.querySelector('#asTwoFactor').scrollWidth <= document.querySelector('#asTwoFactor').clientWidth + 1"), "no sideways scroll at 390px")
    pg.screenshot(path=f"{args.out}/security-on-390.png", full_page=True)
    pg.set_viewport_size({"width": 1280, "height": 900})

    pg.click("#asTfBody [data-start='disable']")
    pg.fill("#asTfPw", PW)
    pg.click("#asTfBody [data-go]")
    pg.wait_for_selector("#asTfBody [data-start='setup']", timeout=8000)
    check(True, "turned off with the password")
    ctx.close()

    # ---- an existing installation
    http_base = "http://" + args.old
    code, _ = status(args.old, "/login.html")
    check(code == 200, "existing installation stays on plain HTTP", code)
    ctx, pg = context()
    register(pg, http_base)
    password(pg, http_base)
    signed_in(pg)
    security_page(pg)
    pg.wait_for_selector("#asWebBody [data-web='auto']", timeout=8000)
    check("plain HTTP" in pg.inner_text("#asWebBody"), "clear warning about plain HTTP")
    pg.click("#asWebBody [data-web='auto']")
    text = pg.inner_text("#asWebBody")
    check("https://" + args.old.split(":")[0] in text and "certificate" in text and "proxy" in text, "the switch explains address, certificate and proxies", text)
    check(pg.is_disabled("#asWebBody [data-go]"), "the switch waits for 'I have read this'")
    pg.screenshot(path=f"{args.out}/https-wizard.png", full_page=True)
    pg.check("#asWebBody .as-read")
    pg.fill("#asWebPw", PW)
    pg.click("#asWebBody [data-go]")
    pg.wait_for_selector("#asWebBody .as-newurl", timeout=10000)
    check(pg.get_attribute("#asWebBody .as-newurl", "href") == "https://" + args.old + "/", "new address shown")

    def wait_status(want):
        for _ in range(60):
            try:
                if status(args.old, "/login.html")[0] == want:
                    return True
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(1)
        return False

    time.sleep(3)
    check(wait_status(308), "restarted on https, http redirects")
    https = "https://" + args.old
    password(pg, https)
    signed_in(pg)
    security_page(pg)
    pg.wait_for_selector("#asWebBody [data-web='off']", timeout=8000)
    pg.click("#asWebBody [data-web='off']")
    pg.check("#asWebBody .as-read")
    pg.fill("#asWebPw", PW)
    pg.click("#asWebBody [data-go]")
    pg.wait_for_selector("#asWebBody .as-newurl", timeout=10000)
    time.sleep(3)
    check(wait_status(200), "undone: plain HTTP again")
    password(pg, http_base)
    signed_in(pg)
    check(True, "sign in over http works after undoing (no leftover Secure cookie)")
    ctx.close()

    check(not errors, "no script errors", errors)
    br.close()

print("FAILURES:" if failures else "all passed", *failures, sep="\n")
sys.exit(1 if failures else 0)
