#!/usr/bin/env python3
"""UI smoke for the "Make this app installable" card (Settings) and the install card hint.

Two browsers: one that does not trust the server's certificate authority (the real situation the card is for: the page
loads with the error ignored, the service worker cannot register), and one that is told to trust the Dunree local CA
(--ignore-certificate-errors-spki-list with the CA's key hash, what a device does after the steps in the card). In the second
one /sw.js is blocked for a moment to see the card and Check again turn green. Checks, at 1366 and 390 wide, light and dark:
  - first load with a working worker: no card at all (nothing scary)
  - worker blocked: the card shows the plain explanation, Download certificate, the fingerprint (same as the API),
    five tabs with the exact menu names, and the two-server note
  - the downloads: right MIME per format, only the public certificate, same certificate in every format
  - Check again: while still blocked it says so; after the block is lifted it turns green with the sentence
  - no sideways scrolling, no JavaScript errors
Usage: trust_smoke.py --url https://127.0.0.1:28786 [--out dir]   (run it with tools/ui-smoke/trust_run.sh)
"""
import argparse
import base64
import os
import re
import subprocess
import sys
import urllib.request
import ssl

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="https://127.0.0.1:28786")
ap.add_argument("--out", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "trust-smoke"))
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
failures = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        failures.append(msg)


GREEN = "This device trusts Dunree - you can install the app now."
UAS = {
    1366: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    390: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36",
}


def open_settings(pg):
    # not "networkidle": the page keeps a few polls running and that wait timed out now and then (also on beta.8)
    pg.goto(args.url + "/", wait_until="load")
    pg.wait_for_function("typeof openTabById === 'function'", timeout=20000)
    pg.evaluate("openTabById('settings')")
    pg.wait_for_selector("#settingsGenForm", timeout=15000)


def scenario(b, width, scheme, trusted_device):
    tag = f"{width}-{scheme}-" + ("trusted" if trusted_device else "untrusted")
    print("scenario", tag)
    c = b.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme, ignore_https_errors=not trusted_device,
                      user_agent=UAS[width], is_mobile=width < 600, has_touch=width < 600, service_workers="allow")
    pg = c.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.route("**/api/quickstart*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"show":false,"dismissed":true}') if r.request.method == "GET" else r.continue_())
    try:
        # a page-level stand-in for "the worker cannot be registered" (the browser's own script fetch cannot be routed)
        pg.add_init_script("""(() => { if (!navigator.serviceWorker) return; const orig = navigator.serviceWorker.register.bind(navigator.serviceWorker);
            navigator.serviceWorker.register = function () { if (localStorage.getItem('swblock') === '1') return Promise.reject(new Error('blocked by test')); return orig.apply(null, arguments); }; })();""")
        if trusted_device:
            # 1. a device that trusts the server: the worker registers, nothing is shown
            open_settings(pg)
            pg.wait_for_function("window.ZxPwa && ZxPwa.registration", timeout=15000)
            pg.wait_for_timeout(500)
            check(pg.evaluate("document.getElementById('trustCard').hidden"), f"{tag}: trusted device: no card")
            pg.evaluate("navigator.serviceWorker.getRegistrations().then(rs => Promise.all(rs.map(r => r.unregister())))")
            pg.wait_for_timeout(300)
            pg.evaluate("localStorage.setItem('swblock', '1')")
        open_settings(pg)
        pg.wait_for_selector("#trustCard:not([hidden])", timeout=15000)
        text = pg.inner_text("#trustCard")
        check("does not trust this server yet" in text and "Trust it once on each device" in text, f"{tag}: plain explanation")
        check(pg.locator("#trustCard a.zx-trust__dl").first.is_visible(), f"{tag}: Download certificate button is visible")
        api = pg.evaluate("fetch('/api/webui/trust').then(r => r.json())")
        shown = pg.inner_text("#trustCard [data-fingerprint]").strip()
        check(api.get("hasCA") and shown == api["caFingerprint"] and re.fullmatch(r"([0-9A-F]{2}:){31}[0-9A-F]{2}", shown) is not None, f"{tag}: fingerprint shown equals the CA fingerprint")
        tabs = pg.locator("#trustCard [role=tab]")
        names = [tabs.nth(i).inner_text().strip() for i in range(tabs.count())]
        check(names == ["Windows", "Mac", "Android", "iPhone / iPad", "Linux / Brave / Chrome"], f"{tag}: five device tabs {names}")
        want = "Android" if width == 390 else "Linux / Brave / Chrome"
        check(pg.locator("#trustCard [role=tab][aria-selected=true]").inner_text().strip() == want, f"{tag}: the tab for this device is open")
        check(pg.locator("#trustCard [role=tabpanel]:visible").count() == 1, f"{tag}: one tab panel at a time")
        for tab, needles in (("iPhone", ("Certificate Trust Settings", "Profile Downloaded")), ("Windows", ("Trusted Root Certification Authorities",)),
                             ("Mac", ("Always Trust",)), ("Android", ("Install a certificate",)), ("Linux", ("Manage certificates",))):
            pg.locator("#trustCard [role=tab]", has_text=tab).click()
            panel = pg.inner_text("#trustCard [role=tabpanel]:visible")
            check(all(n in panel for n in needles), f"{tag}: {tab} steps name the menus {needles}")
        check(pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), f"{tag}: no sideways scrolling")
        check("Two servers" not in text or api.get("floatingIP") or api.get("role") != "standalone", f"{tag}: two server note only when it applies")
        pg.locator("#trustCard").scroll_into_view_if_needed()
        pg.screenshot(path=os.path.join(args.out, f"trust-card-{tag}.png"), full_page=False)

        if width == 1366 and scheme == "light" and not trusted_device:
            bodies = {}
            for fmt, mime in (("crt", "application/x-x509-ca-cert"), ("cer", "application/x-x509-ca-cert"), ("pem", "application/x-pem-file"), ("mobileconfig", "application/x-apple-aspen-config")):
                r = pg.request.get(args.url + "/api/webui/ca?format=" + fmt, ignore_https_errors=True)
                check(r.status == 200 and r.headers.get("content-type") == mime and "attachment" in r.headers.get("content-disposition", ""), f"download {fmt}: {r.status} {r.headers.get('content-type')}")
                bodies[fmt] = r.body()
                check(b"PRIVATE KEY" not in bodies[fmt], f"download {fmt}: no private key")
            der = base64.b64decode("".join(bodies["pem"].decode().splitlines()[1:-1]))
            check(der == bodies["crt"] == bodies["cer"], "download: pem, crt and cer are the same certificate")
            check(base64.b64encode(der).decode()[:60].encode() in bodies["mobileconfig"].replace(b"\n", b"").replace(b"\t", b""), "download: the iPhone profile carries that certificate")
            check(pg.request.get(args.url + "/api/webui/ca?format=zip", ignore_https_errors=True).status == 400, "download: unknown format refused")

        # Check again: still not trusted, then (device that trusts the CA, block lifted) green
        pg.locator("#trustCard .zx-trust__check").click()
        pg.wait_for_function("document.querySelector('#trustCard .zx-trust__fail')", timeout=15000)
        check(pg.locator("#trustCard .zx-trust__ok").count() == 0, f"{tag}: not trusted: not green")
        if trusted_device:
            pg.evaluate("localStorage.removeItem('swblock')")
            pg.locator("#trustCard .zx-trust__check").click()
            pg.wait_for_selector("#trustCard .zx-trust__ok", timeout=15000)
            check(GREEN in pg.inner_text("#trustCard"), f"{tag}: green sentence after Check again")
            pg.locator("#trustCard").scroll_into_view_if_needed()
            pg.screenshot(path=os.path.join(args.out, f"trust-green-{tag}.png"), full_page=False)
        check(not errors, f"{tag}: no JavaScript errors {errors}")
    finally:
        c.close()


def install_card_hint(b):
    print("scenario install-card")
    c = b.new_context(viewport={"width": 390, "height": 800}, ignore_https_errors=True, user_agent=UAS[390], is_mobile=True, has_touch=True, service_workers="allow")
    pg = c.new_page()
    pg.route("**/api/quickstart*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"show":false,"dismissed":true}') if r.request.method == "GET" else r.continue_())
    try:
        pg.goto(args.url + "/#home", wait_until="load")
        pg.wait_for_selector("#phInstall .zx-pwa-card", timeout=15000)
        pg.wait_for_selector("#phInstall .zx-pwa-trust", timeout=15000)
        t = pg.inner_text("#phInstall")
        check("uses a certificate your phone does not trust" in t, "install card: still says the certificate is not trusted")
        pg.click("#phInstall .zx-pwa-trust")
        pg.wait_for_selector(".zx-trust a.zx-trust__dl >> visible=true", timeout=5000)
        check(True, "install card: Make this app installable opens the card")
    finally:
        c.close()


def ca_spki_hash():
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    # the page needs a login-free session (-noauth); the endpoint answers with the DER certificate
    der = urllib.request.urlopen(args.url + "/api/webui/ca?format=cer", context=ctx).read()
    pub = subprocess.run(["openssl", "x509", "-inform", "der", "-pubkey", "-noout"], input=der, capture_output=True, check=True).stdout
    spki = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub, capture_output=True, check=True).stdout
    import hashlib
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


with sync_playwright() as p:
    b = p.chromium.launch()
    bt = p.chromium.launch(args=["--ignore-certificate-errors-spki-list=" + ca_spki_hash()])
    for w in (1366, 390):
        for scheme in ("light", "dark"):
            for trusted in (False, True):
                try:
                    scenario(bt if trusted else b, w, scheme, trusted)
                except Exception as e:  # noqa
                    check(False, f"{w}-{scheme}-{trusted} raised {e!r}")
    try:
        install_card_hint(b)
    except Exception as e:  # noqa
        check(False, f"install-card raised {e!r}")
    b.close()
    bt.close()
print("FAILED" if failures else "PASS")
sys.exit(1 if failures else 0)
