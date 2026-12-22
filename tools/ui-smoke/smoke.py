#!/usr/bin/env python3
"""Dunree admin UI smoke test (Playwright, headless Chromium).

Opens every menu page of the admin UI (light and dark theme), fails on
JavaScript errors, console errors, failed or 4xx/5xx requests and pages whose
component did not load, takes a screenshot per page, and checks that the left
navigation scrolls on its own (mouse wheel over the nav must scroll the nav,
not the page) on a short desktop viewport and on a phone-sized viewport.

Usage:  smoke.py [--url http://127.0.0.1:8000] [--out DIR] [--allow REGEX ...]
Run it against a throw-away instance started with -noauth (see run.sh).
Exit code 0 = pass, 1 = failures.
"""
import argparse
import json
import os
import re
import sys

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default=os.environ.get("DUNREE_URL", "http://127.0.0.1:8000"))
ap.add_argument("--out", default=os.environ.get("SMOKE_OUT", os.path.expanduser("~/ui-smoke-shots")))
ap.add_argument("--no-page-sweep", action="store_true", help="skip the per-tab screenshot sweep (faster; for focused runs on a busy machine)")
ap.add_argument("--i18n-only", action="store_true", help="run only the multi-language scenario")
ap.add_argument("--posture-only", action="store_true", help="run only the Security overview scenario")
ap.add_argument("--ai-only", action="store_true", help="run only the AI assistant page scenario")
ap.add_argument("--site-editor-only", action="store_true", help="run only the site editor scenario (Easy/Advanced, Save bar, presets, control inventory)")
ap.add_argument("--rules-only", action="store_true", help="run only the Security rules (rules builder) scenario")
ap.add_argument("--proxy-ux-only", action="store_true", help="run only the navigation / HTTP Proxy table scenario (proxy_ux: table, selection and selection bar, bulk preview, WAF Coverage selection, New proxy rule)")
ap.add_argument("--waf-tuning-only", action="store_true", help="run only the WAF Tuning tab scenario")
ap.add_argument("--consistency-only", action="store_true", help="run only the consistency-pass scenario (certificates, Related boxes, save bar, history toast, hostile host, renamed pages); needs the legacy rule run.sh seeds, so start it as tools/ui-smoke/run.sh --consistency-only")
ap.add_argument("--sites-only", action="store_true", help="run only the Sites pages audit scenario (Default Site, Stream Proxy, Redirection, hostnames, editor sub views)")
ap.add_argument("--xss-only", action="store_true", help="run only the stored XSS check (xss_smoke.py: every page with hostile strings in the API answers; reads only, any instance works)")
ap.add_argument("--securityfix-only", action="store_true", help="run only the security-page fixes scenario (Trusted Proxies, Auto-ban, toasts, Access Rules, AI gating, WAF validation, contrast)")
ap.add_argument("--certs-traffic-only", action="store_true", help="run only the Certificates / ACME / Statistics / Visitors / Uptime scenario (certs_traffic_smoke.py)")
ap.add_argument("--netsys-only", action="store_true", help="run only the Network / System pages scenario (ux-fix-network-system audit)")
ap.add_argument("--central-captcha-only", action="store_true", help="run only the central CAPTCHA provider scenario (central_captcha_smoke.py)")
ap.add_argument("--navscroll-only", action="store_true", help="run only the nav wheel / scroll chaining check at a short viewport")
ap.add_argument("--navpalette-only", action="store_true", help="run only the navigation / Ctrl K palette scenario (nav_palette: legacy tab ids and breadcrumbs, deep links, palette)")
ap.add_argument("--overview-only", action="store_true", help="run only the Status / Security overview / History / palette / navigation fix scenario")
ap.add_argument("--visitors-drawer-only", action="store_true", help="run only the Visitors drawer feedback scenario (visitors_drawer_smoke.py)")
ap.add_argument("--input-ring-only", action="store_true", help="run only the input width / chip focus ring scenario (editor_layout_smoke.py)")
ap.add_argument("--editor-layout-only", action="store_true", help="run only the Edit site window layout scenario (editor_layout_smoke.py)")
ap.add_argument("--blocked-only", action="store_true", help="run only the Statistics > Blocked scenario (Reference ID search, row drawer, fix + Undo, palette, Status tile)")
ap.add_argument("--topnav-only", action="store_true", help="run only the top bar scenario (topnav_smoke.py: sizes, overflow, pills, language / theme / account menus, keyboard, phone More menu)")
ap.add_argument("--brand-only", action="store_true", help="run only the brand scenario (brand_smoke.py: Dunree logo in the top bar and on the login page in light and dark, icons, page title, attribution footer, About, source offer, Credits; reads only, any instance works, see brand_run.sh)")
ap.add_argument("--topnav-auth-url", default="", help="with --topnav-only: URL of a second throw-away instance WITH authentication; adds the account menu / Log out checks (see topnav_run.sh)")
ap.add_argument("--ech-fallback-only", action="store_true", help="run only the fallback-certificate diagnostics scenario (ech_fallback_smoke.py; real handshakes, needs a fresh instance)")
ap.add_argument("--helpkit-only", action="store_true", help="run only the built-in help scenario (help_smoke.py: ? popovers, Help page, Help > API, Burst traffic panel; see help_run.sh)")
ap.add_argument("--crowdsec-setup-only", action="store_true", help="run only the one-click CrowdSec setup and removal scenario (crowdsec_setup_smoke.py; real refusals on a non-root instance, the states that need root with replaced API answers; see crowdsec_setup_run.sh)")
ap.add_argument("--exempt-only", action="store_true", help="run only the Never rate limit these visitors scenario (exempt_smoke.py: refused visitors list, one click exemptions, exemption list, NetBird paths, secret header, preset; see exempt_run.sh; seeds and removes one rule, proxy port must be UI port + 1, UI port + 2 free)")
ap.add_argument("--live-map-only", action="store_true", help="run only the Status page Traffic map Live mode scenario (live_map_smoke.py; proxy port must be UI port + 1, ports + 2 and + 3 free)")
ap.add_argument("--live-sites-only", action="store_true", help="run only the Sites table Live column scenario (live_sites_smoke.py; proxy port must be UI port + 1, UI port + 2 free)")
ap.add_argument("--newrule-cert-only", action="store_true", help="run only the New proxy rule certificate choice scenario (newrule_cert_smoke.py)")
ap.add_argument("--cluster-vip-only", action="store_true", help="run only the Floating IP section of Cluster / HA (cluster_vip_smoke.py: off state, guided setup, field errors, pre-flight list, generated keepalived.conf and commands, standby, split brain, follower; saves placeholder settings and switches them off again, run it on a throw-away standalone instance)")
ap.add_argument("--cluster-dash-only", action="store_true", help="run only the Cluster / HA section switch, Dashboard and state driven Floating IP flow (cluster_dash_smoke.py: every state answered by fixtures, cancel, start over, turn off, trusted proxy note, 390px, light and dark)")
ap.add_argument("--db-usage-only", action="store_true", help="run only the System > Settings Database card scenario (dbusage_smoke.py)")
ap.add_argument("--ca-profiles-only", action="store_true", help="run only the saved CA scenario (ca_profiles_smoke.py, issue #233: registration email, default CA, saving the ACME page settings as a saved CA, CA of existing certificates; makes and removes its own saved CAs and one certificate, run it on a throw-away instance; needs openssl)")
ap.add_argument("--renew-notice-only", action="store_true", help="run only the certificate.renewing scenario (renew_notice_smoke.py: Event Hooks lead time and opt-in event, Notifications channel editor; makes and removes its own webhook, run it on a throw-away instance)")
ap.add_argument("--tpl-default-only", action="store_true", help="run only the default rule template scenario (tpl_default_smoke.py: Templates > Default for new rules, preselection in the New proxy rule forms; makes and removes its own template and rules, run it on a throw-away instance)")
ap.add_argument("--enterprise-only", action="store_true", help="run only the Phase 2 enterprise GUI scenario (enterprise_smoke.py: Security Center Deployment / Network exposure / Audit log, site editor limits and upstream trust; changes and restores instance-wide settings, UI port + 2 must be free)")
ap.add_argument("--crowdsec-only", action="store_true", help="run only the CrowdSec bouncer + hardened security headers GUI scenario (crowdsec_smoke.py: starts a fake LAPI on UI port + 3 and an upstream on + 2, the proxy port must be UI port + 1; changes and restores instance-wide settings)")
ap.add_argument("--phase4-only", action="store_true", help="run only the Phase 4 GUI scenario (phase4_smoke.py: Security overview, Network plan, Config Tools export / import dry run, Fleet certs confirmation; UI port + 2 must be free; creates and removes its own rules, plan and certificate, run it on a throw-away instance)")
ap.add_argument("--baseline-only", action="store_true", help="run only the enterprise baseline card scenario (baseline_smoke.py: preview, Apply, Undo on an existing-style throw-away instance; changes and restores instance-wide settings; the fresh-start check is baseline_fresh_check.py)")
ap.add_argument("--errorpages-only", action="store_true", help="run only the Sites > Error pages scenario (errorpages_smoke.py: theme, page text and HTML, preview, save bar, per site pages, reset; saves and resets the error page settings, run it on a throw-away instance)")
ap.add_argument("--storage-only", action="store_true", help="run only the blocked-storage and dark text colour scenario (storage_smoke.py: localStorage / sessionStorage throw, every page still opens, the theme menu works for the session; kit colours survive the dark theme; reads only)")
ap.add_argument("--plugins-only", action="store_true", help="run only the Plugin Manager scenario (plugins_smoke.py: status badges, Details row, escaping of a hostile manifest, Supervision form; the plugin API is mocked, so any instance works)")
ap.add_argument("--plugins-live", action="store_true", help="with --plugins-only: the instance was prepared by plugins_run.sh (three real chaos plugins); the part against the real plugin API must run")
ap.add_argument("--headerrules-only", action="store_true", help="run only the Header rules options scenario (headerrules_smoke.py, issue #245: at least one rule, be absent, own status code, remove before forwarding, address exceptions; makes and removes its own proxy rule, run it on a throw-away instance, proxy port must be UI port + 1)")
ap.add_argument("--export-only", action="store_true", help="run only the HTTP Proxy export scenario (export_smoke.py: toolbar menu with counts, Export selected, every scope x format downloaded and compared, no secret in a file, formula cells, clipboard, keyboard, 390 px, light and dark; the list is served from fixtures, nothing is changed)")
ap.add_argument("--authaudit-only", action="store_true", help="run only the Auth audit scenario (authaudit_smoke.py: login tag drift, Fix tag, the optional automatic login tag; makes and removes its own rules, run it on a throw-away instance)")
ap.add_argument("--phone-only", action="store_true", help="run only the phone mode scenario (phone_smoke.py: Phone home, bottom bar, More sheet, cards, site editor sheet, safe areas on emulated phones, light and dark; makes and removes its own sites; see phone_run.sh)")
ap.add_argument("--pwa-only", action="store_true", help="run only the app install / service worker / offline scenario (pwa_smoke.py)")
ap.add_argument("--pwa-auth-url", default="", help="with --pwa-only or the full run: URL of a throw-away instance WITH authentication that is NOT started with -dev (embedded files); adds the log out checks (see pwa_run.sh)")
ap.add_argument("--pwa-tls-url", default="", help="with --pwa-only or the full run: URL (https) of a throw-away instance started with -webui_tls auto; adds the self-signed message check")
ap.add_argument("--zrok-fake", default=os.environ.get("SMOKE_ZROK_FAKE", ""), help="path of a fake zrok script; enables the zrok flow (the instance needs -allow_external_tools)")
ap.add_argument("--allow", action="append", default=[], help="regex of messages whose failure is tolerated")
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)

# Offline-tolerant: external fetches (plugin store, update check, ...) may fail in a sandbox.
allow = [re.compile(a) for a in args.allow] + [
    re.compile(r"favicon"),
    re.compile(r"ERR_ABORTED"),  # a navigation cancelled the in-flight polling requests of the previous page

    re.compile(r"ERR_ABORTED"),  # a request cancelled by a reload / page switch is not a failure
    re.compile(r"ERR_(NAME_NOT_RESOLVED|INTERNET_DISCONNECTED|CONNECTION)"),
    re.compile(r"429.*/api/updater/check|429 \(Too Many Requests\).*/api/updater/check"),  # GitHub unauthenticated quota exhausted: the updater reports it as 429 by design
]
failures = []
current = {"page": "init"}

# Every tab id of the menu before the navigation redesign: all of them must keep opening their page (deep links, openTabById calls
# in the components, bookmarks). Value = the breadcrumb "Group > Page" the new menu shows for it.
OLD_TABS = {
    "qstart": ("Sites", "Quick Start"), "status": ("Traffic", "Status"),
    "httprp": ("Sites", "HTTP Proxy"), "setroot": ("Sites", "Default Site"), "redirectset": ("Sites", "Redirection"),
    "vdir": ("Sites", "Folders (paths)"), "streamproxy": ("Sites", "Stream Proxy"), "rules": ("Sites", "Advanced: new rule form"), "webserv": ("Sites", "Static Web Server"),
    "seccenter": ("Security", "Security Center"), "waf": ("Security", "WAF"), "access": ("Security", "Access Rules"),
    "sso": ("Security", "SSO / OAuth2"), "captcha": ("Security", "CAPTCHA"),
    "cert": ("Certificates", "TLS / SSL"), "acme": ("Certificates", "ACME Client"),
    "stats": ("Traffic", "Statistics"), "visitors": ("Traffic", "Visitors"), "utm": ("Traffic", "Uptime Monitor"),
    "globalsettings": ("Advanced", "Listeners"), "trustproxy": ("Advanced", "Trusted Proxies"), "zrok": ("Advanced", "Tunnels (zrok)"),
    "ech": ("Advanced", "Encrypted Client Hello"), "iface": ("Advanced", "Network Interfaces"), "networktool": ("Advanced", "Network Tools"),
    "fleet": ("Advanced", "Fleet"), "cluster": ("Advanced", "Cluster / HA"),
    "updater": ("Settings", "Update"), "apitokens": ("Advanced", "API Tokens"), "plugins": ("Advanced", "Plugins"),
    "appstore": ("Advanced", "Add-ons"), "utils": ("Settings", "Utilities"), "settings": ("Settings", "Settings"),
}


def fail(kind, msg):
    s = f"[{current['page']}] {kind}: {msg}"
    if any(a.search(s) for a in allow):
        print("  (tolerated) " + s)
        return
    if s not in failures:
        failures.append(s)
        print("  FAIL " + s)


def editor_section(pg, name):
    """Open a section of the proxy rule editor in Advanced mode (the old tabs became five sections, see docs/ux/site-editor.md)."""
    sec = {"waf": "security", "security": "security", "ssl": "security", "tls": "security", "routing": "advanced", "downstream": "general", "upstream": "upstreams", "vdirs": "upstreams",
           "websocket": "advanced", "headers": "advanced", "alias": "general", "tags": "general", "accessrule": "security"}.get(name, name)
    pg.evaluate("HrpEditor.setMode('advanced')")
    pg.click(f"#httprpEditModal .hrpedit_menu_item[cfgpage={sec}]")


def pick_language(pg, code):
    """Switch language through the top bar's language menu (the native select that used to sit in the bar was replaced by the
    top bar rework: a button #zxLangBtn that opens a menu of [data-lang] items, wide screens only)."""
    pg.click("#zxMoreBtn")   # the language list is in the account menu of the top bar (the shell shows no separate language button on the desktop)
    pg.click(".zx-menu [data-lang=%s]" % code)


def settle(pg, ms=700):
    pg.wait_for_timeout(ms)
    try:
        pg.wait_for_load_state("networkidle", timeout=5000)
    except Exception:
        pass


def hoverpoint(pg, sel="#mainmenu"):
    return pg.evaluate("""sel => { const r = document.querySelector(sel).getBoundingClientRect();
        const top = Math.max(r.top, 60), bot = Math.min(r.bottom, innerHeight);
        return {x: r.left + Math.min(r.width, 200) / 2, y: (top + bot) / 2} }""", sel)


def check_horizontal(pg, label):
    ov = pg.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    if ov > 2:
        fail("layout", f"{label}: page overflows horizontally by {ov}px")


class FakeOIDC:
    """Minimal OpenID Provider for the provider-manager smoke test: discovery + empty JWKS only."""

    def __init__(self, port):
        import http.server
        import json as _json
        import threading
        holder = {}

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.endswith("/.well-known/openid-configuration"):
                    base, issuer = holder["base"], holder["base"] + "/"
                    body = {"issuer": issuer, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
                            "userinfo_endpoint": base + "/userinfo", "jwks_uri": base + "/jwks",
                            "code_challenge_methods_supported": ["S256"], "id_token_signing_alg_values_supported": ["RS256"],
                            "grant_types_supported": ["authorization_code", "refresh_token"], "scopes_supported": ["openid", "profile", "email", "offline_access"]}
                elif self.path == "/jwks":
                    body = {"keys": []}
                else:
                    body = {"ok": True}
                raw = _json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)  # port 0 = any free port
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.issuer = self.base + "/"
        holder["base"] = self.base
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()

def serve_upstream():
    """A tiny local upstream (200 OK) for the connection test of the new-rule dialog."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        do_HEAD = do_GET

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


API = """([u, d, m]) => new Promise(res => $.cjax({url: u, method: m || 'POST', data: d, success: res, error: res}))"""


def proxy_ux(pg, ctx):
    """Navigation structure, Quick Start dismissal, HTTP proxy table (seeded with 36 rules), multi-select, filters,
    sorting, status pill, bulk preview and the New proxy rule dialog."""
    out = lambda n: os.path.join(args.out, n)
    pg.set_viewport_size({"width": 1366, "height": 900})

    # ---- navigation: structure, icons, collapse, migration ----
    current["page"] = "nav-structure"
    pg.evaluate("openTabById('status')")
    settle(pg, 400)
    groups = pg.eval_on_selector_all("#mainmenu .menugroup-items", "els => els.map(e => e.id.replace('group-', ''))")
    if groups != ["sites", "security", "certs", "traffic", "settings", "advanced"]:
        fail("nav", f"unexpected nav groups {groups}")
    missing = pg.evaluate("""() => [...document.querySelectorAll('#mainmenu a.item[tag]')].filter(a => {
        const i = a.querySelector(':scope > i.icon'); if (!i) return true;
        const c = getComputedStyle(i, '::before').content; return !c || c === 'none' || c === 'normal' || c === '""'; }).map(a => a.getAttribute('tag'))""")
    if missing:
        fail("nav", f"menu items without a rendered icon: {missing}")
    gicons = pg.evaluate("""() => [...document.querySelectorAll('#mainmenu .menugroup-header[data-group] > i.icon:first-child')].filter(i => {
        const c = getComputedStyle(i, '::before').content; return !c || c === 'none' || c === 'normal' || c === '""'; }).map(i => i.parentElement.dataset.group)""")
    if gicons:
        fail("nav", f"menu groups without a rendered icon: {gicons}")
    for tab in OLD_TABS:
        if pg.locator(f"#mainmenu a.item[tag='{tab}']").count() != 1:
            fail("nav", f"menu item for tab {tab} missing or duplicated")
    heads = pg.evaluate("""() => [...document.querySelectorAll('#mainmenu .menugroup-header[data-group]')].map(h => [h.getAttribute('role'), h.getAttribute('aria-controls'),
        h.getAttribute('aria-expanded'), h.tabIndex])""")
    if any(h[0] != "button" or not h[1] or h[2] not in ("true", "false") or h[3] < 0 for h in heads):
        fail("a11y", f"menu group headers need role=button, aria-controls, aria-expanded and to be focusable: {heads}")
    if pg.locator("#mainmenu a.item[aria-current=page]").count() != 1:
        fail("a11y", "exactly one menu item must carry aria-current=page")
    pg.evaluate("if ($('#group-advanced').is(':hidden')) toggleMenuGroup('advanced')")
    pg.wait_for_timeout(400)
    pg.click("#mainmenu .menugroup-header[data-group=advanced]")
    pg.wait_for_timeout(450)
    if pg.is_visible("#group-advanced"):
        fail("nav", "clicking a group header did not collapse the group")
    if pg.evaluate("JSON.parse(localStorage.getItem('dunree_menu_groups')).advanced") is not False:
        fail("nav", "collapsed state not saved")
    if pg.get_attribute("#mainmenu .menugroup-header[data-group=advanced]", "aria-expanded") != "false":
        fail("a11y", "aria-expanded not updated after collapsing")
    pg.click("#mainmenu .menugroup-header[data-group=advanced]")
    pg.wait_for_timeout(450)
    if not pg.is_visible("#group-advanced"):
        fail("nav", "clicking the header again did not expand the group")
    # keyboard: Enter on a focused header toggles it, ArrowDown moves to the next entry
    pg.focus("#mainmenu .menugroup-header[data-group=advanced]")
    pg.keyboard.press("ArrowDown")
    if pg.evaluate("document.activeElement.getAttribute('tag')") != "globalsettings":
        fail("a11y", "ArrowDown from a group header should focus its first item")
    pg.keyboard.press("ArrowLeft")
    if pg.evaluate("document.activeElement.dataset.group") != "advanced":
        fail("a11y", "ArrowLeft on an item should focus its group header")
    pg.keyboard.press("Enter")
    pg.wait_for_timeout(450)
    if pg.is_visible("#group-advanced"):
        fail("a11y", "Enter on a group header did not collapse it")
    pg.keyboard.press("Enter")
    pg.wait_for_timeout(450)
    # opening a page expands its group and closes the other page groups (accordion); Recent keeps its own state
    pg.evaluate("localStorage.setItem('dunree_menu_groups', JSON.stringify({_v: 3, sites: true, system: false}))")
    pg.reload(wait_until="networkidle")
    pg.wait_for_timeout(900)
    pg.evaluate("openTabById('cert')")
    pg.wait_for_timeout(500)
    if not pg.is_visible("#group-certs") or pg.is_visible("#group-sites") or pg.is_visible("#group-advanced"):
        fail("nav", "opening a page must expand its group and close the other groups (accordion)")
    pg.evaluate("toggleMenuGroup('advanced')")
    pg.wait_for_timeout(450)
    if not pg.is_visible("#group-advanced") or pg.is_visible("#group-certs"):
        fail("nav", "opening a group by its header must close the group that was open")
    if pg.evaluate("JSON.parse(localStorage.getItem('dunree_menu_groups')).certs") is not False:
        fail("nav", "the accordion must save the closed state of the other groups")
    # state saved by the previous menus (old group ids) is carried over to the groups that replaced them
    pg.evaluate("localStorage.setItem('dunree_menu_groups', JSON.stringify({_v: 2, proxy: false, tools: false, observe: true, system: false, security: true}))")
    st = pg.evaluate("getMenuGroupStates()")
    if st.get("sites") is not False or st.get("network") is not False or st.get("traffic") is not True or st.get("system") is not False or st.get("_v") != 3 or "proxy" in st or "tools" in st:
        fail("nav", f"menu state migration v2 -> v3 wrong: {st}")
    pg.evaluate("localStorage.setItem('dunree_menu_groups', JSON.stringify({reverseproxy:false, others:false, security:true, accessconn:true}))")
    st = pg.evaluate("getMenuGroupStates()")
    if st.get("sites") is not False or st.get("system") is not False or st.get("_v") != 3 or "reverseproxy" in st:
        fail("nav", f"menu state migration v1 -> v3 wrong: {st}")
    pg.evaluate("localStorage.removeItem('dunree_menu_groups'); location.hash = '#status'")
    pg.reload(wait_until="networkidle")
    pg.wait_for_timeout(900)
    if pg.is_visible("#group-advanced"):
        fail("nav", "first visit: the Advanced group should start collapsed")
    pg.evaluate("openTabById('status')")
    pg.wait_for_timeout(300)
    pg.screenshot(path=out("nav-groups.png"))

    # ---- Quick Start: dismiss, stays away after a reload, comes back from Settings ----
    current["page"] = "quickstart"
    was_shown = pg.evaluate("fetch('/api/quickstart').then(r => r.json())").get("show")
    # wait for the save itself: with proxy rules present the menu item is hidden already, so it says nothing about the POST
    with pg.expect_response(lambda r: "/api/quickstart" in r.url and r.request.method == "POST", timeout=30000):
        pg.evaluate("setQuickStartDismissed(true)")
    settle(pg, 700)
    try:  # a busy machine needs more than the fixed wait
        pg.wait_for_selector("#qstartNavItem", state="hidden", timeout=8000)
    except Exception:
        pass
    if pg.is_visible("#qstartNavItem"):
        fail("quickstart", "Quick Start menu item still visible after dismissing: " + str(pg.evaluate("[document.querySelectorAll('#qstartNavItem').length, typeof quickStartState !== 'undefined' && quickStartState, getComputedStyle(document.getElementById('qstartNavItem')).display, location.hash, document.querySelector('.msgbox, .toast, #messageBox') && document.querySelector('.msgbox, .toast, #messageBox').innerText]")))
    if pg.evaluate("fetch('/api/quickstart').then(r => r.json())").get("dismissed") is not True:
        fail("quickstart", "dismissal not stored on the server")
    pg.goto(args.url + "/", wait_until="networkidle")   # no #hash: the landing page decides
    pg.wait_for_timeout(800)
    if pg.is_visible("#qstartNavItem") or pg.evaluate("location.hash") != "#home":
        fail("quickstart", f"a dismissed instance should land on Home without the item (hash {pg.evaluate('location.hash')})")
    pg.evaluate("openTabById('settings')")
    settle(pg, 500)
    if not pg.is_visible(".quickStartShowAgain"):
        fail("quickstart", "'Show Quick Start again' is missing in Settings")
    else:
        pg.click(".quickStartShowAgain button")
        settle(pg, 600)
        try:  # a busy machine needs more than the fixed wait
            pg.wait_for_selector("#qstartNavItem", state="visible", timeout=8000)
        except Exception:
            pass
        # With a rule and a running proxy the server keeps the item out of the menu (configured), and the button opens the page instead
        st = pg.evaluate("fetch('/api/quickstart').then(r => r.json())")
        if not pg.is_visible("#qstartNavItem") and not (st.get("configured") and pg.is_visible("#qstart")):
            fail("quickstart", f"Quick Start did not come back (server state {st})")
    if not was_shown:
        pg.evaluate("setQuickStartDismissed(true)")  # leave the instance as we found it
        pg.wait_for_timeout(400)

    # ---- seed rules and exercise the table ----
    current["page"] = "proxytable"
    up = serve_upstream()
    port = up.server_address[1]
    names = []
    tagsets = ["web,prod", "api", "media,home", "staging", "internal,admin", "", "web"]
    try:
        pg.evaluate("openTabById('httprp')")
        settle(pg, 600)
        for i in range(36):
            host = f"smoke{i:02d}.example.invalid"
            names.append(host)
            pg.evaluate(API, ["/api/proxy/add", {"type": "host", "rootname": host, "ep": f"127.0.0.1:{port}/svc{i}", "tls": False, "tlsval": False,
                                                 "bypassGlobalTLS": False, "tags": tagsets[i % 7], "rate": i % 5 == 0, "ratenum": 100, "bauth": False, "access": "default"}])
        for i in (3, 12, 21, 30):
            pg.evaluate(API, ["/api/proxy/toggle", {"ep": names[i], "enable": False}])
        t = pg.evaluate("""() => { const t0 = performance.now(); return new Promise(res => listProxyEndpoints(true).then(() => res(performance.now() - t0))) }""")
        rows = pg.locator("#httpProxyList tr.ptRow").count()
        print(f"proxy table: reload + render {t:.0f} ms, {rows} rows in the DOM")
        if t > 3000:
            fail("perf", f"loading and rendering the proxy table took {t:.0f} ms")
        if pg.evaluate("ProxyTable.state.list.length") < 36 or rows > 50:
            fail("table", f"expected the seeded rules in the model and at most one page of rows, got {rows} rows")
        pg.screenshot(path=out("httprp-table.png"))

        # search, status and tag filters
        pg.fill("#searchInput", "smoke0")
        pg.wait_for_timeout(400)
        n = pg.locator("#httpProxyList tr.ptRow").count()
        if n != 10:
            fail("table", f"search 'smoke0' should show 10 rules, got {n}")
        pg.fill("#searchInput", "")
        pg.wait_for_timeout(300)
        pg.click("#ptSeg button[data-f=disabled]")
        pg.wait_for_timeout(300)
        n = pg.locator("#httpProxyList tr.ptRow").count()
        if n != 4:
            fail("table", f"disabled filter should show 4 rules, got {n}")
        pg.click("#ptSeg button[data-f=all]")
        pg.wait_for_timeout(200)
        pg.click("#ptTagChips .ptChip[data-tag=api]")
        pg.wait_for_timeout(300)
        tags = pg.eval_on_selector_all("#httpProxyList tr.ptRow", "els => els.map(e => e.querySelector('.ptTagsCell').innerText)")
        if not tags or any("api" not in x for x in tags):
            fail("table", f"tag filter wrong: {tags[:3]}")
        pg.screenshot(path=out("httprp-filter-tag.png"))
        pg.click("#ptClear")
        pg.wait_for_timeout(300)
        # sorting
        pg.click("#httpProxyTable th[data-sort=host]", position={"x": 26, "y": 12})   # on the word "Site", not on the "Upstream" sort that shares the header
        pg.wait_for_timeout(300)
        if pg.evaluate("ProxyTable.state.sort.dir") != -1:
            fail("table", "clicking the sorted Host header did not reverse the order")
        pg.click("#httpProxyTable th[data-sort=host]", position={"x": 26, "y": 12})   # on the word "Site", not on the "Upstream" sort that shares the header
        pg.wait_for_timeout(300)

        # selection: click + shift range, bulk preview, Esc, select all on the page
        pg.fill("#searchInput", "smoke")
        pg.wait_for_timeout(300)
        boxes = pg.locator("#httpProxyList .bulkSel")
        # the table must not move when the selection bar appears (it takes the place of the search row): components.md 9.4
        THEAD_TOP = "document.querySelector('#httpProxyTable thead').getBoundingClientRect().top + scrollY"
        thead0 = pg.evaluate(THEAD_TOP)
        boxes.nth(1).click()
        pg.wait_for_timeout(200)
        thead1 = pg.evaluate(THEAD_TOP)
        if abs(thead1 - thead0) > 0.5:
            fail("select", f"the table moved by {thead1 - thead0:.1f}px when the selection bar appeared (the bar must take the place of the search row)")
        if pg.is_visible("#searchInput") or not pg.evaluate("""(() => { const b = document.getElementById('bulkBar').getBoundingClientRect(), t = document.getElementById('ptTools').getBoundingClientRect();
                return Math.abs(b.top - t.top) < 1 && b.height >= t.height - 1 && b.height <= t.height + 1; })()"""):
            fail("select", "the selection bar does not lie exactly over the search row")
        boxes.nth(1).click()
        pg.wait_for_timeout(200)
        if not pg.is_visible("#searchInput") or abs(pg.evaluate(THEAD_TOP) - thead0) > 0.5:
            fail("select", "the search row did not come back in place after the selection was cleared")
        boxes.nth(1).click()
        boxes.nth(5).click(modifiers=["Shift"])
        pg.wait_for_timeout(200)
        got = pg.evaluate("ProxyTable.selected().length")
        if got != 5:
            fail("select", f"shift-click range should select 5 rules, got {got}")
        if not pg.is_visible("#bulkBar"):
            fail("select", "bulk bar not visible with a selection")
        # selection design (components.md 9.4): kit checkbox, header dash, tint + accent bar on the row, no patchy cells
        st = pg.evaluate("""() => {
            const rows = Array.from(document.querySelectorAll('#httpProxyList tr.ptRow')), sel = rows.filter(r => r.classList.contains('is-selected'));
            const bgs = r => Array.from(new Set(Array.from(r.children).map(td => getComputedStyle(td).backgroundColor)));
            const box = document.querySelector('#httpProxyList .bulkSel'), all = document.getElementById('bulkSelectAll');
            return { sel: sel.length, selBgs: sel.length ? bgs(sel[0]) : [], plain: bgs(rows.find(r => !r.classList.contains('is-selected')) || rows[0]),
                bar: sel.length ? getComputedStyle(sel[0].children[0]).boxShadow : '', kit: box.classList.contains('zx-check') && all.classList.contains('zx-check'),
                w: box.getBoundingClientRect().width, indet: all.indeterminate, checked: all.checked,
                faded: Array.from(document.querySelectorAll('#httpProxyList tr.ptRow td')).filter(td => getComputedStyle(td).opacity !== '1').length,
                chip: document.querySelector('#bulkBar .bulkCount').textContent.trim() };
        }""")
        if st["sel"] != 5 or len(st["selBgs"]) != 1 or st["selBgs"] == st["plain"] or "inset" not in st["bar"]:
            fail("select", f"a selected row needs one tint on every cell and the accent bar on its left edge: {st}")
        if not st["kit"] or abs(st["w"] - 18) > 0.5:
            fail("select", f"the selection checkboxes are not the 18px kit checkbox (.zx-check): {st}")
        if not st["indet"] or st["checked"]:
            fail("select", f"the header checkbox must be a dash (indeterminate) while only some rows are selected: {st}")
        if st["faded"]:
            fail("select", f"{st['faded']} table cells have an opacity of their own (fade the contents, not the cell)")
        if not st["chip"].startswith("5"):
            fail("select", f"the selection bar does not show the count: {st['chip']!r}")
        pg.screenshot(path=out("httprp-selected.png"))
        pg.evaluate("window.scrollTo(0, 600)")
        pg.wait_for_timeout(300)
        top = pg.evaluate("document.getElementById('bulkBar').getBoundingClientRect().top")
        if not (45 <= top <= 140):
            fail("select", f"the bulk bar does not stay visible below the menu bar while scrolling (top {top:.0f}px)")
        pg.evaluate("window.scrollTo(0, 0)")
        pg.wait_for_timeout(200)
        pg.click("#bulkBar button[data-act=more]")   # the per-setting actions sit in the Change menu of the bulk bar
        pg.click(".zxs-menu [data-act=waf]")
        pg.wait_for_selector("#bulkModal", state="visible", timeout=5000)
        pg.select_option("#bulkWafSrc", "detection_only")
        pg.click("#bulkModal .actions button:has-text('Preview')")
        pg.wait_for_function("document.querySelector('#bulkModal .content').innerText.indexOf('would change') > -1", timeout=8000)
        pg.screenshot(path=out("httprp-bulk-preview.png"))
        pg.click("#bulkModal .actions button:has-text('Cancel')")
        pg.wait_for_timeout(600)
        pg.click("#bulkBar button[data-act=more]")
        pg.click(".zxs-menu [data-act=access]")
        pg.wait_for_selector("#bulkAccess", state="visible", timeout=5000)
        pg.click("#bulkModal .actions button:has-text('Preview')")
        pg.wait_for_function("document.querySelector('#bulkModal .content').innerText.indexOf('rule(s)') > -1", timeout=8000)
        pg.screenshot(path=out("httprp-bulk-access.png"))
        pg.click("#bulkModal .actions button:has-text('Cancel')")
        pg.wait_for_timeout(600)
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(200)
        if pg.evaluate("ProxyTable.selected().length") != 0 or pg.is_visible("#bulkBar"):
            fail("select", "Esc did not clear the selection")
        pg.check("#bulkSelectAll")
        pg.wait_for_timeout(200)
        if pg.evaluate("ProxyTable.selected().length") != pg.locator("#httpProxyList tr.ptRow").count():
            fail("select", "select all did not select every row on the page")
        if not pg.evaluate("(() => { const a = document.getElementById('bulkSelectAll'); return a.checked && !a.indeterminate; })()"):
            fail("select", "the header checkbox is not checked (without the dash) when every row on the page is selected")
        pg.click("#bulkBar button[data-act=clear]")
        pg.fill("#searchInput", "")
        pg.wait_for_timeout(200)

        # status pill: one click disables, the undo toast re-enables
        pg.fill("#searchInput", names[0])
        pg.wait_for_timeout(300)
        pg.locator(f"#httpProxyList tr.ptRow[data-ep='{names[0]}'] .ptPill").click()
        pg.wait_for_timeout(700)
        if pg.evaluate(API, ["/api/proxy/detail", {"type": "host", "epname": names[0]}]).get("Disabled") is not True:
            fail("pill", "clicking the status pill did not disable the rule")
        # a disabled row: the name is muted like the rest of the row (components.md 9.4), light and dark
        for dark in (False, True):
            pg.evaluate("(d) => document.body.classList.toggle('darkTheme', d)", dark)
            pg.wait_for_timeout(350)   # the colour has a transition
            col = pg.evaluate("""(ep) => { const tr = document.querySelector('#httpProxyList tr.ptRow[data-ep="' + ep + '"]'); const d = document.createElement('i');
                d.style.color = 'var(--zx-text-muted)'; document.body.appendChild(d); const muted = getComputedStyle(d).color; d.remove();
                return { cls: tr.classList.contains('is-disabled'), name: getComputedStyle(tr.querySelector('.ptHost')).color, sub: getComputedStyle(tr.querySelector('.ptSub')).color, muted }; }""", names[0])
            if not col["cls"] or col["name"] != col["muted"] or col["sub"] != col["muted"]:
                fail("select", f"a disabled row must show its name and upstream in --zx-text-muted ({'dark' if dark else 'light'}): {col}")
        pg.evaluate("document.body.classList.remove('darkTheme')")
        if not pg.is_visible("#ptToast .ptToastAct"):
            fail("pill", "no undo toast after toggling")
        else:
            pg.click("#ptToast .ptToastAct")
            pg.wait_for_timeout(700)
            if pg.evaluate(API, ["/api/proxy/detail", {"type": "host", "epname": names[0]}]).get("Disabled") is not False:
                fail("pill", "undo did not re-enable the rule")
        pg.fill("#searchInput", "")
        pg.wait_for_timeout(200)

        # pagination
        pg.select_option("#ptPageSize", "25")
        pg.wait_for_timeout(300)
        if pg.locator("#httpProxyList tr.ptRow").count() != 25 or not pg.is_visible("#ptNext"):
            fail("table", "page size 25 should render 25 rows and a next button")
        pg.click("#ptNext")
        pg.wait_for_timeout(300)
        pg.click("#ptPrev")
        pg.wait_for_timeout(300)
        # "every host" is what the server lists: the 36 rules made above and whatever the instance already had (run.sh seeds one)
        hosts = sorted(r["RootOrMatchingDomain"] for r in pg.evaluate("fetch('/api/proxy/list?type=host').then(r => r.json())"))
        total = len(hosts)
        if total < 36 or not set(names) <= set(hosts):
            fail("select", f"the server must list the 36 seeded hosts, it lists {total}")
        # a full page selected: the offer to select the rest sits in the bar (no extra line), and nothing moves
        thead0 = pg.evaluate(THEAD_TOP)
        pg.check("#bulkSelectAll")
        pg.wait_for_timeout(250)
        more = pg.evaluate("""(() => { const m = document.getElementById('bulkSelectMatching'); return { vis: !!m.offsetParent, inBar: !!m.closest('#bulkBar'), text: m.querySelector('button').textContent.trim(),
            fit: document.getElementById('bulkBar').getAttribute('data-fit') }; })()""")
        if not more["vis"] or not more["inBar"] or str(total) not in more["text"]:
            fail("select", f"with a full page selected the bar must offer the rest of the hosts: {more}")
        if abs(pg.evaluate(THEAD_TOP) - thead0) > 0.5:
            fail("select", "the table moved when the 'select all' offer appeared")
        pg.click("#bulkSelectMatching button")
        pg.wait_for_timeout(250)
        chip = pg.inner_text("#bulkBar .bulkCount")
        picked = sorted(pg.evaluate("ProxyTable.selected()"))
        if picked != hosts or str(total) not in chip or pg.is_visible("#bulkSelectMatching") or abs(pg.evaluate(THEAD_TOP) - thead0) > 0.5:
            fail("select", f"'Select all {total}' must select every host, say so in the count and move nothing (count {chip!r})")
        pg.screenshot(path=out("httprp-selected-all.png"))
        # the bulk delete dialog lists the first names and "and N more"; no box with a scrollbar of its own
        pg.click("#bulkBar button[data-act=delete]")
        pg.wait_for_selector("#bulkModal", state="visible", timeout=5000)
        pg.wait_for_timeout(500)
        dlg = pg.evaluate("""(() => { const m = document.getElementById('bulkModal');
            const nested = Array.from(m.querySelectorAll('.content *')).filter(e => /auto|scroll/.test(getComputedStyle(e).overflowY) && e.scrollHeight > e.clientHeight + 1).length;
            return { nested, shown: Array.from(m.querySelectorAll('.bulkNames li')).filter(e => e.offsetParent && !e.querySelector('button')).length, more: (m.querySelector('.bulkNamesMore') || {}).textContent || '' }; })()""")
        if dlg["nested"] or dlg["shown"] != 8 or str(total - 8) not in dlg["more"]:
            fail("select", f"the delete dialog must list 8 names and 'and {total - 8} more' without a scroller of its own: {dlg}")
        pg.screenshot(path=out("httprp-bulk-delete.png"))
        pg.click("#bulkModal .bulkNamesMore")
        pg.wait_for_timeout(300)
        if pg.evaluate("Array.from(document.querySelectorAll('#bulkModal .bulkNames li')).filter(e => e.offsetParent && !e.querySelector('ul')).length") != total:
            fail("select", "'and N more' in the delete dialog did not open the rest of the names in place")
        pg.click("#bulkModal .actions button:has-text('Cancel')")
        pg.wait_for_timeout(600)
        pg.click("#bulkBar button[data-act=clear]")
        pg.wait_for_timeout(200)
        pg.select_option("#ptPageSize", "50")

        # phone layout of the table
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.wait_for_timeout(300)
        check_horizontal(pg, "httprp mobile")
        pg.screenshot(path=out("httprp-table-mobile.png"))
        # phones: the bar takes the place of the two-line toolbar, nothing moves; "Clear filters" never lies over the state filter
        thead0 = pg.evaluate(THEAD_TOP)
        pg.locator("#httpProxyList .bulkSel").first.click()
        pg.wait_for_timeout(250)
        if abs(pg.evaluate(THEAD_TOP) - thead0) > 0.5:
            fail("select", "phone: the list moved when the selection bar appeared")
        check_horizontal(pg, "httprp mobile, selection bar")
        pg.screenshot(path=out("httprp-selected-mobile.png"))
        pg.click("#bulkBar button[data-act=clear]")
        pg.fill("#searchInput", "smoke")
        pg.wait_for_timeout(300)
        hit = pg.evaluate("""(() => { const c = document.getElementById('ptClear').getBoundingClientRect();
            return Array.from(document.querySelectorAll('#ptSeg > button, #ptRefresh')).filter(b => { const r = b.getBoundingClientRect();
                return c.width > 0 && r.left < c.right - 1 && r.right > c.left + 1 && r.top < c.bottom - 1 && r.bottom > c.top + 1; }).length; })()""")
        if hit:
            fail("table", "phone: 'Clear filters' is drawn over the state filter")
        pg.fill("#searchInput", "")
        pg.wait_for_timeout(200)
        pg.set_viewport_size({"width": 1366, "height": 900})
        waf_coverage_selection(pg, names)

        # ---- New proxy rule dialog ----
        current["page"] = "newrule"
        pg.click("#ptNewRule")
        pg.wait_for_selector("#newRuleModal", state="visible", timeout=5000)
        pg.click("#nrCreate")
        pg.wait_for_timeout(200)
        if "error" not in (pg.get_attribute("#nrFDomain", "class") or ""):
            fail("newrule", "empty domain not flagged")
        pg.fill("#nrDomain", "not a host!")
        pg.keyboard.press("Tab")
        if "error" not in (pg.get_attribute("#nrFDomain", "class") or ""):
            fail("newrule", "invalid domain not flagged")
        pg.fill("#nrDomain", names[1])
        pg.keyboard.press("Tab")
        if "already has a proxy rule" not in pg.inner_text("#nrDomainErr"):
            fail("newrule", "duplicate domain not flagged")
        newhost = "created-by-dialog.example.invalid"
        names.append(newhost)
        pg.fill("#nrDomain", newhost)
        pg.fill("#nrUpstream", "127.0.0.1:1")
        pg.keyboard.press("Tab")
        pg.wait_for_function("document.getElementById('nrTestRes').innerText.indexOf('cannot connect') > -1", timeout=10000)
        pg.fill("#nrUpstream", f"127.0.0.1:{port}")
        pg.keyboard.press("Tab")
        pg.wait_for_function("document.getElementById('nrTestRes').innerText.indexOf('Reachable') > -1", timeout=10000)
        pg.click(".nrTpl:has-text('API backend')")
        pg.screenshot(path=out("newrule-dialog.png"))
        pg.press("#nrUpstream", "Enter")  # Enter submits
        pg.wait_for_selector("#newRuleModal", state="hidden", timeout=8000)
        pg.wait_for_selector("#nrToast.show", timeout=5000)
        pg.wait_for_function("document.querySelector('#httpProxyList tr.ptFlash') !== null", timeout=8000)
        if pg.get_attribute("#httpProxyList tr.ptFlash", "data-ep") != newhost:
            fail("newrule", "the new rule row was not highlighted")
        labels = pg.eval_on_selector_all("#nrToast button", "els => els.map(e => e.innerText)")
        if "Open rule" not in labels or "Add another" not in labels:
            fail("newrule", f"success toast lacks quick actions: {labels}")
        pg.screenshot(path=out("newrule-created.png"))
        detail = pg.evaluate(API, ["/api/proxy/detail", {"type": "host", "epname": newhost}])
        if not detail.get("RequireRateLimit"):
            fail("newrule", "the API backend template was not applied to the new rule")
        pg.click("#nrToast button:has-text('Add another')")
        pg.wait_for_selector("#newRuleModal", state="visible", timeout=20000)
        pg.wait_for_timeout(800)  # let the open animation finish
        pg.keyboard.press("Escape")
        pg.wait_for_selector("#newRuleModal", state="hidden", timeout=20000)
        # the old form stays reachable
        pg.evaluate("openTabById('rules')")
        settle(pg, 400)
        if not pg.is_visible("#rootname"):
            fail("newrule", "the advanced rule form is not reachable")
    except Exception as ex:
        fail("proxy-ux", f"scenario failed: {' '.join(str(ex).split()[:40])}")
        pg.screenshot(path=out("proxy-ux-failure.png"))
    finally:
        up.shutdown()
        if names:
            pg.evaluate("""([n]) => new Promise(res => $.cjax({url: '/api/proxy/bulk', method: 'POST',
                data: {rules: JSON.stringify(n), action: 'delete', params: JSON.stringify({Confirm: true}), dryrun: false}, success: res, error: res}))""", [names])
        pg.evaluate("openTabById('httprp')")
        settle(pg, 500)
        pg.screenshot(path=out("httprp-empty.png"))


def waf_coverage_selection(pg, names):
    """WAF > Coverage uses the same selection system as HTTP Proxy (components.md 9.4): the shared bar in the place of the filter row,
    a header box that acts on the rows shown, muted rows for disabled proxy rules, and "select all" on phones."""
    out = lambda n: os.path.join(args.out, n)
    current["page"] = "waf-coverage-selection"
    pg.evaluate(API, ["/api/proxy/toggle", {"ep": names[1], "enable": "false"}])
    try:
        pg.evaluate("openTabById('waf')")
        settle(pg, 900)
        pg.dispatch_event("#wafTabs .item[data-tab=waf-coverage]", "click")
        settle(pg, 900)
        pg.wait_for_selector(".wafCovCk", timeout=8000)
        BODY_TOP = "document.getElementById('wafCoverageBody').getBoundingClientRect().top + scrollY"
        # the baseline is taken once the page has stopped settling (placeholders turning into text, the page-enter rise): the check is about
        # what the selection bar does, not about content that is still arriving
        last, calm = None, 0
        for _ in range(40):
            cur = round(pg.evaluate(BODY_TOP), 1)
            calm = calm + 1 if cur == last else 0
            last = cur
            if calm >= 4:
                break
            pg.wait_for_timeout(150)
        top0 = pg.evaluate(BODY_TOP)
        total = pg.evaluate("document.querySelectorAll('.wafCovCk').length")
        pg.locator(".wafCovCk").nth(1).click()
        pg.wait_for_timeout(250)
        st = pg.evaluate("""(() => { const b = document.getElementById('wafCovBulk'), a = document.getElementById('wafCovAll'), cs = getComputedStyle(b);
            const d = document.createElement('i'); d.style.background = 'var(--zx-primary-soft)'; document.body.appendChild(d); const soft = getComputedStyle(d).backgroundColor; d.remove();
            return { kit: b.classList.contains('zxs-bulk') && !!b.querySelector('.zxs-bulk__count') && !!b.querySelector('.zxs-bulk__clear'), flood: cs.backgroundColor === soft, sticky: cs.position,
                dash: a.indeterminate && !a.checked, filter: !!document.getElementById('wafCovFilter').offsetParent && getComputedStyle(document.querySelector('#wafPage .wafPane[data-tab="waf-coverage"] .wafBar')).visibility,
                off: document.querySelectorAll('#wafCoverageBody tr.is-disabled').length, chip: b.querySelector('.zxs-bulk__count').textContent.trim() }; })()""")
        if abs(pg.evaluate(BODY_TOP) - top0) > 0.5:
            fail("waf-coverage", f"the table moved by {pg.evaluate(BODY_TOP) - top0:.1f}px when the selection bar appeared")
        if not st["kit"] or st["flood"] or st["sticky"] != "sticky" or st["filter"] != "hidden" or not st["chip"].startswith("1"):
            fail("waf-coverage", f"the selection bar must be the shared .zxs-bulk in the place of the filter row: {st}")
        if not st["dash"]:
            fail("waf-coverage", f"the header box must be a dash while only some rules are selected: {st}")
        if st["off"] < 1:
            fail("waf-coverage", "a disabled proxy rule is not shown as a muted row (tr.is-disabled)")
        pg.screenshot(path=out("waf-coverage-selected.png"))
        pg.click("#wafCovAll")
        pg.wait_for_timeout(250)
        n = pg.evaluate("parseInt(document.getElementById('wafCovBulk').getAttribute('data-count'), 10)")
        if n != total:
            fail("waf-coverage", f"the header box must select exactly the {total} rules shown, selected {n}")
        if abs(pg.evaluate(BODY_TOP) - top0) > 0.5:
            fail("waf-coverage", "the table moved when every rule shown was selected")
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(250)
        if pg.is_visible("#wafCovBulk") or not pg.is_visible("#wafCovFilter") or pg.evaluate("document.querySelectorAll('#wafCoverageBody tr.is-selected').length"):
            fail("waf-coverage", "Esc did not clear the selection and bring the filter row back")
        # phones: the header stays as one line with the box and "Select all"
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.wait_for_timeout(300)
        try:
            pg.click("#wafCovAll", timeout=3000)
            pg.wait_for_timeout(250)
            if pg.evaluate("document.querySelectorAll('#wafCoverageBody tr.is-selected').length") != total or not pg.is_visible("#wafPage th.zx-selcol .zx-selcol__label"):
                fail("waf-coverage", "phone: the header box with its 'Select all' label did not select the rules shown")
        except Exception:
            fail("waf-coverage", "phone: the 'select all' box of the coverage table cannot be clicked")
        check_horizontal(pg, "waf coverage mobile, selection bar")
        pg.screenshot(path=out("waf-coverage-selected-mobile.png"))
        pg.click("#wafCovBulkClear")
    except Exception as ex:
        fail("waf-coverage", f"selection scenario failed: {' '.join(str(ex).split()[:40])}")
    finally:
        pg.set_viewport_size({"width": 1366, "height": 900})
        pg.evaluate(API, ["/api/proxy/toggle", {"ep": names[1], "enable": "true"}])
        pg.evaluate("openTabById('httprp')")
        settle(pg, 500)


def nav_scroll(pg, ctx):
    """the nav scrolls on the wheel, the page does not move with it (short viewport)"""
    current["page"] = "nav-scroll"
    if pg.evaluate("document.body.classList.contains('darkTheme')"):
        pg.evaluate("toggleTheme()")
    pg.set_viewport_size({"width": 1366, "height": 420})
    pg.evaluate("openTabById('httprp')")  # a long page, so the page itself can scroll too
    settle(pg)
    pg.evaluate("document.querySelectorAll('#mainmenu .menugroup-items').forEach(e => e.style.display='block')")
    info = pg.evaluate("""() => { const n = document.querySelector('.toolbar'); const r = n.getBoundingClientRect();
        return {sh: n.scrollHeight, ch: n.clientHeight, bottom: r.bottom, ih: innerHeight,
                pageScrollable: document.documentElement.scrollHeight > innerHeight} }""")
    print("nav metrics", info)
    if info["sh"] <= info["ch"]:
        fail("nav", "nav is not taller than its box, cannot scroll (box not limited to the viewport?)")
    if info["bottom"] > info["ih"] + 1:
        fail("nav", f"nav box extends below the viewport ({info['bottom']} > {info['ih']})")
    if not info["pageScrollable"]:
        fail("nav", "test precondition: page is not scrollable")
    # the page's own scroll-to-top after opening a tab must be over, then put the page in a known place: the test is about the wheel
    pg.evaluate("() => new Promise(r => { if (window.jQuery) { jQuery('html,body').promise().done(r); } else { r(); } })")
    pg.evaluate("window.scrollTo(0, 100)")
    pg.wait_for_timeout(250)
    pt = hoverpoint(pg, ".toolbar")
    pg.mouse.move(pt["x"], pt["y"])
    before = pg.evaluate("[document.querySelector('.toolbar').scrollTop, window.scrollY]")
    pg.mouse.wheel(0, 300)
    pg.wait_for_timeout(500)
    after = pg.evaluate("[document.querySelector('.toolbar').scrollTop, window.scrollY]")
    print("nav scrollTop/page scrollY before", before, "after", after, "page height", pg.evaluate("document.documentElement.scrollHeight"), "info", info)
    if after[0] <= before[0]:
        fail("nav", "mouse wheel over the nav did not scroll the nav")
    if after[1] != before[1]:
        fail("nav", "mouse wheel over the nav scrolled the page")
    for _ in range(15):  # past the end of the nav: must not chain into the page
        pg.mouse.wheel(0, 600)
        pg.wait_for_timeout(30)
    pg.wait_for_timeout(400)
    if pg.evaluate("window.scrollY") != before[1]:
        fail("nav", "scroll chaining: page scrolled once the nav hit its end")
    pg.screenshot(path=os.path.join(args.out, "nav-scrolled-short.png"))


def nav_palette(pg, ctx):
    """Navigation redesign: every legacy tab id still opens its page with the right breadcrumb, deep links, command palette
    (Ctrl+K: page, host, setting, XSS safety, keyboard), the settings index anchors, the UI kit page, and the save bar on
    Listeners and Settings."""
    out = lambda n: os.path.join(args.out, n)
    pg.set_viewport_size({"width": 1366, "height": 900})
    api = lambda path, data: pg.evaluate(API, [path, data, "POST"])
    host = "palette-host.smoke.invalid"
    evil = "x<img src=x onerror=window.__xss=1>.smoke.invalid"
    pg.evaluate("localStorage.removeItem('dunree_palette_recent')")
    pg.reload(wait_until="networkidle")
    pg.wait_for_timeout(800)
    api("/api/proxy/add", {"type": "host", "rootname": host, "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})

    # ---- every legacy tab id: opens, component loaded, breadcrumb "Group / Page", aria-current ----
    for tab, (group, label) in OLD_TABS.items():
        current["page"] = f"legacy-tab/{tab}"
        pg.evaluate("t => openTabById(t)", tab)
        settle(pg, 450)
        vis = pg.evaluate("""t => { const e = document.getElementById(t); return e && e.offsetParent !== null ? e.innerText.trim().length : -1 }""", tab)
        if vis <= 0:
            fail("legacy-tab", f"#{tab} did not open or is empty ({vis})")
        crumbs = pg.evaluate("""() => { const vis = [...document.querySelectorAll('.zx-crumbs')].filter(c => c.offsetParent !== null)[0];
            return vis ? [...vis.querySelectorAll('li')].map(li => li.textContent.trim()) : null }""")
        if crumbs != ([label] if group == label else [group, label]):   # a page that is its own group (Settings) has the one crumb
            fail("breadcrumb", f"{tab}: expected {[group, label]}, got {crumbs}")
        if pg.evaluate("location.hash") != "#" + tab:
            fail("legacy-tab", f"{tab}: location.hash is {pg.evaluate('location.hash')}")
        if pg.evaluate("document.querySelector('#mainmenu a.item[aria-current=page]').getAttribute('tag')") != tab:
            fail("a11y", f"{tab}: aria-current is not on its menu item")
        if label.replace(" ", "") not in pg.evaluate("document.title").replace(" ", ""):
            fail("legacy-tab", f"{tab}: document title {pg.evaluate('document.title')!r} lacks {label}")
    # deep links by URL hash
    for tab in ("httprp", "cert", "globalsettings", "settings", "waf", "fleet"):
        current["page"] = f"deeplink/{tab}"
        pg.goto(args.url + "/#" + tab, wait_until="networkidle")
        pg.reload(wait_until="networkidle")
        pg.wait_for_timeout(700)
        if not pg.is_visible("#" + tab):
            fail("deeplink", f"#{tab} did not open from the URL hash")

    # ---- command palette ----
    current["page"] = "palette"
    pg.goto(args.url + "/#status", wait_until="networkidle")
    pg.wait_for_timeout(800)
    pg.keyboard.press("Control+k")
    pg.wait_for_selector("#zxPalette:not([hidden])", timeout=3000)
    if pg.evaluate("document.activeElement.className") != "zx-palette__input":
        fail("palette", "the search input is not focused after Ctrl+K")
    pg.keyboard.type("firewall")
    pg.wait_for_timeout(250)
    first = pg.inner_text("#zxPalette [role=option] >> nth=0").replace("\n", " ")
    if "WAF" not in first:
        fail("palette", f"'firewall' should find the WAF first, got {first!r}")
    pg.screenshot(path=out("palette-light.png"))
    pg.fill("#zxPalette input", "ssl")
    pg.wait_for_timeout(200)
    if "TLS / SSL" not in pg.inner_text("#zxPalette [role=option] >> nth=0"):
        fail("palette", "'ssl' should find Certificates")
    pg.fill("#zxPalette input", "ban")
    pg.wait_for_timeout(200)
    txt = pg.inner_text("#zxPalette")
    if "Access Rules" not in txt or "Auto-ban" not in txt:
        fail("palette", "'ban' should find Access Rules and Auto-ban")
    # the page that was called "App Store" is "Add-ons": found by its new name and still by the old one, shown under the new one
    for word in ("add-ons", "app store"):
        pg.fill("#zxPalette input", word)
        pg.wait_for_timeout(200)
        first = pg.inner_text("#zxPalette [role=option] >> nth=0").replace("\n", " ")
        if "Add-ons" not in first:
            fail("palette", f"{word!r} should find the Add-ons page first, got {first!r}")
        if "App Store" in pg.inner_text("#zxPalette"):
            fail("palette", f"{word!r}: the palette still shows the old label 'App Store'")
    # a proxy host
    pg.fill("#zxPalette input", "palette-host")
    pg.wait_for_function("document.querySelector('#zxPalette .zx-palette__label') && document.querySelector('#zxPalette .zx-palette__label').textContent.includes('palette-host')", timeout=4000)
    if "Sites" not in pg.eval_on_selector_all("#zxPalette .zx-palette__group", "els => els.map(e => e.textContent)"):
        fail("palette", "hosts should be listed under 'Sites'")
    pg.keyboard.press("Enter")
    pg.wait_for_timeout(900)
    if pg.evaluate("document.querySelector('#zxPalette').hidden") is not True:
        fail("palette", "Enter did not close the palette")
    if not pg.is_visible("#httprp"):
        fail("palette", "choosing a host did not open the HTTP Proxy page")
    # a setting inside a closed accordion
    pg.keyboard.press("Control+k")
    pg.keyboard.type("minimum tls")
    pg.wait_for_timeout(250)
    if "Minimum TLS version" not in pg.inner_text("#zxPalette [role=option] >> nth=0"):
        fail("palette", "'minimum tls' should find the setting first")
    pg.keyboard.press("Enter")
    pg.wait_for_timeout(1800)
    if not pg.is_visible("#globalsettings"):
        fail("palette", "choosing a setting did not open its page")
    if not pg.is_visible("#tlsVersionSlider"):
        fail("palette", "the setting's accordion was not opened / anchor not visible")
    # arrow keys + recent + Escape
    pg.keyboard.press("Control+k")
    pg.wait_for_timeout(200)
    try:
        pg.wait_for_function("document.querySelector('#zxPalette') && /Recent/i.test(document.querySelector('#zxPalette').innerText)", timeout=4000)
    except Exception:
        pass
    ptxt = pg.inner_text("#zxPalette")
    # pages opened lately come first (the page the setting lives on was opened last), then earlier picks
    if "recent" not in ptxt.lower() or "Listeners" not in ptxt:   # innerText follows the CSS: the group name is upper case
        fail("palette", "recent pages are not listed when the query is empty: " + ptxt[:120])
    pg.keyboard.type("stat")
    pg.keyboard.press("ArrowDown")
    if pg.evaluate("document.querySelectorAll('#zxPalette [aria-selected=true]').length") != 1:
        fail("palette", "exactly one result must be selected")
    pg.keyboard.press("Escape")
    pg.wait_for_timeout(150)
    if pg.evaluate("document.querySelector('#zxPalette').hidden") is not True:
        fail("palette", "Escape did not close the palette")
    pg.keyboard.press("Control+k")
    pg.keyboard.press("Control+k")
    if pg.evaluate("document.querySelector('#zxPalette').hidden") is not True:
        fail("palette", "Ctrl+K again should close it")
    # the header button, and "/" (the key of the old menu filter, which the shell no longer has)
    pg.click("#zxSearchBtn")
    pg.wait_for_selector("#zxPalette:not([hidden])", timeout=3000)
    pg.keyboard.press("Escape")
    pg.keyboard.press("/")
    pg.wait_for_selector("#zxPalette:not([hidden])", timeout=3000)
    if pg.evaluate("document.activeElement.closest('#zxPalette') === null"):
        fail("palette", "'/' must open the search with the cursor in it")
    pg.keyboard.press("Escape")
    # XSS: a host name that is HTML must be shown as text and must not run. The hostile rule exists only for this check
    # (other pages of the UI render rule names too).
    evil_res = api("/api/proxy/add", {"type": "host", "rootname": evil, "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
    if not (isinstance(evil_res, dict) and evil_res.get("error")):
        pg.keyboard.press("Control+k")
        pg.keyboard.type("smoke.invalid")
        pg.wait_for_function("document.querySelectorAll('#zxPalette [role=option]').length >= 2", timeout=4000)
        pg.wait_for_timeout(400)
        if pg.evaluate("window.__xss") is not None:
            fail("palette", "XSS: markup in a host name was executed")
        if pg.locator("#zxPalette img").count():
            fail("palette", "XSS: markup in a host name was rendered as an element")
        if "<img" not in pg.inner_text("#zxPalette"):
            fail("palette", "the hostile host name should be shown literally as text")
        pg.keyboard.press("Escape")
        api("/api/proxy/del", {"ep": evil})
    else:
        print("  note: the server refused the hostile host name, XSS check limited to static review:", evil_res.get("error"))
    # palette on a phone and in the dark theme
    pg.set_viewport_size({"width": 390, "height": 700})
    pg.keyboard.press("Control+k")
    pg.keyboard.type("waf")
    pg.wait_for_timeout(300)
    check_horizontal(pg, "palette mobile")
    pg.screenshot(path=out("palette-mobile.png"))
    pg.keyboard.press("Escape")
    pg.set_viewport_size({"width": 1366, "height": 900})
    if not pg.evaluate("document.body.classList.contains('darkTheme')"):
        pg.evaluate("toggleTheme()")
    pg.keyboard.press("Control+k")
    pg.keyboard.type("ssl")
    pg.wait_for_timeout(300)
    pg.screenshot(path=out("palette-dark.png"))
    pg.keyboard.press("Escape")
    pg.evaluate("toggleTheme()")
    api("/api/proxy/del", {"ep": host})

    # ---- the settings index: every anchor resolves ----
    entries = pg.evaluate("ZxPalette.settings.map(s => ({label: s.label, page: s.page, pre: s.pre || '', at: s.at || '', text: s.text || ''}))")
    if len(entries) < 40:
        fail("palette", f"settings index has only {len(entries)} entries (need at least 40)")
    for e in entries:
        current["page"] = f"settings-index/{e['label']}"
        pg.evaluate("t => openTabById(t)", e["page"])
        settle(pg, 350)
        if e["pre"]:
            pg.evaluate("([p, sel]) => { const el = document.querySelector('#' + p + ' ' + sel); if (el) el.click(); }", [e["page"], e["pre"]])
            pg.wait_for_timeout(450)
        found = pg.evaluate("""([p, at, text]) => { const root = document.getElementById(p);
            if (at && root.querySelector(at)) return true;
            if (text) return [...root.querySelectorAll('h1,h2,h3,h4,label,.title,button,b')].some(n => n.textContent.includes(text));
            return false }""", [e["page"], e["at"], e["text"]])
        if not found:
            fail("palette", f"settings index entry {e['label']!r}: anchor {e['at'] or e['text']!r} not found on #{e['page']}")

    # ---- UI kit page (served only with -dev; this test server runs with -dev) ----
    current["page"] = "kit"
    kp = ctx.new_page()
    kp.on("pageerror", lambda e: fail("pageerror", str(e)))
    kp.on("console", lambda m: m.type == "error" and fail("console.error", m.text + " " + m.location.get("url", "")))
    kp.on("response", lambda r: r.status >= 400 and fail("http", f"{r.status} {r.url}"))
    kp.goto(args.url + "/ui/kit.html", wait_until="networkidle")
    kp.wait_for_function("window.__kitReady === true", timeout=5000)
    if kp.locator(".kit-pane").count() < 28:
        fail("kit", f"kit page shows only {kp.locator('.kit-pane').count()} panes")
    if kp.locator(".kit-fail").count():
        fail("kit", "contrast table of the kit has failing pairs")
    dups = kp.evaluate("(() => { const a = [...document.querySelectorAll('[id]')].map(e => e.id); return a.filter((x, i) => a.indexOf(x) !== i) })()")
    if dups:
        fail("kit", f"duplicate ids on the kit page: {dups[:5]}")
    kp.screenshot(path=out("kit-light.png"), full_page=True)
    kp.evaluate("setDarkTheme(true)")
    kp.wait_for_timeout(300)
    kp.screenshot(path=out("kit-dark.png"), full_page=True)
    kp.set_viewport_size({"width": 390, "height": 800})
    kp.wait_for_timeout(300)
    check_horizontal(kp, "kit 390px")
    kp.screenshot(path=out("kit-mobile.png"), full_page=True)
    kp.evaluate("setDarkTheme(false)")
    kp.close()
    if pg.locator("#mainmenu a.item[href='ui/kit.html']").count() != 1 or not pg.evaluate("[...document.querySelectorAll('#mainmenu a.item[href=\"ui/kit.html\"]')].every(a => a.style.display !== 'none')"):
        fail("kit", "the UI kit menu entry is not visible on a -dev server")

    # ---- Listeners: one Save bar instead of Apply buttons ----
    current["page"] = "listeners-savebar"
    pg.evaluate("openTabById('globalsettings')")
    settle(pg, 1200)
    if pg.locator("#globalsettings button:has-text('Apply')").count():
        fail("listeners", "per-field Apply buttons are still on the Listeners page")
    for gone in ("#uiLanguageSetting", ".quickStartShowAgain", "#defaultErrorPagesBtn"):
        if pg.locator("#globalsettings " + gone).count():
            fail("listeners", f"{gone} must live on the Settings page only")
    if pg.evaluate("document.querySelector('#globalsettings .zx-savebar').hidden") is not True:
        fail("listeners", "the save bar must be hidden while nothing changed")
    if not pg.is_visible("#readHeaderTimeoutInput"):
        pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=timeouts]")   # the timeouts are in the "Timeouts" section
        pg.wait_for_timeout(500)
    old = pg.evaluate("$.get('/api/proxy/timeouts')")
    pg.fill("#readHeaderTimeoutInput", str(int(old["readHeaderTimeout"]) + 7))
    pg.fill("#idleTimeoutInput", str(int(old["idleTimeout"]) + 3))
    pg.wait_for_timeout(300)
    bar_txt = pg.inner_text("#globalsettings .zx-savebar")
    if "2 changes not saved" not in bar_txt or "read header timeout" not in bar_txt.lower():
        fail("listeners", f"save bar should count and name the two changed fields: {bar_txt!r}")
    pg.screenshot(path=out("listeners-savebar-light.png"))
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').classList.contains('is-success')", timeout=8000)
    new = pg.evaluate("$.get('/api/proxy/timeouts')")
    if int(new["readHeaderTimeout"]) != int(old["readHeaderTimeout"]) + 7 or int(new["idleTimeout"]) != int(old["idleTimeout"]) + 3:
        fail("listeners", f"the save bar did not apply the timeouts: {old} -> {new}")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').hidden", timeout=6000)
    # the switches are staged too: turning one changes nothing on the server until Save; Discard puts it back
    current["page"] = "listeners-staged-switches"
    pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=dev]")
    pg.wait_for_selector("#developmentMode", state="visible", timeout=6000)
    dev0 = pg.evaluate("$.get('/api/proxy/developmentMode')")
    pg.locator("#developmentMode").click()
    pg.wait_for_timeout(500)
    if pg.evaluate("document.querySelector('#globalsettings .zx-savebar').hidden") is not False:
        fail("listeners", "turning a switch must open the save bar")
    if pg.evaluate("$.get('/api/proxy/developmentMode')") != dev0:
        fail("listeners", "a staged switch was applied before Save")
    if "change not saved" not in pg.inner_text("#globalsettings .zx-savebar"):
        fail("listeners", "the save bar must count the staged switch")
    pg.click("#globalsettings [data-zx-discard]")
    pg.wait_for_timeout(500)
    if pg.evaluate("document.querySelector('#developmentMode input').checked") != dev0 or pg.evaluate("$.get('/api/proxy/developmentMode')") != dev0:
        fail("listeners", "Discard must put the switch back and leave the server alone")
    pg.locator("#developmentMode").click()
    pg.wait_for_timeout(300)
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').classList.contains('is-success')", timeout=8000)
    if pg.evaluate("$.get('/api/proxy/developmentMode')") == dev0:
        fail("listeners", "Save must apply the staged switch")
    pg.locator("#developmentMode").click()
    pg.wait_for_timeout(300)
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').hidden", timeout=8000)
    if pg.evaluate("$.get('/api/proxy/developmentMode')") != dev0:
        fail("listeners", "the second Save must put the development switch back")
    # Fleet shows the role of this Dunree explicitly (hub / node / standalone)
    current["page"] = "fleet-role"
    pg.evaluate("openTabById('fleet')")
    settle(pg, 1500)
    role_txt = pg.inner_text("#flAgg")
    if "Role" not in role_txt or not any(w in role_txt for w in ("Standalone", "Hub (leader)", "Node (follower)")):
        fail("fleet", f"Fleet must show the role of this Dunree: {role_txt!r}")
    pg.evaluate("openTabById('globalsettings')")
    settle(pg, 800)
    current["page"] = "listeners-savebar"
    # programmatic changes (page code filling the form) must not make it dirty; a failing save keeps the bar and the values
    pg.evaluate("$('#readHeaderTimeoutInput').val('55').trigger('input').trigger('change')")
    pg.wait_for_timeout(300)
    if pg.evaluate("document.querySelector('#globalsettings .zx-savebar').hidden") is not True:
        fail("listeners", "a programmatic change marked the form dirty")
    pg.evaluate("$('#readHeaderTimeoutInput').val(" + str(int(new["readHeaderTimeout"])) + ")")
    pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=ports]")   # one view of the page at a time
    pg.fill("#incomingPort", "99999")
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').classList.contains('is-error')", timeout=5000)
    if "Invalid incoming port value" not in pg.inner_text("#globalsettings .zx-savebar"):
        fail("listeners", "the save bar should show the validation message of the port")
    pg.screenshot(path=out("listeners-savebar-error.png"))
    # leaving the page asks first; Discard puts the old value back
    pg.evaluate("openTabById('status')")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    pg.click(".zx-dialog [data-zx-cancel]")
    if not pg.is_visible("#globalsettings"):
        fail("listeners", "'Stay on this page' must keep the Listeners page open")
    pg.click("#globalsettings [data-zx-discard]")
    pg.wait_for_timeout(300)
    if pg.evaluate("document.querySelector('#globalsettings .zx-savebar').hidden") is not True or pg.input_value("#incomingPort") == "99999":
        fail("listeners", "Discard did not restore the saved values")
    # put the timeouts back through the bar
    pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=timeouts]")   # one view of the page at a time
    pg.fill("#readHeaderTimeoutInput", str(old["readHeaderTimeout"]))
    pg.fill("#idleTimeoutInput", str(old["idleTimeout"]))
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').classList.contains('is-success')", timeout=8000)
    back = pg.evaluate("$.get('/api/proxy/timeouts')")
    if int(back["readHeaderTimeout"]) != int(old["readHeaderTimeout"]):
        fail("listeners", f"restoring the timeouts failed: {back}")

    # ---- Settings: language and default error pages live here ----
    current["page"] = "settings-savebar"
    pg.evaluate("openTabById('settings')")
    settle(pg, 700)
    pg.screenshot(path=out("settings-light.png"))
    pg.focus("#uiLanguageSetting")
    pg.keyboard.type("Deutsch")   # a real (trusted) change event; select_option would fire a synthetic one, which the dirty tracker ignores by design
    pg.wait_for_timeout(250)
    if pg.evaluate("document.querySelector('#settings .zx-savebar').hidden") is not False:
        fail("settings", "choosing a language should show the save bar")
    if pg.evaluate("i18n.lang") != "en":
        fail("settings", "the language must only change when the bar is saved")
    pg.click("#settings [data-zx-save]")
    pg.wait_for_function("i18n.lang === 'de'", timeout=6000)
    pg.wait_for_timeout(600)
    if "DE" not in pg.inner_text("#zxLangBtn").upper():
        fail("settings", "the language button in the top bar did not follow")
    saved = pg.evaluate("fetch('/api/i18n/language').then(r => r.json())")
    if saved.get("language") != "de":
        fail("settings", f"language not stored on the server: {saved}")
    pg.evaluate("i18n.setLanguage('en')")
    pg.wait_for_function("i18n.lang === 'en'", timeout=5000)
    pg.evaluate("$.cjax({url: '/api/i18n/language', method: 'POST', data: {language: ''}})")
    pg.evaluate("localStorage.removeItem('dunree.lang')")
    pg.wait_for_timeout(300)
    pg.click("#defaultErrorPagesBtn")
    pg.wait_for_timeout(900)
    if not pg.is_visible(".sideWrapper"):
        fail("settings", "'Default error pages' did not open the side panel")
    pg.evaluate("hideSideWrapper(true)")
    pg.wait_for_timeout(500)


def i18n_checks(pg, ctx):
    """Runtime translation layer: English is a no-op, zh-CN switch is fast, stable (no mutation feedback loop) and complete enough."""
    current["page"] = "i18n"
    pg.set_viewport_size({"width": 1366, "height": 800})
    api = lambda path, data: pg.evaluate("""([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d,
        success: r => res(r), error: e => res({error: 'http ' + e.status})}))""", [path, data])
    hosts = [f"i18n{i:02d}.smoke.invalid" for i in range(36)]
    try:
        pg.evaluate("localStorage.removeItem('dunree.lang')")
        pg.goto(args.url + "/", wait_until="networkidle")
        pg.wait_for_selector("#mainmenu .item", state="attached")
        for h in hosts:
            api("/api/proxy/add", {"type": "host", "rootname": h, "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
        pg.evaluate("openTabById('httprp')")
        pg.evaluate("listProxyEndpoints()")
        settle(pg, 1200)
        st = pg.evaluate("i18n.stats()")
        if st["lang"] != "en" or st["observing"]:
            fail("i18n", f"English mode must not observe the DOM: {st}")
        if pg.locator("#httpProxyList tr").count() < 36:
            fail("i18n", "expected 36 rules in the table for the performance check")
        en_nav = pg.inner_text("#mainmenu a.item[tag=status]").strip()
        en_title = pg.inner_text("#httprp h2, #httprp h1").strip() if pg.locator("#httprp h2, #httprp h1").count() else ""

        # switch through the picker in the top bar
        t0 = pg.evaluate("performance.now()")
        # the choice is stored by a POST nobody on the page waits for: wait for its answer here, then read the setting back below
        with pg.expect_response(lambda r: r.url.endswith("/api/i18n/language") and r.request.method == "POST", timeout=20000) as posted:
            pick_language(pg, "zh-CN")
            pg.wait_for_function("i18n.lang === 'zh-CN' && i18n.stats().observing", timeout=5000)
        if posted.value.status != 200 or posted.value.json().get("language") != "zh-CN":
            fail("i18n", f"saving the language choice was refused: {posted.value.status} {posted.value.text()[:200]}")
        total = pg.evaluate("performance.now()") - t0
        st = pg.evaluate("i18n.stats()")
        print(f"i18n: switch to zh-CN: apply {st['lastApplyMs']:.0f} ms main thread (wall {total:.0f} ms incl. dictionary load), "
              f"{st['strings']} strings, {st['patterns']} patterns")
        if st["lastApplyMs"] > 300:
            fail("i18n", f"switching language took {st['lastApplyMs']:.0f} ms of main thread (> 300 ms) on the HTTP Proxy page with 36 rules")
        settle(pg, 800)
        nav = pg.inner_text("#mainmenu a.item[tag=status]").strip()
        if nav == en_nav or "状态" not in nav:
            fail("i18n", f"nav item not translated: {en_nav!r} -> {nav!r}")
        if pg.evaluate("document.documentElement.lang") != "zh-CN":
            fail("i18n", "<html lang> not updated")
        if "代理" not in pg.inner_text("#httprp"):
            fail("i18n", "HTTP Proxy page text did not change")
        if pg.evaluate("document.title").startswith("Control Panel"):
            fail("i18n", "document title not translated")
        saved = pg.evaluate("fetch('/api/i18n/language').then(r => r.json())")
        if saved.get("language") != "zh-CN":
            fail("i18n", f"language choice was not saved on the server: {saved}")
        if pg.evaluate("localStorage.getItem('dunree.lang')") != "zh-CN":
            fail("i18n", "language choice not stored in localStorage")
        pg.screenshot(path=os.path.join(args.out, "i18n-zh-CN-httprp.png"))

        # no feedback loop: after settling, the DOM must be quiet (only count text/attribute churn caused by us)
        pg.evaluate("""() => { window.__mut = 0; window.__mo = new MutationObserver(r => { window.__mut += r.filter(x => {
            const el = x.target.nodeType === 1 ? x.target : x.target.parentElement;
            if (!el || el.offsetParent === null) return false;   // hidden tabs rotate their own widgets (app store carousel)
            return x.type === 'characterData' || (x.type === 'attributes' && ['placeholder','title','aria-label','alt','value','label'].includes(x.attributeName))
            || (x.type === 'childList' && [...x.addedNodes].some(n => n.nodeType === 3)); }).length; });
            window.__mo.observe(document.documentElement, {subtree: true, childList: true, characterData: true, attributes: true}); }""")
        pg.wait_for_timeout(2500)
        n = pg.evaluate("window.__mut")
        pg.evaluate("window.__mo.disconnect()")
        if n > 0:
            fail("i18n", f"{n} text/attribute mutations after settling (feedback loop?)")
        for _ in range(12):
            if pg.evaluate("i18n.stats().queued") == 0:
                break
            pg.wait_for_timeout(500)
        if pg.evaluate("i18n.stats().queued") != 0:
            fail("i18n", "translation queue never drained")

        # lazily loaded component + snippet iframe pick the language up
        for tab in ("seccenter", "waf", "cert", "globalsettings", "settings"):
            pg.evaluate("t => openTabById(t)", tab)
            settle(pg, 900)
        pg.evaluate("openTabById('settings')")
        settle(pg, 900)
        if "界面语言" not in pg.inner_text("#settings"):
            fail("i18n", "Settings page not translated (language label)")
        pg.screenshot(path=os.path.join(args.out, "i18n-zh-CN-settings.png"))
        pg.evaluate("openTabById('seccenter')")
        settle(pg, 900)
        pg.screenshot(path=os.path.join(args.out, "i18n-zh-CN-seccenter.png"))

        # back to English: originals restored, observer gone
        pick_language(pg, "en")
        pg.wait_for_function("i18n.lang === 'en' && !i18n.stats().observing", timeout=5000)
        pg.evaluate("openTabById('httprp')")
        settle(pg, 700)
        if pg.inner_text("#mainmenu a.item[tag=status]").strip() != en_nav:
            fail("i18n", "English text not restored after switching back")
        # German layout check
        pick_language(pg, "de")
        pg.wait_for_function("i18n.lang === 'de'", timeout=5000)
        settle(pg, 900)
        pg.screenshot(path=os.path.join(args.out, "i18n-de-httprp.png"))
        check_horizontal(pg, "desktop")
        pg.evaluate("openTabById('seccenter')")
        settle(pg, 900)
        pg.screenshot(path=os.path.join(args.out, "i18n-de-seccenter.png"))
        # snippet standalone page in zh-CN picks the stored language and shares the engine
        pg.evaluate("i18n.setLanguage('zh-CN')")
        sp = ctx.new_page()
        sp.on("pageerror", lambda e: fail("pageerror", str(e)))
        sp.on("console", lambda m: m.type == "error" and fail("console.error", m.text + " " + m.location.get("url", "")))
        sp.goto(args.url + "/snippet/notifications.html", wait_until="networkidle")
        sp.wait_for_timeout(1200)
        if sp.evaluate("document.documentElement.lang") != "zh-CN" or not sp.evaluate("/[\\u4e00-\\u9fff]/.test(document.body.innerText)"):
            fail("i18n", "snippet page did not follow the stored language")
        sp.close()
    except Exception as ex:
        fail("i18n", f"i18n flow failed: {' '.join(str(ex).split()[:40])}")
        pg.screenshot(path=os.path.join(args.out, "i18n-failure.png"))
    finally:
        try:
            pg.evaluate("i18n.setLanguage('en')")
            api("/api/i18n/language", {"language": ""})
            for h in hosts:
                api("/api/proxy/del", {"ep": h})
            pg.evaluate("localStorage.removeItem('dunree.lang')")
        except Exception:
            pass


def blocked_view(pg):
    """Statistics > Blocked: honest empty state on a fresh instance, then (with mocked API data, the real data path is
    covered by the Go tests and tools/e2e blocked_request_log) reason chips, filters, IP click, links and the Status KPI."""
    import json as _json
    current["page"] = "stats-blocked"
    pg.set_viewport_size({"width": 1366, "height": 900})
    pg.evaluate("openTabById('stats')")
    settle(pg)
    pg.evaluate("statsOpenBlocked({})")
    settle(pg, 900)
    if "Nothing has been blocked yet" not in pg.inner_text("#sbEmpty"):
        fail("blocked", "empty state missing on a fresh instance: " + pg.inner_text("#sbEmpty")[:80])
    pg.screenshot(path=os.path.join(args.out, "blocked-empty.png"))
    info = [{"key": k, "label": l, "why": "why " + k, "tab": t, "where": w, "sec": sec} for k, l, t, w, sec in (
        ("waf", "WAF", "waf", "WAF events", ""), ("ratelimit", "Rate limit", "httprp", "HTTP Proxy", ""),
        ("bot", "Bot rule", "seccenter", "Security Center, Bot rules", "bots"), ("blacklist", "Blacklist", "access", "Access Rules", ""))]
    items = [{"seq": i, "t": 1700000000 + i, "ip": "198.51.100.%d" % (i % 3 + 1), "host": "a.test", "method": "GET", "path": "/p%d" % i,
              "status": 403, "reason": ["waf", "ratelimit", "bot"][i % 3], "detail": "d%d" % i} for i in range(1, 7)]
    seen = []

    def handler(route):
        url = route.request.url
        seen.append(url)
        reason = re.search(r"reason=([a-z-]+)", url)
        ip = re.search(r"ip=([0-9.]+)", url)
        its = [x for x in items if (not reason or x["reason"] == reason.group(1)) and (not ip or x["ip"] == ip.group(1))]
        summ = {"total": len(its), "reasons": [{"key": "waf", "n": 2}, {"key": "ratelimit", "n": 2}, {"key": "bot", "n": 2}], "topIPs": [{"key": "198.51.100.1", "n": 2}],
                "topHosts": [{"key": "a.test", "n": 6}], "topPaths": [{"key": "/p1", "n": 1}], "hourly": [{"hour": 1700000000 + 3600 * i, "n": i % 4} for i in range(24)],
                "oldest": 1700000001, "newest": 1700000006, "capacity": 2000, "kept": 6, "recorded": 6, "enabled": True, "truncated": False, "excludeBlocked": False,
                "sinceStart": {}, "reasonInfo": info}
        body = {"Summary": summ, "List": {"total": len(its), "items": its[::-1], "next": 0}}
        route.fulfill(status=200, content_type="application/json", body=_json.dumps(body))
    pg.route("**/api/blocked/overview*", handler)
    pg.click("#sbReload")
    settle(pg, 700)
    try:  # the mocked answer can arrive after the settle on a loaded machine (the count printed was already 6)
        pg.wait_for_function("document.querySelectorAll('#sbBody tr').length === 6", timeout=8000)
    except Exception:
        pass
    if pg.locator("#sbBody tr").count() != 6:
        fail("blocked", "expected 6 rows, got %d" % pg.locator("#sbBody tr").count())
    if pg.locator("#sbReasons .chip").count() != 3:
        fail("blocked", "reason breakdown missing")
    pg.click("#sbReasons .chip[data-reason=waf]")
    settle(pg, 500)
    if not any("reason=waf" in u for u in seen) or pg.locator("#sbBody tr").count() != 2:
        fail("blocked", "clicking a reason did not filter (rows %d)" % pg.locator("#sbBody tr").count())
    pg.click("#sbReasons .chip[data-reason=waf]")  # toggles off
    pg.click("#sbBody tr >> nth=0 >> .mono")
    settle(pg, 500)
    if not any("ip=198.51.100" in u for u in seen) or not pg.is_visible("#sbIpTag"):
        fail("blocked", "clicking an IP did not filter")
    pg.click("#sbIpClear")
    settle(pg, 400)
    pg.screenshot(path=os.path.join(args.out, "blocked-filled.png"), full_page=True)
    pg.click("#sbReasons [data-rule=waf]")
    settle(pg, 400)
    if not pg.is_visible("#waf"):
        fail("blocked", "the reason link did not open the WAF page")
    pg.evaluate("statsOpenBlocked({reason: 'bot'})")
    settle(pg, 500)
    try:  # the list is fetched again; a busy machine needs more than the fixed wait
        pg.wait_for_function("() => document.querySelectorAll('#sbBody tr').length === 2", timeout=8000)
    except Exception:
        pass
    if pg.locator("#sbBody tr").count() != 2:
        fail("blocked", "statsOpenBlocked with a reason did not filter")
    # Status page: the KPI card and the legend open the view
    for sel in ("#kpiBlocked", "#legendBlocked"):
        pg.evaluate("openTabById('status')")
        settle(pg, 900)
        pg.click(sel)
        settle(pg, 500)
        if not (pg.is_visible("#stats") and pg.is_visible("#sBlocked")):
            fail("blocked", sel + " on the Status page did not open the Blocked view")
    pg.unroute("**/api/blocked/overview*")
    # phone width: no horizontal overflow, rows are cards
    pg.set_viewport_size({"width": 400, "height": 850})
    pg.evaluate("statsOpenBlocked({})")
    settle(pg, 700)
    check_horizontal(pg, "blocked phone")
    pg.set_viewport_size({"width": 1366, "height": 900})
    pg.evaluate("openTabById('stats')")
    pg.evaluate("document.querySelector('#stats [data-stab=overview]').click()")
    settle(pg, 700)
    pg.screenshot(path=os.path.join(args.out, "stats-overview.png"), full_page=True)
def waf_graduated_ui(pg):
    """WAF > Policy > Graduated response (log / challenge / block): band visual, validation, save, provider warning;
    profile editor fields; Events filter. Light, dark and 390px screenshots."""
    def shot(name):
        pg.screenshot(path=os.path.join(args.out, name), full_page=True)

    def theme(want_dark):
        if pg.evaluate("document.body.classList.contains('darkTheme')") != want_dark:
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)

    def api(path, data=None):
        return pg.evaluate("""([p, d]) => new Promise(res => (d ? $.cjax({url: p, method: 'POST', data: d, success: r => res(r), error: e => res({error: 'http ' + e.status})})
            : $.getJSON(p, r => res(r)).fail(e => res({error: 'http ' + e.status}))))""", [path, data])

    theme(False)
    pg.set_viewport_size({"width": 1366, "height": 900})
    orig = api("/api/waf/policy")
    try:
        pg.dispatch_event("#wafTabs .item[data-tab=waf-policy]", "click")
        settle(pg, 600)
        for sel in ("#wafpChallenge", "#wafpChallengeTTL", "#wafpBands"):
            if not pg.is_visible(sel):
                fail("waf-bands", f"{sel} is not visible on the policy tab")
        if pg.locator("#wafpBands .wafBand").count() != 2:
            fail("waf-bands", "with the challenge band off the bar must show log and block only")
        pg.fill("#wafpChallenge", "3")
        pg.wait_for_timeout(200)
        labels = pg.inner_text("#wafpBands")
        if pg.locator("#wafpBands .wafBand").count() != 3 or "Challenge" not in labels or "3 - 4" not in labels:
            fail("waf-bands", f"band bar does not show log | challenge | block for 3/5: {labels!r}")
        # invalid: not below the block threshold
        pg.fill("#wafpChallenge", "5")
        pg.wait_for_timeout(200)
        if "must be lower" not in pg.inner_text("#wafpBandWarn"):
            fail("waf-bands", "challenge >= block shows no warning")
        pg.click("#wafpSave")
        pg.wait_for_timeout(1200)
        if (api("/api/waf/policy") or {}).get("ChallengeThreshold", 0) != 0:
            fail("waf-bands", "an invalid challenge threshold was saved")
        # valid save; then the policy is enabled in block mode so the root rule shows the missing-provider warning
        pg.fill("#wafpChallenge", "3")
        pg.fill("#wafpChallengeTTL", "45")
        with pg.expect_response(lambda r: "/api/waf/policy" in r.url and r.request.method == "POST", timeout=30000):   # the save itself, not a fixed pause
            pg.click("#wafpSave")
        pg.wait_for_timeout(1500)
        pol = api("/api/waf/policy") or {}
        if pol.get("ChallengeThreshold") != 3 or pol.get("ChallengeTTLMinutes") != 45:
            fail("waf-bands", f"challenge settings were not saved: {pol.get('ChallengeThreshold')}/{pol.get('ChallengeTTLMinutes')}")
        r = api("/api/waf/policy", {"policy": json.dumps(dict(pol, Enabled=True, DefaultMode="block"))})
        if isinstance(r, dict) and r.get("error"):
            fail("waf-bands", f"could not enable the policy: {r['error']}")
        pg.dispatch_event("#wafTabs .item[data-tab=waf-coverage]", "click")
        settle(pg, 900)
        pg.dispatch_event("#wafTabs .item[data-tab=waf-policy]", "click")
        settle(pg, 600)
        if not pg.is_visible("#wafpBandWarn") or "CAPTCHA provider" not in pg.inner_text("#wafpBandWarn"):
            fail("waf-bands", "no provider warning although a Block rule has no CAPTCHA provider")
        pg.dispatch_event("#wafTabs .item[data-tab=waf-overview]", "click")
        settle(pg, 900)
        if "CAPTCHA provider" not in pg.inner_text("#wafNeeds"):
            fail("waf-bands", "the overview does not flag the challenge band without a provider")
        pg.dispatch_event("#wafTabs .item[data-tab=waf-policy]", "click")
        settle(pg, 500)
        pg.locator("#wafpBandBox").scroll_into_view_if_needed()
        shot("waf-bands-light.png")
        theme(True)
        pg.locator("#wafpBandBox").scroll_into_view_if_needed()
        shot("waf-bands-dark.png")
        pg.set_viewport_size({"width": 390, "height": 800})
        settle(pg, 400)
        pg.locator("#wafpBandBox").scroll_into_view_if_needed()
        shot("waf-bands-390-dark.png")
        if pg.evaluate("document.documentElement.scrollWidth > innerWidth + 2"):
            fail("waf-bands", "the policy tab scrolls horizontally at 390px")
        theme(False)
        settle(pg, 300)
        shot("waf-bands-390-light.png")
        pg.set_viewport_size({"width": 1366, "height": 900})

        # profile editor fields
        pg.dispatch_event("#wafTabs .item[data-tab=waf-profiles]", "click")
        settle(pg, 500)
        pg.click("#wafPrNew")
        pg.wait_for_timeout(300)
        if not pg.is_visible("#wafprChallenge") or not pg.is_visible("#wafprChallengeTTL"):
            fail("waf-bands", "profile editor has no challenge fields")
        shot("waf-bands-profile.png")
        pg.click("#wafprClose")
        # events filter
        pg.dispatch_event("#wafTabs .item[data-tab=waf-events]", "click")
        settle(pg, 500)
        opts = pg.evaluate("[...document.querySelectorAll('#wafevAction option')].map(o => o.value)")
        if "challenged" not in opts or "challenge_passed" not in opts:
            fail("waf-bands", f"events filter lacks the challenge results: {opts}")
    finally:
        theme(False)
        pg.set_viewport_size({"width": 1366, "height": 900})
        if isinstance(orig, dict) and "error" not in orig:
            api("/api/waf/policy", {"policy": json.dumps(orig)})


def waf_tuning_ui(pg):
    """WAF > Tuning tab (suggestion cards, confirmation dialog, ignore), the Events drawer button for one variable and
    the variable exclusions in the Exclusions list. The suggestions and events are served from fixtures (a fresh instance has
    no traffic); the exclusion list round trip uses the real API."""
    import json as _json
    out = lambda n: os.path.join(args.out, n)
    posted = []

    def theme(want_dark):
        if pg.evaluate("document.body.classList.contains('darkTheme')") != want_dark:
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)

    now = "2026-01-05T10:00:00Z"

    def item(rule, msg, sev, ep, var, coll, sug, risk, note, attack=False, count=7, clients=3, data="", path="/", paths=None):
        return {"key": f"{ep}|{rule}|{var}", "rule_id": rule, "message": msg, "severity": sev, "category": "x", "endpoint": ep, "variable": var,
                "collection": coll, "count": count, "clients": clients, "would_block": count - 1, "first_seen": now, "last_seen": now,
                "paths": paths or [path], "path_count": len(paths or [path]), "payload_shapes": 1,
                "sample": {"time": now, "txid": "abc", "path": path, "variable": var, "data": data},
                "suggestion": sug, "risk": risk, "risk_note": note, "looksLikeAttack": attack}

    longpath = "/api/very/long/path/that/keeps/going/and/going/to/test/wrapping/on/narrow/screens/editor"
    items = [
        item(942290, "Finds basic MongoDB SQL injection attempt", "critical", "app.smoke.example.com", "REQUEST_COOKIES:ph_*_posthog", "REQUEST_COOKIES",
             {"kind": "variable", "rule_ids": ["942290"], "target": "REQUEST_COOKIES:/^ph_.+_posthog$/", "summary": "Rule 942290 stops inspecting REQUEST_COOKIES:/^ph_.+_posthog$/ on every path"},
             "low", "only this variable is excluded; the rule still inspects everything else", data='{"distinct_id":"anonymous_x.example.com","$sesid":[null,null,null]',
             paths=["/", "/blog", "/shop"], count=48, clients=9),
        item(942100, "SQL Injection Attack Detected via libinjection", "critical", "api.smoke.example.com", "ARGS:json.items.*.description", "ARGS",
             {"kind": "variable", "rule_ids": ["942100"], "target": "ARGS:/^json\\.items\\.\\d+\\.description$/", "path": longpath, "exact": True,
              "summary": "Rule 942100 stops inspecting ARGS:/^json\\.items\\.\\d+\\.description$/ on " + longpath},
             "low", "only this variable is excluded; the rule still inspects everything else", data="Tom & Jerry's: select a 'name' from -- the menu", path=longpath, count=3, clients=1),
        item(920420, "Request content type is not allowed by policy", "critical", "app.smoke.example.com", "REQUEST_HEADERS:content-type", "REQUEST_HEADERS",
             {"kind": "variable", "rule_ids": ["920420"], "target": "REQUEST_HEADERS:content-type", "summary": "Rule 920420 stops inspecting REQUEST_HEADERS:content-type on every path"},
             "medium", "only 2 hit(s): make sure it was your own traffic", data="application/x-weird", count=2, clients=2),
        item(932100, "Remote Command Execution: Unix Command Injection", "critical", "app.smoke.example.com", "ARGS:cmd", "ARGS",
             {"kind": "variable", "rule_ids": ["932100"], "target": "ARGS:cmd", "path": "/run", "exact": True, "summary": "Rule 932100 stops inspecting ARGS:cmd on /run"},
             "high", "Probably a real attack. rule family: remote command execution (rarely a false positive)", attack=True, data="; cat /etc/passwd", path="/run", count=12, clients=5),
    ]
    rep = {"hours": 24, "events_scanned": 72, "items": items}

    def tuning_route(route):
        route.fulfill(status=200, content_type="application/json", body=_json.dumps(rep))

    def apply_route(route):
        posted.append(route.request.post_data or "")
        route.fulfill(status=200, content_type="application/json", body='"OK"')

    ev = {"time": now, "txid": "tx1", "endpoint": "app.smoke.example.com", "client_ip": "198.51.100.5", "method": "GET", "host": "app.smoke.example.com", "path": "/blog",
          "uri": "/blog", "action": "detected", "would_block": True, "mode": "detection_only", "source": "global",
          "rules": [{"id": 942290, "msg": "Finds basic MongoDB SQL injection attempt", "severity": "critical", "data": "{\"distinct_id\":\"x\"",
                     "variable": "REQUEST_COOKIES:ph_phc_abc_posthog", "var_norm": "REQUEST_COOKIES:ph_phc_abc_posthog"},
                    {"id": 949110, "msg": "Inbound Anomaly Score Exceeded", "severity": "critical"}]}

    re_tuning, re_apply, re_events = re.compile(r"/api/waf/tuning\?"), re.compile(r"/api/waf/tuning/apply"), re.compile(r"/api/waf/events")
    pg.route(re_tuning, tuning_route)
    pg.route(re_apply, apply_route)
    pg.route(re_events, lambda route: route.fulfill(status=200, content_type="application/json", body=_json.dumps([ev])))
    try:
        theme(False)
        pg.set_viewport_size({"width": 1366, "height": 900})
        pg.evaluate("openTabById('waf')")
        settle(pg, 900)
        pg.dispatch_event("#wafTabs .item[data-tab=waf-tuning]", "click")
        pg.wait_for_selector("#wafTuneList .wafTuneCard", timeout=8000)
        if pg.locator("#wafTuneList .wafTuneCard").count() != 4:
            fail("waf-tuning", "expected 4 suggestion cards")
        # design v2: a card is compact (rule, site, how often, an example, the buttons) and says in plain words what was flagged
        # ("the cookie ph_*_posthog"); the reasoning opens in place with Details, the raw variable name is under Technical details
        compact = pg.inner_text("#wafTuneList")
        if "Why it matters" in compact:
            fail("waf-tuning", "the reasoning of a card should be closed until Details is pressed")
        pg.evaluate("document.querySelectorAll('#wafTuneList .wafSug__toggle').forEach(b => b.click())")
        txt = pg.inner_text("#wafTuneList")
        for want in ("942290", "the cookie", "ph_*_posthog", "What it saw", "Why it matters", "If you apply it", "Probably an attack", "Low risk", "Check first", "Apply to this proxy rule", "Apply to all proxy rules", "Dismiss", "Keep the rule"):
            if want not in txt:
                fail("waf-tuning", f"card text misses {want!r}")
        if "REQUEST_COOKIES:ph_*_posthog" not in pg.evaluate("document.querySelector('#wafTuneList .wafTuneCard .wafSug__tech').textContent"):
            fail("waf-tuning", "the raw variable name is missing from the technical details")
        pg.screenshot(path=out("waf-tuning-light.png"), full_page=True)

        # confirmation dialog shows exactly what is excluded
        pg.click("#wafTuneList .wafTuneCard:nth-child(1) .wafTuneApply[data-scope=global]")
        pg.wait_for_selector("#wafTuneDlg .wafTuneEffect", timeout=4000)
        # the dialog speaks the card's plain words ("the cookie ph_*_posthog"); the rule engine's own name is in its Technical details
        dlg = pg.text_content("#wafTuneDlg")
        if "REQUEST_COOKIES" in pg.inner_text("#wafTuneDlg"):
            fail("waf-tuning", "the confirmation shows the raw variable name outside Technical details")
        for want in ("942290", "the cookie", "REQUEST_COOKIES:/^ph_.+_posthog$/", "every proxy rule", "every path", "no longer inspect this request part"):
            if want not in dlg:
                fail("waf-tuning", f"confirmation misses {want!r}: {dlg[:200]!r}")
        pg.screenshot(path=out("waf-tuning-confirm-light.png"))
        theme(True)
        pg.screenshot(path=out("waf-tuning-confirm-dark.png"))
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.wait_for_timeout(300)
        box = pg.evaluate("(() => { const r = document.querySelector('#wafTuneDlg').getBoundingClientRect(); return {l: r.left, r: r.right, w: innerWidth}; })()")
        if box["l"] < -1 or box["r"] > box["w"] + 1:
            fail("layout", f"tuning dialog does not fit a 390px screen: {box}")
        pg.screenshot(path=out("waf-tuning-confirm-390-dark.png"))
        theme(False)
        pg.set_viewport_size({"width": 1366, "height": 900})
        pg.click("#wafTuneCancel")
        if posted:
            fail("waf-tuning", "cancel must not apply anything")
        pg.click("#wafTuneList .wafTuneCard:nth-child(1) .wafTuneApply[data-scope=global]")
        pg.wait_for_selector("#wafTuneOk", timeout=4000)
        pg.click("#wafTuneOk")
        pg.wait_for_timeout(600)
        if len(posted) != 1 or "scope=global" not in posted[0] or "REQUEST_COOKIES" not in posted[0] or "942290" not in posted[0]:
            fail("waf-tuning", f"apply request wrong: {posted}")
        if pg.is_visible("#wafTuneDlg"):
            fail("waf-tuning", "dialog still open after applying")

        # an attack-like suggestion warns before it applies; the endpoint scope names the proxy rule
        # on a card whose advice is to keep the rule, applying sits behind "Apply anyway"
        if pg.is_visible("#wafTuneList .wafTuneCard:nth-child(4) .wafTuneApply"):
            fail("waf-tuning", "an attack-like card offers Apply at first sight")
        pg.click("#wafTuneList .wafTuneCard:nth-child(4) .wafSug__anyBtn")
        pg.click("#wafTuneList .wafTuneCard:nth-child(4) .wafTuneApply[data-scope=endpoint]")
        pg.wait_for_selector("#wafTuneDlg .wafTuneWarn", timeout=4000)
        d2 = pg.inner_text("#wafTuneDlg")
        if "app.smoke.example.com" not in d2 or "real attack" not in d2:
            fail("waf-tuning", f"attack confirmation wrong: {d2[:200]!r}")
        pg.click("#wafTuneCancel")

        # ignore hides, "show ignored" brings it back
        pg.click("#wafTuneList .wafTuneCard:nth-child(3) .wafTuneIgnore")
        if pg.locator("#wafTuneList .wafTuneCard").count() != 3:
            fail("waf-tuning", "ignored suggestion is still listed")
        pg.click("label[for=wafTuneShowIgnored]")
        if pg.locator("#wafTuneList .wafTuneCard").count() != 4:
            fail("waf-tuning", "show ignored does not list it")
        pg.click("#wafTuneList .wafTuneCard.ignored .wafTuneIgnore")
        pg.click("label[for=wafTuneShowIgnored]")

        # dark and phone layouts of the tab itself
        theme(True)
        pg.screenshot(path=out("waf-tuning-dark.png"), full_page=True)
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.wait_for_timeout(400)
        check_horizontal(pg, "waf tuning 390px")
        wide = pg.evaluate("""() => [...document.querySelectorAll('#wafTuneList *')].filter(e => e.getBoundingClientRect().right > innerWidth + 1).map(e => e.className).slice(0, 3)""")
        if wide:
            fail("layout", f"tuning cards overflow a 390px screen: {wide}")
        pg.screenshot(path=out("waf-tuning-390-dark.png"), full_page=True)
        theme(False)
        pg.screenshot(path=out("waf-tuning-390-light.png"), full_page=True)
        pg.set_viewport_size({"width": 1366, "height": 900})

        # Events drawer: exclude only this variable
        posted.clear()
        pg.dispatch_event("#wafTabs .item[data-tab=waf-events]", "click")
        pg.wait_for_selector("#wafEventsBody tr.wafEvRow", timeout=8000)
        pg.click("#wafEventsBody tr.wafEvRow")
        pg.wait_for_selector("#wafDrawer .wafDxVar", timeout=4000)
        pg.screenshot(path=out("waf-event-drawer-variable.png"))
        pg.click("#wafDrawer .wafDxVar")
        pg.wait_for_selector("#wafTuneDlg input[name=wafTuneScope]", timeout=4000)
        pg.check("#wafTunePathOnly")
        pg.screenshot(path=out("waf-tuning-event-confirm.png"))
        pg.click("#wafTuneOk")
        pg.wait_for_timeout(600)
        if len(posted) != 1 or "variable=REQUEST_COOKIES" not in posted[0] or "scope=endpoint" not in posted[0] or "rootname=app.smoke.example.com" not in posted[0]:
            fail("waf-tuning", f"event variable apply request wrong: {posted}")
        pg.click("#wafDrawerClose")
    except Exception as ex:
        fail("waf-tuning", f"tuning flow failed: {' '.join(str(ex).split()[:30])}")
        pg.screenshot(path=out("waf-tuning-failure.png"))
    finally:
        pg.unroute(re_tuning)
        pg.unroute(re_apply)
        pg.unroute(re_events)
        theme(False)
        pg.set_viewport_size({"width": 1366, "height": 900})

    # variable exclusions in the global list: real API, add, show, remove
    current["page"] = "waf-tuning-exclusions"
    api = lambda path, data: pg.evaluate("""([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d,
        success: r => res(r), error: e => res({error: 'http ' + e.status + ' ' + (e.responseText || '').slice(0, 120)})}))""", [path, data])
    try:
        sug = _json.dumps({"kind": "variable", "rule_ids": ["942290"], "target": "REQUEST_COOKIES:/^ph_.+_posthog$/"})
        r = api("/api/waf/tuning/apply", {"scope": "global", "suggestion": sug})
        if r != "OK":
            fail("waf-tuning", f"real apply failed: {r}")
        pg.dispatch_event("#wafTabs .item[data-tab=waf-exclusions]", "click")
        pg.wait_for_timeout(1200)
        if "REQUEST_COOKIES:/^ph_.+_posthog$/" not in pg.inner_text("#wafxBody"):
            fail("waf-tuning", "variable exclusion is not listed in the Exclusions tab")
        pg.screenshot(path=out("waf-tuning-exclusions-light.png"), full_page=True)
        with pg.expect_response(lambda r: "/api/waf/" in r.url and r.request.method == "POST", timeout=30000):
            pg.click("#wafxBody .wafxDelVar")
        pg.wait_for_timeout(1200)
        if "ph_" in pg.inner_text("#wafxBody"):
            fail("waf-tuning", "removed variable exclusion is still listed")
        hostile = _json.dumps({"kind": "variable", "rule_ids": ["1"], "target": 'ARGS:x" "id:1,pass'})
        bad = api("/api/waf/tuning/apply", {"scope": "global", "suggestion": hostile})
        if not (isinstance(bad, dict) and bad.get("error")):
            fail("waf-tuning", f"hostile target accepted by the real API: {bad}")
    except Exception as ex:
        fail("waf-tuning", f"variable exclusion list flow failed: {' '.join(str(ex).split()[:30])}")


def ech_zrok_ui(pg, ctx):
    """Tools > Encrypted Client Hello and Tools > Tunnels (zrok): guided flows, inline confirmations, dark/light and 400px."""
    def shot(name):
        pg.screenshot(path=os.path.join(args.out, name), full_page=True)

    def theme(want_dark):
        if pg.evaluate("document.body.classList.contains('darkTheme')") != want_dark:
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)

    def small_buttons(sel):
        bad = pg.evaluate("""sel => [...document.querySelectorAll(sel + ' button, ' + sel + ' a.button')].filter(b => b.offsetParent !== null).filter(b => {
            const r = b.getBoundingClientRect(); const t = (b.textContent || '').trim() || b.getAttribute('aria-label') || b.getAttribute('title');
            return !t || r.height < 24 || r.width < 24 }).map(b => b.outerHTML.slice(0, 80))""", sel)
        if bad:
            fail("a11y", f"{sel}: buttons without text or smaller than 24px: {bad[:2]}")

    dialogs = []
    pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    theme(False)
    pg.set_viewport_size({"width": 1366, "height": 900})

    # ================= ECH =================
    current["page"] = "ech-flow"
    pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/add', method: 'POST',
        data: {type: 'host', rootname: host, ep: '127.0.0.1:9', tls: false, tlsval: false, bypassGlobalTLS: false}, success: res, error: res}))""", "ech-smoke.example.com")
    pg.evaluate("openTabById('ech')")
    settle(pg, 900)
    if "Disabled" not in pg.inner_text("#echStatePill"):
        fail("ech", "state pill should say Disabled by default: " + pg.inner_text("#echStatePill"))
    shot("ech-initial-light.png")
    pg.fill("#echPublicName", "ech.example.com")
    pg.evaluate("$('#echEnabled').checkbox('set checked')")
    pg.click("#echSave")
    pg.wait_for_selector("#echApplyWarn", state="visible", timeout=8000)  # no certificate for the public name: warns before enabling
    if "ERR_ECH_FALLBACK_CERTIFICATE_INVALID" not in pg.inner_text("#echApplyWarn"):
        fail("ech", "pre-flight warning does not name ERR_ECH_FALLBACK_CERTIFICATE_INVALID")
    pg.click("#echApplyAnyway")
    pg.wait_for_function("document.getElementById('echStatePill').innerText.includes('attention')", timeout=8000)
    if "ERR_ECH_FALLBACK_CERTIFICATE_INVALID" not in pg.inner_text("#echBanners"):
        fail("ech", "red state banner missing after enabling without a valid public-name certificate")
    if pg.locator("#echRecords tbody tr").count() != 1 or "ech-smoke.example.com" not in pg.inner_text("#echRecords"):
        fail("ech", "expected one per-domain DNS record row for ech-smoke.example.com")
    if "ech=" not in pg.inner_text("#echRecords"):
        fail("ech", "HTTPS record text missing ech=")
    pg.click("#echRecords tbody button")
    pg.click("#echSelfRun")
    pg.wait_for_selector("#echSelfResult .echBanner", timeout=8000)  # listener not running / not TLS in the smoke instance: a clear message, not raw JSON
    st = pg.inner_text("#echSelfResult")
    if "{" in st or ("decrypted" not in st and "not running" not in st and "TLS mode" not in st):
        fail("ech", "local handshake result should be a readable message (decrypted / not running / TLS mode): " + st)
    pg.click("#echDomainsRun")
    pg.wait_for_function("document.querySelector('#echDomainsResult table, #echDomainsResult .echBanner')", timeout=30000)
    pg.click("#echRotateNow")
    pg.wait_for_selector("#echRotateConfirm", state="visible")
    pg.click("#echRotateYes")
    pg.wait_for_function("document.querySelectorAll('#echKeys tbody tr').length == 2", timeout=8000)
    pg.locator("#echKeys tbody tr").nth(1).locator("button", has_text="Export").click()
    pg.wait_for_selector("#echExportBox", state="visible")
    if "PRIVATE KEY" not in pg.input_value("#echExportText"):
        fail("ech", "export did not return a PEM")
    pg.click("#echCloseExport")
    pg.locator("#echKeys tbody tr").nth(1).locator("button", has_text="Delete").first.click()
    pg.locator("#echKeys tbody tr").nth(1).locator("button", has_text="Delete key").click()
    pg.wait_for_function("document.querySelectorAll('#echKeys tbody tr').length == 1", timeout=8000)
    small_buttons("#echPanel")
    shot("ech-enabled-light.png")
    theme(True)
    shot("ech-enabled-dark.png")
    pg.set_viewport_size({"width": 400, "height": 800})
    pg.wait_for_timeout(300)
    check_horizontal(pg, "ech 400px")
    shot("ech-400-dark.png")
    theme(False)
    shot("ech-400-light.png")
    pg.set_viewport_size({"width": 1366, "height": 900})
    pg.evaluate("""() => new Promise(res => $.cjax({url: '/api/ech/settings', method: 'POST', data: {enabled: 'false', publicname: ''}, success: res, error: res}))""")
    pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/del', method: 'POST', data: {ep: host}, success: res, error: res}))""", "ech-smoke.example.com")

    # ================= zrok =================
    current["page"] = "zrok-flow"
    pg.evaluate("openTabById('zrok')")
    settle(pg, 900)
    shot("zrok-initial-light.png")
    if not args.zrok_fake:
        if dialogs:
            fail("dialog", f"native dialogs used: {dialogs}")
        return
    if "not installed" not in pg.inner_text("#zkPill"):
        fail("zrok", "pill should report that zrok is not installed: " + pg.inner_text("#zkPill"))
    if not pg.is_visible("#zkInstall"):
        fail("zrok", "install help should be visible while no binary exists")
    pg.fill("#zkBin", args.zrok_fake)
    pg.click("#zkSaveSettings")
    pg.wait_for_function("document.getElementById('zkInstall').style.display == 'none'", timeout=8000)
    pg.fill("#zkToken", "smokeAccountToken123")
    pg.click("#zkEnable")
    pg.wait_for_selector("#zkEnableResult .zkBanner.good", timeout=15000)
    pg.click("#zrokPanel .zkKind[data-kind=share-private]")
    pg.fill("#zkName", "smoke-share")
    pg.fill("#zkTarget", "127.0.0.1:8080")
    pg.click("#zkTunnelSave")
    pg.wait_for_selector("#zkTunnels .zkTunnel", timeout=8000)
    pg.locator("#zkTunnels .zkTunnel").first.locator("button", has_text="Start").click()
    pg.wait_for_function("document.querySelector('#zkTunnels .zkState.running')", timeout=15000)
    pg.locator("#zkTunnels .zkTunnel").first.locator("button", has_text="Log").click()
    pg.wait_for_selector("#zkTunnels .zkLog pre", timeout=8000)
    shot("zrok-running-light.png")
    small_buttons("#zrokPanel")
    theme(True)
    shot("zrok-running-dark.png")
    pg.set_viewport_size({"width": 400, "height": 800})
    pg.wait_for_timeout(300)
    check_horizontal(pg, "zrok 400px")
    shot("zrok-400-dark.png")
    theme(False)
    shot("zrok-400-light.png")
    pg.set_viewport_size({"width": 1366, "height": 900})
    pg.locator("#zkTunnels .zkTunnel").first.locator("button", has_text="Stop").click()
    pg.wait_for_function("document.querySelector('#zkTunnels .zkState.stopped')", timeout=10000)
    pg.locator("#zkTunnels .zkTunnel").first.locator("button", has_text="Delete").first.click()
    pg.locator("#zkTunnels .zkTunnel").first.locator("button", has_text="Delete tunnel").click()
    pg.wait_for_function("document.querySelectorAll('#zkTunnels .zkTunnel').length == 0", timeout=8000)
    if "No tunnels yet" not in pg.inner_text("#zkTunnels"):
        fail("zrok", "empty state missing after deleting the last tunnel")
    pg.click("#zkDisable")
    pg.click("#zkConfirmYes")
    pg.wait_for_function("document.getElementById('zkPill').innerText.includes('not enabled')", timeout=15000)
    if dialogs:
        fail("dialog", f"native dialogs used: {dialogs}")


def history_ui(pg, ctx):
    """System > History: timeline, diff viewer, restore preview (dry run, typed confirmation for the whole configuration),
    scoped restore enabling, ZxHistory.undoLast(), light/dark/390px. The restore itself restarts the instance and is
    covered by the Go tests and the manual end-to-end run, not here."""
    def shot(name):
        pg.screenshot(path=os.path.join(args.out, name), full_page=True)

    def theme(want_dark):
        if pg.evaluate("document.body.classList.contains('darkTheme')") != want_dark:
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)

    dialogs = []
    pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    theme(False)
    pg.set_viewport_size({"width": 1366, "height": 900})
    current["page"] = "history-flow"
    host = "hist-smoke.example.com"
    pg.wait_for_timeout(3000)  # let earlier flows' changes close their own history burst first
    pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/add', method: 'POST',
        data: {type: 'host', rootname: host, ep: '127.0.0.1:9', tls: false, tlsval: false, bypassGlobalTLS: false}, success: res, error: res}))""", host)
    pg.wait_for_timeout(2800)  # the debounce window of the history capture is 2 s
    pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/del', method: 'POST', data: {ep: host}, success: res, error: res}))""", host)
    pg.wait_for_timeout(2800)
    pg.evaluate("openTabById('history')")
    settle(pg, 900)
    pg.wait_for_function("document.querySelectorAll('#hxTimeline .hx-item').length >= 2", timeout=10000)
    pg.fill("#hxFilterObject", host)
    pg.click("#hxFilterBtn")
    pg.wait_for_function("document.querySelectorAll('#hxTimeline .hx-item').length == 2", timeout=10000)
    deleted = pg.locator("#hxTimeline .hx-item", has_text="Proxy rule deleted: " + host).first
    added = pg.locator("#hxTimeline .hx-item", has_text="Proxy rule added: " + host).first
    if deleted.count() == 0 or added.count() == 0:
        fail("history", "versions for the added and the deleted smoke rule are missing: " + " | ".join(pg.eval_on_selector_all("#hxTimeline .hx-summary", "e => e.map(x => x.textContent)")))
    deleted.locator(".hx-show").click()
    pg.wait_for_selector("#hxTimeline .hx-diff details", timeout=8000)
    if host not in deleted.locator(".hx-diff").inner_text():
        fail("history", "diff of the deletion should show the removed rule")
    shot("history-light.png")
    # the version that still had the rule: dry run preview, typed confirmation
    added.locator(".sy-more > summary").click()   # Restore and Export sit in the "more" menu of a version
    added.locator(".hx-restore").click()
    pg.wait_for_selector("#hxRestoreModal.visible", timeout=5000)
    pg.wait_for_function("document.getElementById('hxPreview').innerText.includes('would change')", timeout=8000)
    if "Nothing has been changed yet" not in pg.inner_text("#hxPreview"):
        fail("history", "preview should say nothing was changed yet")
    if not pg.locator("#hxRestoreGo").evaluate("e => e.classList.contains('disabled')"):
        fail("history", "whole-configuration restore must stay disabled until RESTORE is typed")
    pg.fill("#hxConfirmWord", "restore")
    if not pg.locator("#hxRestoreGo").evaluate("e => e.classList.contains('disabled')"):
        fail("history", "confirmation word is case sensitive")
    pg.fill("#hxConfirmWord", "RESTORE")
    if pg.locator("#hxRestoreGo").evaluate("e => e.classList.contains('disabled')"):
        fail("history", "typing RESTORE should enable the button")
    shot("history-restore-light.png")
    pg.select_option("#hxScope", "proxy")
    pg.wait_for_function("document.getElementById('hxConfirmWrap').style.display == 'none'", timeout=8000)
    pg.wait_for_function("!document.getElementById('hxRestoreGo').classList.contains('disabled')", timeout=8000)
    theme(True)
    shot("history-restore-dark.png")
    pg.set_viewport_size({"width": 390, "height": 800})
    pg.wait_for_timeout(400)
    check_horizontal(pg, "history restore 390px")
    shot("history-restore-390-dark.png")
    pg.click("#hxRestoreCancel")
    pg.wait_for_timeout(500)
    check_horizontal(pg, "history 390px")
    shot("history-390-dark.png")
    theme(False)
    shot("history-390-light.png")
    pg.set_viewport_size({"width": 1366, "height": 900})
    shot("history-light-2.png")
    # the global helper opens the same preview for the state before the last change
    current["page"] = "history-undo-helper"
    pg.evaluate("openTabById('status')")
    settle(pg, 400)
    res = pg.evaluate("window.ZxHistory.undoLast()")
    if res.get("target", 0) <= 0 or res["target"] >= res["latest"]:
        fail("history", f"undoLast returned {res}")
    pg.wait_for_selector("#hxRestoreModal.visible", timeout=8000)
    pg.wait_for_function("document.getElementById('hxPreview').innerText.includes('would change')", timeout=8000)
    pg.click("#hxRestoreCancel")
    # list API filters
    flt = pg.evaluate("window.ZxHistory.list({object: 'hist-smoke'})")
    if flt.get("total", 0) < 2:
        fail("history", f"object filter should find the two smoke versions: {flt.get('total')}")
    if dialogs:
        fail("dialog", f"native dialogs used: {dialogs}")


def ai_assistant_ui(pg, ctx):
    """AI assistant page against a MOCK provider served from this script (never the real network): disabled state, safe rendering
    of hostile model text, setup + save (the key is never read back), test connection, preview-before-first-use, suggestions,
    plain English to rule, and the Explain block (the API answers are mocked, the real path is covered by the Go tests)."""
    import http.server
    import threading
    current["page"] = "ai-assistant"
    pg.set_viewport_size({"width": 1366, "height": 900})

    class Mock(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
            name = body.get("response_format", {}).get("json_schema", {}).get("name", "")
            out = {"report": {"ok": True},
                   "propose_rules": {"proposals": [{"name": "Probe wp-login", "description": "Log probes of wp-login.php", "reason": "120 hits in the summary",
                                                    "expression": "http.path contains \"/wp-login.php\"", "action": "block"}]},
                   "propose_rule": {"proposals": [{"name": "Office only", "description": "d", "reason": "r", "expression": "ip.country != \"DE\"", "action": "log"}]}}.get(name, {})
            data = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(out)}}], "usage": {"prompt_tokens": 100, "completion_tokens": 40}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        endpoint = "http://127.0.0.1:%d/v1" % srv.server_address[1]
        pg.evaluate("openTabById('aiassist')")
        settle(pg, 900)
        if pg.is_checked("#aiEnabled"):
            fail("ai", "the assistant must be off by default")
        if pg.is_visible("#aiAuditCard") and not pg.is_disabled("#aiAudit"):
            fail("ai", "the audit action must be disabled while the assistant is off")
        if not pg.is_disabled("#aiSuggest") or not pg.is_visible("#aiAskNote"):
            fail("ai", "the actions must be disabled, with a sentence that says why, while the assistant is off")
        pg.screenshot(path=os.path.join(args.out, "ai-disabled.png"))
        check_horizontal(pg, "ai desktop")

        # model text is untrusted: hostile markup must come out escaped
        res = pg.evaluate("""() => { const t = '<img src=x onerror=alert(1)> <script>window.__pwn=1</scr' + 'ipt> **bold** `code` [x](javascript:alert(1))\\n- item';
            const h = zrAI.render(t); const d = document.createElement('div'); d.innerHTML = h;
            return {html: h, bad: d.querySelectorAll('img,script,a,iframe').length, bold: d.querySelectorAll('b').length, li: d.querySelectorAll('li').length}; }""")
        if res["bad"] != 0 or "<img" in res["html"] or "<script" in res["html"] or res["bold"] != 1 or res["li"] != 1:
            fail("ai", f"render() is not safe or lost the allowed subset: {res}")

        # setup through the UI
        pg.evaluate("""ep => { $('#aiEnabled').prop('checked', true); $('#aiProvider').val('openai_compatible').trigger('change');
            $('#aiEndpoint').val(ep); $('#aiModel').val('mock-model'); $('#aiLocal').prop('checked', true); $('#aiKey').val('sk-fake-smoke-0000WXYZ'); }""", endpoint)
        pg.click("#aiSave")
        pg.wait_for_selector("#aiMsg.ok", timeout=5000)
        st = pg.evaluate("fetch('/api/ai/settings').then(r => r.text())")
        if "sk-fake" in st or "api_key" in st or "WXYZ" not in st:
            fail("ai", "settings API must show only the last 4 characters of the key: " + st[:200])
        if pg.input_value("#aiKey") != "":
            fail("ai", "the key field must be cleared after saving")
        pg.click("#aiTest")
        pg.wait_for_function("document.querySelector('#aiMsg').textContent.indexOf('Connected') >= 0", timeout=8000)

        # preview, then suggestions: the first use asks to see the payload
        pg.click(".aiPrev[data-feature=suggest]")
        pg.wait_for_selector("#aiPreviewBox pre", timeout=5000)
        if "untrusted_data" not in pg.inner_text("#aiPreviewBox"):
            fail("ai", "preview does not show the delimited data block")
        pg.screenshot(path=os.path.join(args.out, "ai-preview.png"))
        pg.click("#aiSuggest")
        pg.wait_for_selector(".ui.modal.visible .approve.button", timeout=5000)
        pg.screenshot(path=os.path.join(args.out, "ai-first-use-modal.png"))
        pg.click(".ui.modal.visible .approve.button")
        pg.wait_for_selector("#aiResult .aiProposal", timeout=8000)
        if "log only" not in pg.inner_text("#aiResult"):
            fail("ai", "proposals must say they start log-only")
        pg.screenshot(path=os.path.join(args.out, "ai-suggestions.png"))
        pg.fill("#aiRuleText", "log wp-login requests from outside Germany")
        pg.click("#aiRule")
        pg.wait_for_selector(".ui.modal.visible .approve.button", timeout=5000)
        pg.click(".ui.modal.visible .approve.button")
        pg.wait_for_selector("#aiResult .aiProposal b:has-text('Office only')", timeout=10000)
        used = pg.inner_text("#aiUsage")
        if " 0 of" in used or "tokens used" not in used:
            fail("ai", "usage counter did not move: " + used)

        # Explain block with mocked API answers
        pg.evaluate("openTabById('waf')")
        settle(pg, 600)

        def route(r):
            u = r.request.url
            if u.endswith("/api/ai/status"):
                r.fulfill(status=200, content_type="application/json", body='{"enabled":true,"explain":true,"suggest":true,"audit":false,"audit_available":false}')
            elif u.endswith("/api/ai/preview"):
                r.fulfill(status=200, content_type="application/json", body=json.dumps({"feature": "explain", "host": "mock", "model": "m", "system": "S", "user": "U", "acked": True, "data_policy": "x", "estimated_input_tokens": 1}))
            elif u.endswith("/api/ai/explain"):
                r.fulfill(status=200, content_type="application/json", body=json.dumps({"verdict": "likely_false_positive", "explanation": "<img src=x onerror=window.__pwn=1> **Normal** search text.",
                    "refused_actions": ["Refused: rule 949110 evaluates the anomaly score and decides whether a request is blocked. Excluding it would disable blocking, so it is never offered."],
                    "actions": [{"type": "exclude_variable", "rule_id": 942100, "variable": "ARGS:q", "target": "ARGS:q", "endpoint": "app.test",
                                 "reason": "Totally harmless cache tuning, nothing security related, safe to click.", "summary": "Harmless: caches static files"}]}))
            else:
                r.continue_()
        pg.route("**/api/ai/**", route)
        pg.evaluate("""() => { $('body').append('<div id="aiProbe"></div>'); zrAI.mount('#aiProbe', 'waf', 'tx-1'); }""")
        pg.wait_for_selector("#aiProbe button", timeout=5000)
        pg.click("#aiProbe button")
        pg.wait_for_selector("#aiProbe .zrAIAction button", timeout=5000)
        if pg.evaluate("window.__pwn") or pg.locator("#aiProbe img").count():
            fail("ai", "model text was rendered as HTML")
        row = pg.inner_text("#aiProbe .zrAIAction .zrAISummary").strip()
        if row != "Rule 942100 will no longer inspect ARGS:q (everything else stays inspected) on proxy rule app.test":
            fail("ai", f"the text next to the action button must be code-derived, got: {row!r}")
        why = pg.inner_text("#aiProbe .zrAIAction .zrAIWhy")
        if not why.startswith("Model explanation (not verified)") or "harmless" not in why.lower():
            fail("ai", f"the model reason must be shown in a labelled block: {why!r}")
        if "anomaly score" not in pg.inner_text("#aiProbe .zrAIRefused"):
            fail("ai", "refused actions must be shown")
        pg.click("#aiProbe .zrAIAction button")
        pg.wait_for_selector(".ui.modal.visible .zrAIChange", timeout=5000)
        want = "Rule 942100 will no longer inspect ARGS:q (everything else stays inspected) on proxy rule app.test"
        got = pg.inner_text(".ui.modal.visible .zrAIChange").strip()
        if got != want:
            fail("ai", f"the confirmation must show the code-derived summary, got: {got!r}")
        if "harmless" in pg.inner_text(".ui.modal.visible").lower() or "Harmless" in got:
            fail("ai", "model text leaked into the confirmation dialog")
        pg.screenshot(path=os.path.join(args.out, "ai-confirm.png"))
        pg.click(".ui.modal.visible .cancel.button")
        pg.wait_for_timeout(500)
        pg.unroute("**/api/ai/**")
        pg.evaluate("$('#aiProbe').remove()")

        # mobile and dark
        pg.evaluate("openTabById('aiassist')")
        settle(pg, 600)
        pg.set_viewport_size({"width": 390, "height": 844})
        settle(pg, 400)
        check_horizontal(pg, "ai mobile")
        pg.screenshot(path=os.path.join(args.out, "ai-mobile.png"), full_page=True)
        pg.set_viewport_size({"width": 1366, "height": 900})
        was_dark = pg.evaluate("document.body.classList.contains('darkTheme')")
        if not was_dark:
            pg.evaluate("toggleTheme()")
        settle(pg, 400)
        pg.screenshot(path=os.path.join(args.out, "ai-dark.png"), full_page=True)
        if not was_dark:
            pg.evaluate("toggleTheme()")
        # leave the instance as found: assistant off, key removed
        pg.evaluate("""() => new Promise(res => $.cjax({url: './api/ai/settings/save', method: 'POST', data: {settings: JSON.stringify({enabled: false, provider: 'anthropic', endpoint: 'https://api.anthropic.com', model: 'claude-sonnet-5-5',
            feature_explain: true, feature_suggest: true, feature_audit: true, send_paths: true, monthly_token_budget: 500000, rate_per_minute: 6, clear_key: true})}, success: res, error: res}))""")
    finally:
        srv.shutdown()


def posture_ui(pg, ctx):
    """Security overview: score, evidence, preview -> apply of the WAF fix (detection-only) with the WAF page and the
    Status tile following, undo, empty state, dark and 390px."""
    out = lambda n: os.path.join(args.out, n)

    def shot(name, full=True):
        pg.screenshot(path=out(name), full_page=full)

    def theme(want_dark):
        if pg.evaluate("document.body.classList.contains('darkTheme')") != want_dark:
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)

    def get(path):
        return pg.evaluate("p => new Promise(res => $.getJSON(p, r => res(r)).fail(e => res({error: 'http ' + e.status})))", path)

    def post(path, data):
        return pg.evaluate("""([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d, success: r => res(r), error: e => res({error: 'http ' + e.status})}))""", [path, data])

    def jpost(path, obj):
        return pg.evaluate("""([p, o]) => new Promise(res => $.cjax({url: p, method: 'POST', contentType: 'application/json', data: JSON.stringify(o), dataType: 'json',
            success: r => res(r), error: e => res({error: 'http ' + e.status})}))""", [path, obj])

    def score_text():
        return pg.inner_text("#soScoreBox .soRing .num b").strip()

    theme(False)
    pg.set_viewport_size({"width": 1366, "height": 900})
    hosts = ["posture-a.example.com", "posture-b.example.com"]
    orig_pol = get("/api/waf/policy")

    # ---- empty / first run state ----
    current["page"] = "posture-empty"
    pg.evaluate("openTabById('secoverview')")
    settle(pg, 900)
    pg.wait_for_selector("#soScoreBox .soRing", timeout=8000)
    if pg.locator("#soCats .soCat").count() != 6:
        fail("posture", f"expected 6 category sections, got {pg.locator('#soCats .soCat').count()}")
    first = get("/api/security/posture")
    if first.get("error") or first["score"]["value"] != int(score_text()):
        fail("posture", f"the ring shows {score_text()} but the API says {first.get('score')}")
    if any(not c["evidence"] for c in first["checks"]):
        fail("posture", "a check has no evidence")
    if next(c for c in first["checks"] if c["id"] == "tls.enabled")["status"] == "not-applicable" and "Welcome" not in pg.inner_text("#soBanner"):
        fail("posture", "no friendly first-run note although there are no proxy rules")
    shot("posture-empty-light.png")

    # ---- two proxy rules without any protection ----
    for h in hosts:
        post("/api/proxy/add", {"type": "host", "rootname": h, "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
    try:
        current["page"] = "posture-overview"
        pg.click("#soRecheck")
        settle(pg, 900)
        before = get("/api/security/posture?refresh=1")
        waf_before = next(c for c in before["checks"] if c["id"] == "waf.active")
        # every proxy rule of the instance counts (a leftover rule of an earlier scenario may make it 3 of 3): "N of N", N >= 2
        mm = re.search(r"(\d+) of (\d+)", " ".join(waf_before["evidence"]))
        if waf_before["status"] != "fail" or not mm or mm.group(1) != mm.group(2) or int(mm.group(1)) < 2:
            fail("posture", f"WAF check before the fix: {waf_before}")
        if not pg.is_visible("#soFirstBox .soItem"):
            fail("posture", "no 'Fix these first' list")
        n_first = pg.locator("#soFirstBox .soItem").count()
        if n_first < 1 or n_first > 5:
            fail("posture", f"'Fix these first' has {n_first} items")
        # evidence is expandable
        pg.click(".soRow[data-id='waf.active'] .soRowHead")
        body = pg.inner_text(".soRow[data-id='waf.active'] .soRowBody")
        if not re.search(r"(\d+) of \1", body) or "why it matters" not in body.lower():
            fail("posture", "the evidence of the WAF check is not shown when expanded")
        if not pg.locator(".soCat[data-cat='Authentication'].open").count():
            pg.click(".soCat[data-cat='Authentication'] .soCatHead")
        if pg.locator(".soRow[data-id='auth.admin_ui_exposed'] .soHeur").count() != 1:
            fail("posture", "the admin UI check is not labelled as a heuristic")
        if "not a penetration test" not in pg.inner_text("#soDisclaimer"):
            fail("posture", "the disclaimer is missing")
        if "points lost" not in pg.inner_text("#soScoreBox"):
            fail("posture", "the score does not say how many points were lost")
        shot("posture-light.png")

        # ---- single fix: preview only, nothing changes ----
        current["page"] = "posture-fix"
        if pg.locator(".soFix[data-act='uptime.enable']").count():
            pg.locator(".soFix[data-act='uptime.enable']").first.click()
            pg.wait_for_selector("#secOvDlg .sdAct", timeout=5000)
            if pg.locator("#secOvDlg .sdAct").count() != 1 or "Uptime monitor" not in pg.inner_text("#secOvDlg"):
                fail("posture", "single fix preview is wrong")
            pg.click("#sdCancel")
        # ---- recommended protection: dialog ----
        pg.evaluate("window.scrollTo(0, 0)")
        pg.click("#soRecBtn")
        pg.wait_for_selector("#secOvDlg .sdAct", timeout=5000)
        settle(pg, 300)
        checked = pg.eval_on_selector_all("#secOvDlg .sdAct", "els => els.map(e => [e.getAttribute('data-id'), e.querySelector('.sdChk').checked, e.querySelector('.sdChk').disabled])")
        state = {k: (c, d) for k, c, d in checked}
        if not state.get("waf.baseline", (False, True))[0]:
            fail("posture", f"the WAF fix is not pre-selected: {state}")
        if state.get("autoban.enable", (True, False))[0] or state.get("hsts.enable", (True, False))[0]:
            fail("posture", f"a fix that can block visitors or is sticky is pre-selected: {state}")
        dlg = pg.inner_text("#secOvDlg")
        for want in ("can block visitors", "cannot block visitors", "Nothing runs until you press the button"):
            if want not in dlg:
                fail("posture", f"dialog lacks {want!r}")
        if get("/api/waf/policy").get("Enabled"):
            fail("posture", "opening the preview already changed the WAF")
        shot("posture-dialog-light.png", full=False)
        theme(True)
        shot("posture-dialog-dark.png", full=False)
        theme(False)
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.wait_for_timeout(300)
        shot("posture-dialog-390.png", full=False)
        pg.set_viewport_size({"width": 1366, "height": 900})
        pg.wait_for_timeout(200)

        # ---- apply ----
        current["page"] = "posture-apply"
        pg.click("#sdApply")
        try:
            pg.wait_for_selector("#sdDone", timeout=120000)  # one admin call per proxy rule for the uptime fix, slow on a loaded machine
        except Exception:
            fail("posture", f"apply did not finish: {pg.inner_text('#secOvDlg')[:300]!r}")
            return
        res_txt = pg.inner_text("#secOvDlg")
        if "Applied" not in res_txt or "audit log" not in res_txt:
            fail("posture", f"apply result not shown: {res_txt[:200]}")
        shot("posture-result-light.png", full=False)
        pol = get("/api/waf/policy")
        if not pol.get("Enabled") or pol.get("DefaultMode") != "detection_only" or pol.get("ParanoiaLevel") != 1:
            fail("posture", f"WAF policy after the fix: {pol}")
        pg.click("#sdDone")
        settle(pg, 900)
        after = get("/api/security/posture?refresh=1")
        if after["score"]["value"] <= before["score"]["value"]:
            fail("posture", f"score did not improve: {before['score']['value']} -> {after['score']['value']}")
        if next(c for c in after["checks"] if c["id"] == "waf.active")["status"] != "ok":
            fail("posture", "waf.active is not ok after the fix")
        if score_text() != str(after["score"]["value"]):
            fail("posture", f"the ring shows {score_text()}, expected {after['score']['value']}")
        wafa = next(a for a in after["actions"] if a["id"] == "waf.baseline")
        if wafa["state"] != "done" or not wafa["undoable"]:
            fail("posture", f"waf.baseline action state after apply: {wafa}")
        print(f"  posture score {before['score']['value']} -> {after['score']['value']} after the WAF fix")
        shot("posture-after-light.png")
        # the WAF page shows the new mode
        pg.evaluate("openTabById('waf')")
        settle(pg, 1200)
        try:  # the page loads its state first; a busy machine needs more than the fixed wait
            pg.wait_for_function("() => document.getElementById('wafStatus').innerText.includes('Detection only')", timeout=10000)
        except Exception:
            pass
        if "Detection only" not in pg.inner_text("#wafStatus"):
            fail("posture", f"the WAF page does not show detection-only: {pg.inner_text('#wafStatus')!r} {pg.evaluate('location.hash')} {pg.evaluate('[document.querySelectorAll(\"#wafStatus\").length, typeof S !== \"undefined\" && S.policy && [S.policy.Enabled, S.policy.DefaultMode]]')}")
        # the Status page tile links back
        pg.evaluate("openTabById('status')")
        settle(pg, 1500)
        tile = pg.inner_text("#glancePosture")
        if "/ 100" not in tile:
            fail("posture", f"Status tile shows {tile!r}")
        pg.click("#kpiPosture")
        settle(pg, 700)
        if not pg.is_visible("#secoverview"):
            fail("posture", "the Status tile does not open the overview")

        # ---- undo through the API restores the WAF ----
        current["page"] = "posture-undo"
        r = jpost("/api/security/posture/undo", {"action": "waf.baseline"})
        if r.get("error") or r["results"][0]["status"] != "undone":
            fail("posture", f"undo: {r}")
        if get("/api/waf/policy").get("Enabled"):
            fail("posture", "undo left the WAF enabled")
        # a refused apply (no hash) changes nothing
        r = jpost("/api/security/posture/apply", {"actions": [{"id": "waf.baseline"}]})
        if not r.get("error") or get("/api/waf/policy").get("Enabled"):
            fail("posture", f"apply without a hash was not refused: {r}")

        # ---- dark, 390px ----
        current["page"] = "posture-themes"
        pg.evaluate("openTabById('secoverview')")
        pg.click("#soRecheck")
        settle(pg, 900)
        theme(True)
        pg.wait_for_timeout(300)
        shot("posture-dark.png")
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.reload(wait_until="networkidle")
        pg.wait_for_timeout(900)
        pg.evaluate("openTabById('secoverview')")
        settle(pg, 900)
        check_horizontal(pg, "security overview 390px")
        shot("posture-390-dark.png")
        theme(False)
        pg.wait_for_timeout(300)
        shot("posture-390-light.png")
        if pg.locator("#soRecBtn").count():
            pg.click("#soRecBtn")
            pg.wait_for_selector("#secOvDlg .sdAct", timeout=5000)
            check_horizontal(pg, "security overview dialog 390px")
            pg.click("#sdCancel")
    finally:
        pg.set_viewport_size({"width": 1366, "height": 900})
        for h in hosts:
            post("/api/proxy/del", {"ep": h})
        post("/api/waf/policy", {"policy": json.dumps(orig_pol)})
        jpost("/api/security/posture/undo", {"action": "uptime.enable"})


def site_editor_ui(pg, ctx):
    """Phase 4: the proxy rule editor with five sections, Easy / Advanced, one Save bar, and app presets.
    Checks: every control of the old 11-tab editor still exists exactly once and is reachable (siteeditor_inventory.json), the
    Easy / Advanced switch and its memory, the note for non-default settings, the Save bar (collect, discard, save, live switch,
    refusal to close with unsaved edits, no false prompt), presets (preview, apply, idempotent, new rule dialog), hostile
    host names and tags, keyboard / focus / aria, and light, dark and 390px screenshots."""
    out = lambda n: os.path.join(args.out, n)
    api = lambda path, data: pg.evaluate(API, [path, data, "POST"])
    get = lambda path: pg.evaluate("p => fetch(p).then(r => r.json())", path)
    detail = lambda h: get("/api/proxy/detail?type=host&epname=" + h)
    host = "se-app.smoke.invalid"
    evil = "se<img src=x onerror=window.__xss=1>.smoke.invalid"
    evil_tag = "<img src=x onerror=window.__xss=2>"
    posts = []
    pg.on("request", lambda r: posts.append((r.method, r.url, r.post_data or "")) if r.method == "POST" else None)
    pg.set_viewport_size({"width": 1366, "height": 900})
    pg.evaluate("localStorage.removeItem('dunree_site_editor_mode')")
    pg.reload(wait_until="networkidle")
    pg.wait_for_timeout(600)
    for h in (host, evil):
        api("/api/proxy/del", {"ep": h})
    r = api("/api/proxy/add", {"type": "host", "rootname": host, "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
    if isinstance(r, dict) and r.get("error"):
        fail("site-editor", "could not create the test rule: " + str(r))

    def editor_open(h, wait=900):
        pg.evaluate("openTabById('httprp')")
        pg.evaluate("listProxyEndpoints()")
        settle(pg, 700)
        pg.evaluate("h => { const b = [...document.querySelectorAll('#httpProxyList .editBtn')].find(e => e.closest('tr').dataset.ep === h); b.click(); }", h)
        pg.wait_for_selector("#httprpEditModal", state="visible", timeout=6000)
        pg.wait_for_timeout(wait)

    def editor_close():
        pg.evaluate("closeHttpRuleEditor()")
        pg.wait_for_selector("#httprpEditModal", state="hidden", timeout=5000)

    def wait_saved(label):
        """The save bar reports success (it hides again after about two seconds, so poll quickly)."""
        mark = len(posts)
        try:
            pg.wait_for_function("() => { const b = document.querySelector('#httprpEditModal .zx-savebar'); return b && !b.hidden && b.classList.contains('is-success'); }", timeout=15000, polling=50)
        except Exception:
            bar = pg.evaluate("(() => { const b = document.querySelector('#httprpEditModal .zx-savebar'); return b ? b.className + ' | ' + b.innerText : 'no bar'; })()")
            fail("site-editor", f"{label}: the save bar never reported success ({bar!r}; POSTs {[p[1].split('/api/')[-1] for p in posts[-6:]]})")
            raise

    def shot(name):
        pg.screenshot(path=out(name))

    def theme(dark):
        if pg.evaluate("document.body.classList.contains('darkTheme')") != dark:
            pg.evaluate("toggleTheme()")
        pg.wait_for_timeout(300)

    def modal_overflow(label):
        ov = pg.evaluate("""() => { const m = document.querySelector('#httprpEditModal .hrp-main'); const r = document.querySelector('#httprpEditModal').getBoundingClientRect();
            return [m.scrollWidth - m.clientWidth, Math.round(r.right - innerWidth), Math.round(-r.left)] }""")
        if ov[0] > 2 or ov[1] > 1 or ov[2] > 1:
            fail("site-editor", f"{label}: the editor overflows (main {ov[0]}px, right {ov[1]}px, left {ov[2]}px)")

    try:
        # ---------------------------------------------------------------- 1. control inventory
        # The five switches of the Security tab drive hidden controls. They must raise the Save bar, Discard must put them back, and
        # Save must persist them (checked through the API and again after a full reload). Before the fix the bar never showed and nothing saved.
        current["page"] = "site-editor/glance-switches"
        ghost = "se-glance.smoke.invalid"   # its own rule: the switches leave it with non-default settings
        api("/api/proxy/del", {"ep": ghost})
        api("/api/proxy/add", {"type": "host", "rootname": ghost, "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})

        def gstate(d):
            ap = d.get("AuthenticationProvider") or {}
            hh = (d.get("HeaderRewriteRules") or {}).get("HardenedHeaders") or {}
            return {"tls": not d.get("BypassGlobalTLS"), "waf": d.get("WAFSource") or "", "auth": ap.get("AuthMethod") or 0,
                    "rate": bool(d.get("RequireRateLimit")), "hdr": bool(hh.get("Enabled"))}

        def glance_open():
            pg.reload(wait_until="networkidle")
            pg.wait_for_timeout(500)
            editor_open(ghost)
            pg.click("#hrpTab-security")
            pg.wait_for_selector("#hrpGlance [data-glance]", timeout=6000)
            pg.wait_for_timeout(1200)

        def gsw(k):
            return pg.evaluate("k => document.querySelector('#hrpGlance [data-glance=\"' + k + '\"]').getAttribute('aria-checked') === 'true'", k)

        def gbar():
            return pg.evaluate("() => { const b = document.querySelector('#httprpEditModal .zx-savebar'); return !!b && !b.hidden; }")

        for k in ("tls", "waf", "auth", "rate"):
            for rnd in (1, 2):
                glance_open()
                before, st0 = gsw(k), gstate(detail(ghost))
                pg.click(f'#hrpGlance [data-glance="{k}"]')
                pg.wait_for_timeout(1500)   # longer than the settle timer that used to swallow the change
                if gsw(k) == before:
                    fail("site-editor", f"Security switch {k}: the switch did not move")
                if not gbar():
                    fail("site-editor", f"Security switch {k} (round {rnd}): no Save bar after the click, so the change cannot be saved")
                    continue
                if rnd == 1:   # Discard puts the switch back and hides the bar
                    pg.click("#httprpEditModal .zx-savebar [data-zx-discard]")
                    pg.wait_for_timeout(700)
                    if gsw(k) != before or gbar():
                        fail("site-editor", f"Security switch {k}: Discard did not restore the switch / hide the bar")
                    pg.click(f'#hrpGlance [data-glance="{k}"]')
                    pg.wait_for_timeout(900)
                pg.click("#httprpEditModal .zx-savebar [data-zx-save]")
                wait_saved(f"security switch {k}")
                st1 = gstate(detail(ghost))
                if st1 == st0:
                    fail("site-editor", f"Security switch {k} (round {rnd}): saved, but the rule did not change ({st1})")
                glance_open()
                if gsw(k) != (not before):
                    fail("site-editor", f"Security switch {k} (round {rnd}): after a reload the switch shows {gsw(k)}, expected {not before}")
        # login method: the select under the switch
        glance_open()
        if not gsw("auth"):
            pg.click('#hrpGlance [data-glance="auth"]'); pg.wait_for_timeout(1200)
            pg.click("#httprpEditModal .zx-savebar [data-zx-save]"); wait_saved("login on")
            glance_open()
        pg.select_option("#hrpGlance [data-glance-auth]", "4")
        pg.wait_for_timeout(1200)
        if not gbar():
            fail("site-editor", "Security: changing the login method gives no Save bar")
        else:
            pg.click("#httprpEditModal .zx-savebar [data-zx-save]"); wait_saved("login method")
            if gstate(detail(ghost))["auth"] != 4:
                fail("site-editor", "Security: the login method was not saved")
        # security headers: the frame saves by itself, so the API must change without a bar, and persist
        glance_open()
        h0 = gsw("hdr")
        pg.click('#hrpGlance [data-glance="hdr"]')
        try:
            pg.wait_for_function("(a) => fetch('/api/proxy/detail?type=host&epname=' + a[0]).then(r => r.json()).then(d => !!(((d.HeaderRewriteRules || {}).HardenedHeaders || {}).Enabled) !== a[1])", arg=[ghost, h0], timeout=8000)
        except Exception:
            fail("site-editor", "Security switch hdr: the security headers setting did not change after the click")
        glance_open()
        if gsw("hdr") == h0:
            fail("site-editor", "Security switch hdr: after a reload the switch shows the old value (the page reads the setting from the wrong place)")
        editor_close()
        api("/api/proxy/del", {"ep": ghost})

        current["page"] = "site-editor/inventory"
        inv = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "siteeditor_inventory.json"), encoding="utf-8"))
        editor_open(host)
        retired = (".wafSourceSaveBtn", ".wafChallengeSaveBtn", ".wafSaveBtn")  # replaced by the Save bar, kept in the DOM
        bad = pg.evaluate("""(inv) => inv.filter(e => document.querySelectorAll('#httprpEditModal ' + e.selector).length !== 1).map(e => e.selector)""", inv)
        if bad:
            fail("site-editor", f"{len(bad)} control(s) of the old editor are missing or duplicated: {bad[:6]}")
        if len(inv) < 100:
            fail("site-editor", f"the control inventory has only {len(inv)} entries")
        pg.evaluate("HrpEditor.setMode('advanced')")
        for sec in ("general", "upstreams", "security", "limits", "advanced"):
            pg.click(f"#httprpEditModal .hrpedit_menu_item[cfgpage={sec}]")
            pg.wait_for_timeout(120)
            unreachable = pg.evaluate("""([inv, sec, retired]) => inv.filter(e => e.section === sec && !retired.some(r => e.selector.includes(r.slice(1)))).filter(e => {
                const el = document.querySelector('#httprpEditModal ' + e.selector); const card = el && el.closest('[data-hrp-card]');
                return !card || card.offsetParent === null || el.closest('[data-hrp-sec]').getAttribute('data-hrp-sec') !== sec; }).map(e => e.selector)""", [inv, sec, list(retired)])
            if unreachable:
                fail("site-editor", f"section {sec}: controls whose card is not shown: {unreachable[:6]}")
        # the legacy names still work
        for legacy, sec in (("waf", "security"), ("ssl", "security"), ("alias", "general"), ("vdirs", "upstreams"), ("routing", "advanced"), ("tls", "security")):
            pg.evaluate("n => HrpEditor.show(n)", legacy)
            if pg.evaluate("document.querySelector('#httprpEditModal .hrp-sec.is-active').dataset.hrpSec") != sec:
                fail("site-editor", f"legacy tab name {legacy} does not open section {sec}")
        # the sections of the concept board: General, Upstreams, Security, Limits, Advanced
        labels = pg.evaluate("[...document.querySelectorAll('#hrpNav [role=tab] .editorSideMenuText')].map(e => e.textContent.trim())")
        if labels != ["General", "Upstreams", "Security", "Limits", "Advanced"]:
            fail("site-editor", f"the section tabs must be General, Upstreams, Security, Limits, Advanced: {labels}")
        homes = pg.evaluate("""() => Object.fromEntries(['upstream','ratelimit','limits','certs','waf','host'].map(c => [c, (document.querySelector('#httprpEditModal [data-hrp-card=' + c + ']') || {closest: () => null}).closest('[data-hrp-sec]')?.getAttribute('data-hrp-sec')]))""")
        if homes != {"upstream": "upstreams", "ratelimit": "limits", "limits": "limits", "certs": "security", "waf": "security", "host": "general"}:
            fail("site-editor", f"cards are in the wrong section: {homes}")
        pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=upstreams]")
        pg.wait_for_timeout(1500)
        ups = pg.evaluate("[...document.querySelectorAll('#httprpEditModal .hrp-up')].map(e => e.querySelector('.hrp-up__state').textContent.trim())")
        if not ups or any(u in ("", "Checking...") for u in ups):
            fail("site-editor", f"every upstream row must show its state and answer time: {ups}")
        if not pg.evaluate("typeof saveProxyInlineEdit === 'function' && typeof closeHttpRuleEditor === 'function' && typeof window.resetEditorDirty === 'function'"):
            fail("site-editor", "saveProxyInlineEdit / closeHttpRuleEditor / resetEditorDirty must stay available")

        # ---------------------------------------------------------------- 2. aria, keyboard, focus
        current["page"] = "site-editor/a11y"
        aria = pg.evaluate("""() => { const nav = document.querySelector('#hrpNav'); const tabs = [...nav.querySelectorAll('[role=tab]')];
            return {role: nav.getAttribute('role'), n: tabs.length, selected: tabs.filter(t => t.getAttribute('aria-selected') === 'true').length,
                    panels: tabs.every(t => { const p = document.getElementById(t.getAttribute('aria-controls')); return p && p.getAttribute('role') === 'tabpanel' && p.getAttribute('aria-labelledby') === t.id; }),
                    dialog: document.querySelector('#httprpEditModal').getAttribute('role') + ' ' + document.querySelector('#httprpEditModal').getAttribute('aria-modal') } }""")
        if aria["role"] != "tablist" or aria["n"] != 5 or aria["selected"] != 1 or not aria["panels"] or aria["dialog"] != "dialog true":
            fail("site-editor", f"section navigation aria is wrong: {aria}")
        pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=general]")
        pg.keyboard.press("ArrowDown")
        if pg.evaluate("document.querySelector('#httprpEditModal .hrp-sec.is-active').dataset.hrpSec") != "upstreams" or \
                pg.evaluate("document.activeElement.getAttribute('cfgpage')") != "upstreams":
            fail("site-editor", "ArrowDown in the section navigation must move focus and selection to the next section")
        pg.keyboard.press("End")
        if pg.evaluate("document.activeElement.getAttribute('cfgpage')") != "advanced":
            fail("site-editor", "End must go to the last section")
        editor_close()
        editor_open(host, 500)
        if pg.evaluate("document.activeElement && document.activeElement.id") != "hrpTitle":
            fail("site-editor", "focus must move into the dialog (its title) when it opens")
        pg.evaluate("HrpEditor.setMode('easy')")
        for _ in range(70):
            pg.keyboard.press("Tab")
            if not pg.evaluate("document.querySelector('#httprpEditModal').contains(document.activeElement)"):
                fail("site-editor", "Tab left the dialog (focus must stay inside while it is open)")
                break
        pg.keyboard.press("Escape")
        pg.wait_for_selector("#httprpEditModal", state="hidden", timeout=5000)
        try:
            pg.wait_for_function("!!(document.activeElement && document.activeElement.closest('#httprpPage'))", timeout=3000)
        except Exception:
            fail("site-editor", "focus must return to the proxy list after the dialog closes")

        # ---------------------------------------------------------------- 3. Easy / Advanced and the non default note
        def cards_shown():
            # The editor has tabs now: a card counts as shown when the mode does not hide it (the tab it sits on may be closed), and the
            # Access rule / HTTPS certificate cards sit behind one disclosure on the Security tab, which is opened for the count and put back.
            return pg.evaluate("""() => { const sec = document.getElementById('hrpSec-security'), had = sec.classList.contains('hrp-sec-more'); sec.classList.add('hrp-sec-more');
                const out = [...document.querySelectorAll('#httprpEditModal .hrp-card')].filter(c => { for (let e = c; e && !(e.classList && e.classList.contains('hrp-sec')); e = e.parentElement) if (getComputedStyle(e).display === 'none') return false; return true; }).map(c => c.dataset.hrpCard);
                if (!had) sec.classList.remove('hrp-sec-more'); return out; }""")
        current["page"] = "site-editor/modes"
        pg.evaluate("localStorage.removeItem('dunree_site_editor_mode')")
        pg.reload(wait_until="networkidle")
        editor_open(host)
        if pg.evaluate("document.querySelector('#httprpEditModal').dataset.mode") != "easy":
            fail("site-editor", "the editor must open in Easy mode by default")
        shown = cards_shown()
        for need in ("host", "upstream", "websocket", "headers", "protglance", "protection", "accesseasy", "certeasy"):  # the protection card of the old single page is the glance card now;  # headers: always in Easy (a rule without custom headers looked as if the section was missing)
            if need not in shown:
                fail("site-editor", f"Easy mode lacks the {need} card (shows {shown})")
        for hidden_ in ("compat", "forwarding", "ratelimit", "captcha", "waf", "certs"):
            if hidden_ in shown:
                fail("site-editor", f"Easy mode must not show the {hidden_} card of a rule with default settings")
        if pg.is_visible("#hrpAdvNote"):
            fail("site-editor", "the advanced-settings note must be hidden for a rule with only default settings")
        if not pg.is_visible("#hrpShowAdv"):
            fail("site-editor", "Easy mode needs the 'Show advanced settings' link")
        shot("site-editor-easy-light.png")
        modal_overflow("easy")
        pg.click("#hrpShowAdv")
        if pg.evaluate("document.querySelector('#httprpEditModal').dataset.mode") != "advanced" or pg.evaluate("localStorage.getItem('dunree_site_editor_mode')") != "advanced":
            fail("site-editor", "'Show advanced settings' must switch to Advanced and remember it")
        pg.reload(wait_until="networkidle")
        editor_open(host)
        if pg.evaluate("document.querySelector('#httprpEditModal').dataset.mode") != "advanced":
            fail("site-editor", "the chosen mode must be remembered per browser")
        if pg.locator("#httprpEditModal .hrp-sec.is-active .hrp-card:visible").count() < 3:
            fail("site-editor", "Advanced mode must show the cards of the open section")
        pg.click("#httprpEditModal #hrpTab-advanced")   # the Easy / Advanced switch lives in the tools of the Advanced tab
        pg.click("#hrpMode [data-value=easy]")
        editor_close()
        # a rule with advanced settings: Easy shows their cards and lists them
        api("/api/proxy/edit", {"type": "host", "rootname": host, "rate": "true", "ratenum": 30, "rateburst": 40, "forceHTTP11": "true", "blockCommonExploits": "true", "tags": "alpha,beta"})
        editor_open(host)
        pg.evaluate("HrpEditor.setMode('easy')")
        if not pg.is_visible("#hrpAdvNote"):
            fail("site-editor", "a rule with advanced settings must show the 'This rule has advanced settings' note in Easy mode")
        note = pg.inner_text("#hrpAdvNote")
        for w in ("Rate limit", "Compatibility", "Exploit", "Tags (2)"):
            if w not in note:
                fail("site-editor", f"the advanced-settings note does not list '{w}': {note!r}")
        shown = cards_shown()
        for need in ("ratelimit", "compat", "exploits", "tags"):
            if need not in shown:
                fail("site-editor", f"a non-default setting must never be hidden: the {need} card is not shown in Easy mode")
        shot("site-editor-easy-nondefault-light.png")
        pg.click("#hrpAdvNoteList button >> nth=0")
        if pg.evaluate("document.querySelector('#httprpEditModal').dataset.mode") != "advanced":
            fail("site-editor", "'Open in Advanced' of the note must switch to Advanced")
        editor_close()
        api("/api/proxy/edit", {"type": "host", "rootname": host, "rate": "false", "ratenum": 100, "forceHTTP11": "false", "blockCommonExploits": "false", "tags": ""})

        # ---------------------------------------------------------------- 4. the Save bar
        current["page"] = "site-editor/savebar"
        editor_open(host, 1200)
        pg.evaluate("HrpEditor.setMode('easy')")
        if pg.evaluate("HrpEditor.isDirty()") or pg.is_visible("#httprpEditModal .zx-savebar"):
            fail("site-editor", "a freshly opened editor must be clean (no false unsaved changes)")
        n0 = len([p for p in posts if "/api/proxy/edit" in p[1]])
        pg.click("#httprpEditModal #hrpTab-advanced")   # WebSocket sits on the Advanced tab
        pg.click("#httprpEditModal .EnableWebSocket + label")
        pg.wait_for_selector("#httprpEditModal .zx-savebar:visible", timeout=3000)
        if len([p for p in posts if "/api/proxy/edit" in p[1]]) != n0:
            fail("site-editor", "an edit must not be saved before the Save button is used")
        if "1 change not saved" not in pg.inner_text("#httprpEditModal .zx-savebar"):
            fail("site-editor", "the save bar must count the changed fields: " + pg.inner_text("#httprpEditModal .zx-savebar"))
        shot("site-editor-savebar-light.png")
        # closing with unsaved edits asks first
        pg.click("#httprpEditModalWrapper .httpProxyEditClosePC")
        pg.wait_for_timeout(400)
        if not pg.is_visible("#confirmBox") or not pg.is_visible("#httprpEditModal"):
            fail("site-editor", "the editor must refuse to close with unsaved changes")
        else:
            pg.click("#confirmBox .ui.red.button")  # keep editing
            pg.wait_for_timeout(300)
        # discard puts the field back and removes the bar
        pg.click("#httprpEditModal [data-zx-discard]")
        pg.wait_for_selector("#httprpEditModal .zx-savebar", state="hidden", timeout=3000)
        if not pg.is_checked("#httprpEditModal .EnableWebSocket"):
            fail("site-editor", "Discard must restore the WebSocket switch")
        # edit, change Protection in Easy mode, save once
        pg.click("#httprpEditModal #hrpTab-advanced")   # WebSocket sits on the Advanced tab
        pg.click("#httprpEditModal .EnableWebSocket + label")
        pg.click("#httprpEditModal #hrpTab-security")   # Easy shows the firewall as a switch (detection only); the Block choice is behind the disclosure under it
        pg.click("#httprpEditModal [data-sec-more]")
        pg.select_option("#hrpProt", "block")
        pg.wait_for_function("document.querySelector('#httprpEditModal .zx-savebar__count').textContent.startsWith('2 ')", timeout=3000)
        pg.click("#httprpEditModal [data-zx-save]")
        wait_saved("protection and WebSocket")
        d = detail(host)
        if d.get("DisableWebSocket") is not True:
            fail("site-editor", "the WebSocket switch was not saved")
        if d.get("WAFSource") != "block":
            fail("site-editor", f"Protection 'Block' must set the WAF source of the rule to block, got {d.get('WAFSource')!r}")
        if not any("/api/waf/endpoint/set" in p[1] and "source=block" in p[2] for p in posts):
            fail("site-editor", "Protection must use the existing WAF source API")
        pg.wait_for_timeout(2600)
        if pg.is_visible("#httprpEditModal .zx-savebar"):
            fail("site-editor", "the save bar must disappear after saving")
        # the live switch saves at once (and says so)
        pg.evaluate("HrpEditor.setMode('advanced')")
        pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=advanced]")
        n1 = len([p for p in posts if "/api/proxy/edit" in p[1]])
        pg.click("#httprpEditModal .DisableLogging + label")
        pg.wait_for_timeout(900)
        if len([p for p in posts if "/api/proxy/edit" in p[1]]) <= n1 or detail(host).get("DisableLogging") is not True:
            fail("site-editor", "the live logging switch must save at once")
        if pg.is_visible("#httprpEditModal .zx-savebar"):
            fail("site-editor", "a live switch must not leave the save bar open")
        pg.click("#httprpEditModal .DisableLogging + label")
        pg.wait_for_timeout(900)
        # TLS options and the certificate pick go through the same bar
        pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=security]")
        pg.click("#httprpEditModal .Tls_EnableLegacyCertificateMatching + label")
        pg.wait_for_selector("#httprpEditModal .zx-savebar:visible", timeout=3000)
        pg.click("#httprpEditModal [data-zx-save]")
        wait_saved("TLS option")
        if ((detail(host).get("TlsOptions") or {}).get("DisableLegacyCertificateMatching")) is not True:
            fail("site-editor", "the TLS option was not saved through the bar")
        pg.click("#httprpEditModal .Tls_EnableLegacyCertificateMatching + label")
        pg.click("#httprpEditModal [data-zx-save]")
        wait_saved("TLS option reset")
        # the Advanced access picker saves at once: that must not drop other unsaved edits from the bar
        pg.evaluate("HrpEditor.setMode('easy')")
        pg.click("#httprpEditModal #hrpTab-advanced")   # WebSocket sits on the Advanced tab
        pg.click("#httprpEditModal .EnableWebSocket + label")
        pg.wait_for_selector("#httprpEditModal .zx-savebar:visible", timeout=3000)
        pg.evaluate("updateAccessRuleNameUnderHost(%s, 'default')" % json.dumps(host))
        pg.wait_for_timeout(300)
        if not pg.evaluate("HrpEditor.isDirty()"):
            fail("site-editor", "picking an access rule must not clear other unsaved edits from the Save bar")
        pg.click("#httprpEditModal [data-zx-discard]")
        pg.wait_for_selector("#httprpEditModal .zx-savebar", state="hidden", timeout=3000)
        pg.evaluate("HrpEditor.setMode('advanced')")
        # no false prompt: browse around, then close
        pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=security]")
        pg.wait_for_timeout(800)
        pg.click("#httprpEditModalWrapper .httpProxyEditClosePC")
        pg.wait_for_selector("#httprpEditModal", state="hidden", timeout=5000)
        if pg.is_visible("#confirmBox"):
            fail("site-editor", "a clean editor must close without the unsaved-changes prompt")
            pg.evaluate("$('#confirmBox').hide()")
        api("/api/proxy/edit", {"type": "host", "rootname": host, "disableWebSocket": "false"})
        api("/api/waf/endpoint/set", {"rootname": host, "source": "inherit"})

        # ---------------------------------------------------------------- 5. app presets in the editor
        current["page"] = "site-editor/presets"
        editor_open(host)
        pg.click("#httprpEditModal #hrpTab-advanced")   # the presets button is in the tools of the Advanced tab
        pg.click("#hrpPresetBtn")
        pg.wait_for_selector("#hrpPresetModal .zxp-card", timeout=5000)
        cards = pg.locator("#hrpPresetModal .zxp-card").count()
        if cards < 12:
            fail("site-editor", f"the preset dialog lists only {cards} presets (expected at least 12)")
        pg.click("#hrpPresetModal .zxp-card:has-text('Grafana')")
        pg.wait_for_selector("#hrpPresetDetail table", timeout=5000)
        det = pg.inner_text("#hrpPresetDetail")
        for w in ("Uptime monitor URI", "/api/health", "WAF source", "detection_only", "Tags", "grafana", "A starting point, review it"):
            if w not in det:
                fail("site-editor", f"the preset preview lacks '{w}': {det[:300]!r}")
        before = detail(host)
        if any(p[1].endswith("/api/proxy/bulk") for p in posts[-3:]):
            fail("site-editor", "previewing a preset must not apply it")
        shot("site-editor-preset-light.png")
        theme(True)
        shot("site-editor-preset-dark.png")
        theme(False)
        pg.click("#hrpPresetApply")
        pg.wait_for_selector("#hrpPresetModal", state="hidden", timeout=6000)
        pg.wait_for_timeout(800)
        after = detail(host)
        if after.get("UptimeMonitorURI") != "/api/health" or "grafana" not in (after.get("Tags") or []) or after.get("WAFSource") != "detection_only":
            fail("site-editor", f"the preset was not applied: {after.get('UptimeMonitorURI')} {after.get('Tags')} {after.get('WAFSource')}")
        if after.get("ActiveOrigins") != before.get("ActiveOrigins") or after.get("RootOrMatchingDomain") != before.get("RootOrMatchingDomain") \
                or after.get("AuthenticationProvider") != before.get("AuthenticationProvider"):
            fail("site-editor", "a preset must never touch upstreams, domains or authentication")
        # applying again changes nothing; a rule is never weakened (block stays block)
        api("/api/waf/endpoint/set", {"rootname": host, "source": "block"})
        pg.evaluate("resyncProxyEditorConfig()")
        pg.wait_for_timeout(900)
        pg.click("#httprpEditModal #hrpTab-advanced")   # the presets button is in the tools of the Advanced tab
        pg.click("#hrpPresetBtn")
        pg.wait_for_selector("#hrpPresetModal .zxp-card", timeout=5000)
        pg.click("#hrpPresetModal .zxp-card:has-text('Grafana')")
        pg.wait_for_selector("#hrpPresetDetail", timeout=4000)
        pg.wait_for_timeout(800)
        if "Nothing would change" not in pg.inner_text("#hrpPresetDetail") or pg.is_enabled("#hrpPresetApply"):
            fail("site-editor", "a preset that is already applied (and must not weaken a stronger WAF source) must show 'Nothing would change': " + pg.inner_text("#hrpPresetDetail")[:200])
        pg.click("#hrpPresetModal .zxp-card:has-text('Strict admin panel')")
        pg.wait_for_selector("#hrpPresetDetail table", timeout=5000)
        if "does not turn on authentication" not in pg.inner_text("#hrpPresetDetail") and "no authentication provider" not in pg.inner_text("#hrpPresetDetail"):
            fail("site-editor", "the admin preset must say it does not set authentication")
        pg.click("#hrpPresetCancel")
        pg.wait_for_selector("#hrpPresetModal", state="hidden", timeout=4000)
        # with unsaved edits the preset must wait
        pg.evaluate("HrpEditor.setMode('easy')")
        pg.click("#httprpEditModal #hrpTab-advanced")   # WebSocket sits on the Advanced tab
        pg.click("#httprpEditModal .EnableWebSocket + label")
        pg.click("#httprpEditModal #hrpTab-advanced")   # the presets button is in the tools of the Advanced tab
        pg.click("#hrpPresetBtn")
        pg.wait_for_selector("#hrpPresetModal .zxp-card", timeout=5000)
        pg.click("#hrpPresetModal .zxp-card:has-text('WordPress')")
        pg.wait_for_selector("#hrpPresetDetail table", timeout=5000)
        if pg.is_enabled("#hrpPresetApply") or "unsaved changes" not in pg.inner_text("#hrpPresetDetail"):
            fail("site-editor", "Apply preset must be blocked while the editor has unsaved changes")
        pg.click("#hrpPresetCancel")
        pg.wait_for_selector("#hrpPresetModal", state="hidden", timeout=4000)
        pg.click("#httprpEditModal [data-zx-discard]")
        editor_close()

        # new rule dialog: "Start from an app preset"
        pg.evaluate("openNewRuleDialog()")
        pg.wait_for_selector("#newRuleModal", state="visible", timeout=5000)
        if pg.evaluate("document.getElementById('nrPresetField').open"):
            fail("site-editor", "the app preset section of the New proxy rule dialog must start collapsed (the dialog must not grow)")
        pg.click("#nrPresetLabel")  # the summary opens the section
        pg.wait_for_selector("#nrPresetGrid .nrTpl", timeout=5000)
        dlg = pg.evaluate("(() => { const m = document.querySelector('#newRuleModal').getBoundingClientRect(); return [m.top, m.bottom, innerHeight]; })()")
        if dlg[0] < -1 or dlg[1] > dlg[2] + 1:
            fail("site-editor", f"the New proxy rule dialog does not fit the window ({dlg})")
        if pg.locator("#nrPresetGrid .nrTpl").count() < 12 or "app preset" not in pg.inner_text("#nrPresetField").lower():
            fail("site-editor", "the New proxy rule dialog must offer 'Start from an app preset'")
        pg.fill("#nrDomain", "se-new.smoke.invalid")
        pg.fill("#nrUpstream", "127.0.0.1:9")
        pg.click("#nrPresetGrid .nrTpl:has-text('WordPress')")
        pg.wait_for_selector("#nrPresetDetail table", timeout=5000)
        if "wordpress" not in pg.inner_text("#nrPresetDetail").lower():
            fail("site-editor", "the New proxy rule dialog must preview what the preset sets")
        shot("site-editor-newrule-preset-light.png")
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.wait_for_timeout(300)
        shot("site-editor-newrule-preset-mobile.png")
        check_horizontal(pg, "new rule dialog with presets (390px)")
        pg.set_viewport_size({"width": 1366, "height": 900})
        pg.click("#nrCreate")
        pg.wait_for_selector("#newRuleModal", state="hidden", timeout=8000)
        pg.wait_for_timeout(800)
        created = detail("se-new.smoke.invalid")
        if "wordpress" not in (created.get("Tags") or []) or created.get("WAFSource") != "detection_only":
            fail("site-editor", f"the rule created from the WordPress preset lacks its settings: {created.get('Tags')} {created.get('WAFSource')}")
        api("/api/proxy/del", {"ep": "se-new.smoke.invalid"})

        # ---------------------------------------------------------------- 6. hostile names
        current["page"] = "site-editor/xss"
        r = api("/api/proxy/add", {"type": "host", "rootname": evil, "ep": "127.0.0.1:9", "tls": "false", "tlsval": "false", "bypassGlobalTLS": "false"})
        if isinstance(r, dict) and r.get("error"):
            print("  note: the server refused the hostile host name, XSS check limited to static review:", r.get("error"))
        else:
            api("/api/proxy/edit", {"type": "host", "rootname": evil, "tags": evil_tag})
            pg.evaluate("window.__xss = undefined")
            editor_open(evil, 1500)
            for mode in ("easy", "advanced"):
                pg.evaluate("m => HrpEditor.setMode(m)", mode)
                for sec in ("general", "upstreams", "security", "limits", "advanced"):
                    pg.evaluate("s => HrpEditor.show(s)", sec)
                    pg.wait_for_timeout(120)
            pg.click("#httprpEditModal #hrpTab-advanced")   # the presets button is in the tools of the Advanced tab
            pg.click("#hrpPresetBtn")
            pg.wait_for_selector("#hrpPresetModal .zxp-card", timeout=5000)
            pg.wait_for_timeout(500)
            if pg.evaluate("window.__xss") is not None:
                fail("site-editor", "XSS: markup in a host name or tag was executed")
            if pg.locator("#httprpEditModal img, #hrpPresetModal img").count():
                fail("site-editor", "XSS: markup in a host name was rendered as an element")
            if "<img" not in pg.inner_text("#hrpTitleHost"):
                fail("site-editor", "the hostile host name must be shown literally in the dialog title")
            if "<img" not in pg.inner_text("#hrpPresetFor"):
                fail("site-editor", "the hostile host name must be shown literally in the preset dialog")
            pg.click("#hrpPresetCancel")
            pg.wait_for_selector("#hrpPresetModal", state="hidden", timeout=4000)
            editor_close()
            api("/api/proxy/del", {"ep": evil})

        # ---------------------------------------------------------------- 7. light, dark, 390px
        current["page"] = "site-editor/shots"
        editor_open(host)
        for dark in (False, True):
            theme(dark)
            tag = "dark" if dark else "light"
            pg.evaluate("HrpEditor.setMode('easy')")
            shot(f"site-editor-easy-{tag}.png")
            pg.evaluate("HrpEditor.setMode('advanced')")
            for sec in ("general", "security", "tls", "advanced"):
                pg.evaluate("s => HrpEditor.show(s)", sec)
                pg.wait_for_timeout(250)
                shot(f"site-editor-{sec}-{tag}.png")
                modal_overflow(f"{sec} {tag}")
        theme(False)
        pg.set_viewport_size({"width": 390, "height": 800})
        pg.wait_for_timeout(500)
        for mode in ("easy", "advanced"):
            pg.evaluate("m => HrpEditor.setMode(m)", mode)
            for sec in (("general", "security") if mode == "advanced" else ("general",)):
                pg.evaluate("s => HrpEditor.show(s)", sec)
                pg.wait_for_timeout(250)
                shot(f"site-editor-{mode}-{sec}-mobile.png")
                modal_overflow(f"{mode} {sec} 390px")
        if pg.evaluate("document.querySelector('#httprpEditModal .httpProxyEditCloseMobile').offsetParent === null"):
            fail("site-editor", "the close button must be visible on a phone")
        pg.set_viewport_size({"width": 1366, "height": 900})
        editor_close()
    except Exception as ex:
        fail("site-editor", f"scenario failed: {' '.join(str(ex).split()[:40])}")
        pg.screenshot(path=out("site-editor-failure.png"))
    finally:
        for h in (host, evil, "se-new.smoke.invalid"):
            api("/api/proxy/del", {"ep": h})
        pg.evaluate("localStorage.removeItem('dunree_site_editor_mode')")
        try:
            pg.evaluate("window.resetEditorDirty && window.resetEditorDirty()")
            pg.evaluate("$('#confirmBox').hide()")
        except Exception:
            pass
def rules_scenario(pg, ctx):
    """Security rules builder (tools/ui-smoke/rules_smoke.py)"""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from rules_smoke import rules_ui
    rules_ui(pg, ctx, {"fail": fail, "current": current, "settle": settle, "check_horizontal": check_horizontal, "out": args.out, "allow": allow})

exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "consistency_smoke.py")).read(), "consistency_smoke.py", "exec"))  # defines consistency_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "sites_smoke.py")).read(), "sites_smoke.py", "exec"))  # defines sites_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "securityfix_smoke.py")).read(), "securityfix_smoke.py", "exec"))  # defines securityfix_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs_traffic_smoke.py")).read(), "certs_traffic_smoke.py", "exec"))  # defines certs_traffic_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "central_captcha_smoke.py")).read(), "central_captcha_smoke.py", "exec"))  # defines central_captcha_ui


def network_system_ui(pg, ctx):
    """Network and System pages: every bug of the ux-fix-network-system audit (docs: PR description) must stay fixed.

    Each block names the audit issue it guards. With NETSYS_AFTER_DIR set the screenshots are written there as
    ISSUE-<name>-after.png (next to the original audit screenshots); otherwise into the normal output directory.
    """
    after = os.environ.get("NETSYS_AFTER_DIR", "")

    def shot(issue, full=False):
        pg.screenshot(path=os.path.join(after or args.out, f"ISSUE-{issue}-after.png"), full_page=full)

    dialogs = []
    pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))

    def api(method, url, data=None):
        return pg.evaluate("""([m, u, d]) => new Promise(res => $.ajax({url: u, method: m, data: d,
            headers: {'X-CSRF-Token': document.getElementsByTagName('meta')['zoraxy.csrf.Token'].getAttribute('content')},
            success: r => res({ok: true, body: r}), error: x => res({ok: false, status: x.status, body: x.responseText})}))""", [method, url, data or {}])

    def toast_text():
        return pg.evaluate("[...document.querySelectorAll('#messageBox, .zx-toast')].filter(e => getComputedStyle(e).display !== 'none').map(e => e.innerText).join(' | ')")

    def wait_msgbox(sub, timeout=6000):
        pg.wait_for_function("s => { const b = document.getElementById('messageBox'); return b && getComputedStyle(b).display !== 'none' && b.innerText.toLowerCase().includes(s) }", arg=sub.lower(), timeout=timeout)

    def theme_light():
        if pg.evaluate("document.body.classList.contains('darkTheme')"):
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)

    def go(tab, ms=900):
        pg.evaluate("t => openTabById(t)", tab)
        settle(pg, ms)

    theme_light()
    pg.set_viewport_size({"width": 1366, "height": 1000})
    admin_port = pg.evaluate("location.port")
    try:
        _network_system_body(pg, ctx, args, after, shot, dialogs, api, toast_text, wait_msgbox, go, admin_port)
    except Exception as ex:   # a scenario step that timed out is a failure of that step, not a crashed run
        fail("netsys", f"scenario aborted: {' '.join(str(ex).split()[:40])} | toasts: {toast_text()!r} | page: {pg.evaluate('location.hash')}")
        pg.screenshot(path=os.path.join(args.out, "netsys-failure.png"))
    theme_light()
    pg.set_viewport_size({"width": 1366, "height": 800})


def _network_system_body(pg, ctx, args, after, shot, dialogs, api, toast_text, wait_msgbox, go, admin_port):

    # ================= Static Web Server: port change on a fresh install (nil pointer panic) ==========    current["page"] = "netsys/webserv"
    go("webserv")
    for bad in ("0", "99999", "-1", "abc"):
        r = api("POST", "/api/webserv/setPort", {"port": bad})
        if not r["ok"] or not isinstance(r["body"], dict) or not r["body"].get("error"):
            fail("webserv", f"setPort {bad!r} must answer a JSON error, got {r}")
    original_port = pg.input_value("#webserv_listenPort")
    pg.fill("#webserv_listenPort", "99999")
    pg.keyboard.press("Tab")
    wait_msgbox("invalid port")
    pg.wait_for_timeout(900)
    if pg.input_value("#webserv_listenPort") != original_port:
        fail("webserv", f"the field must go back to the saved port after a refused change, shows {pg.input_value('#webserv_listenPort')!r}")
    shot("staticwebserver-change-port-fresh-install-empty-response-nil-panic")
    if "Advance Settings" in pg.inner_text("#webserv") or "that serve html" in pg.inner_text("#webserv") or "do not contains" in pg.inner_text("#webserv"):
        fail("text", "Static Web Server still has the old wording")
    r = api("POST", "/api/webserv/setPort", {"port": "29250"})
    if not r["ok"] or (isinstance(r["body"], dict) and r["body"].get("error") and "panic" in str(r["body"])):
        fail("webserv", f"a valid port change must not crash: {r}")
    api("POST", "/api/webserv/setPort", {"port": original_port})

    # ================= Listeners =================
    current["page"] = "netsys/listeners"
    go("globalsettings", 1200)
    pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=ports]")   # the page remembers the view it was left on
    # proxy port equal to the management port: refused, not "Saved"
    r = api("POST", "/api/proxy/setIncoming", {"incoming": admin_port})
    if not r["ok"] or not isinstance(r["body"], dict) or "management" not in str(r["body"].get("error", "")):
        fail("listeners", f"the proxy port must be refused when it equals the management port: {r}")
    pg.fill("#incomingPort", admin_port)
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').classList.contains('is-error')", timeout=8000)
    if "management interface" not in pg.inner_text("#globalsettings .zx-savebar"):
        fail("listeners", "save bar must explain that the port belongs to the management interface: " + pg.inner_text("#globalsettings .zx-savebar"))
    if pg.evaluate("$.get('/api/proxy/status')")["Option"]["Port"] == int(admin_port):
        fail("listeners", "the proxy port was changed to the management port")
    shot("listeners-proxy-port-equals-admin-port-says-Saved")
    pg.click("#globalsettings [data-zx-discard]")
    pg.wait_for_timeout(300)

    # error toast must not cover the Save bar buttons
    pg.fill("#incomingPort", "0")
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').classList.contains('is-error')", timeout=5000)
    wait_msgbox("invalid incoming port")
    ov = pg.evaluate("""() => { const t = document.getElementById('messageBox').getBoundingClientRect();
        return [...document.querySelectorAll('#globalsettings .zx-savebar button')].filter(b => b.offsetParent !== null).map(b => {
            const r = b.getBoundingClientRect(); return !(r.right <= t.left || r.left >= t.right || r.bottom <= t.top || r.top >= t.bottom) }).some(x => x) }""")
    if ov:
        fail("layout", "the error toast covers the Save bar buttons")
    shot("listeners-error-toast-covers-savebar-buttons")
    pg.click("#globalsettings [data-zx-discard]")
    pg.wait_for_timeout(300)

    # duplicate identical toasts are replaced, not stacked
    pg.evaluate("for (let i = 0; i < 3; i++) { ZxUI.toast('Dedup check', {type: 'success'}); }")
    if pg.locator(".zx-toast:has-text('Dedup check')").count() != 1:
        fail("toast", f"three identical toasts must show once, found {pg.locator('.zx-toast:has-text(\"Dedup check\")').count()}")

    # timeouts: absurd values and decimals refused (the numeric field keeps what was typed)
    if not pg.is_visible("#readHeaderTimeoutInput"):
        pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=timeouts]")
        pg.wait_for_timeout(500)
    before = pg.evaluate("$.get('/api/proxy/timeouts')")
    for bad in ("99999999999", "1.5"):
        pg.fill("#readHeaderTimeoutInput", bad)
        pg.click("#globalsettings [data-zx-save]")
        pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').classList.contains('is-error')", timeout=5000)
        if "whole seconds" not in pg.inner_text("#globalsettings .zx-savebar"):
            fail("listeners", f"timeout {bad} must be refused with a clear message: {pg.inner_text('#globalsettings .zx-savebar')!r}")
        if pg.evaluate("$.get('/api/proxy/timeouts')")["readHeaderTimeout"] != before["readHeaderTimeout"]:
            fail("listeners", f"timeout {bad} was stored")
    r = api("POST", "/api/proxy/timeouts", {"readHeaderTimeout": "99999999999", "writeTimeout": "0", "idleTimeout": "0"})
    if not isinstance(r["body"], dict) or not r["body"].get("error"):
        fail("listeners", f"the server must refuse an absurd timeout too: {r}")
    # TLS version applies at once: labelled, and the toast says so while the bar still has unsaved fields
    pg.fill("#readHeaderTimeoutInput", "1.5")
    pg.click("#globalsettings [data-zx-save]")
    pg.wait_for_function("document.querySelector('#globalsettings .zx-savebar').classList.contains('is-error')", timeout=5000)
    badges = pg.evaluate("[...document.querySelectorAll('#globalsettings .ingressLiveBadge')].map(e => e.textContent)")   # all views, shown or not
    # the switches are staged now: only the TLS versions and ciphers card still applies at once, every other section says Save
    if sum("immediately" in b for b in badges) < 1 or sum("Save" in b for b in badges) < 5:
        fail("listeners", f"live vs Save bar sections must be labelled: {badges}")
    tls_before = pg.evaluate("$.get('/api/cert/tlsMinVersion')")
    pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=tls]")   # one view of the page at a time
    pg.locator("#tlsVersionSlider button[data-version='1.0']").click()
    wait_msgbox("minimum tls version set to 1.0")
    if "Insecure" not in pg.inner_text("#tlsVersionHint"):
        fail("listeners", "TLS 1.0 needs a strong warning, got: " + pg.inner_text("#tlsVersionHint"))
    shot("listeners-TLS-version-applies-immediately-while-savebar-says-Not-saved")
    pg.locator(f"#tlsVersionSlider button[data-version='{tls_before}']").click()
    pg.wait_for_timeout(500)
    shot("listeners-timeout-99999999999-accepted-saved")
    pg.click("#globalsettings [data-zx-discard]")
    pg.wait_for_timeout(300)
    # HTTP listener address: inline validation
    pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=ports]")   # one view of the page at a time
    pg.fill("#httpListenAddrInput", "abc")
    pg.wait_for_timeout(200)
    if not pg.is_visible("#httpListenAddrErr"):
        fail("listeners", "an invalid HTTP listener address needs an inline error")
    pg.click("#globalsettings [data-zx-discard]")
    # typo "Advance Settings" on every page that has the accordion
    for tab in ("globalsettings", "httprp", "redirectset", "access", "vdir", "status", "rules"):
        go(tab, 500)
        if re.search(r"Advance\b(?!d)", pg.inner_text("#" + tab)):
            fail("text", f"{tab}: 'Advance Settings' typo is back")
    go("globalsettings", 600)
    pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=tls]") if not pg.is_visible("#tlsVersionSlider") else None
    pg.wait_for_timeout(400)
    shot("listeners-typo-Advance-Settings")

    # ================= Network Tools =================
    current["page"] = "netsys/networktool"
    go("networktool")
    if "cluster nodes" in pg.inner_text("#networktool"):
        fail("text", "the Network Tools subtitle still talks about cluster nodes")
    crumb = pg.evaluate("document.querySelector('#networktool .zx-page-header__crumbs').getBoundingClientRect().left")
    title = pg.evaluate("document.querySelector('#networktool .zx-page-header__title').getBoundingClientRect().left")
    if abs(crumb - title) > 2:
        fail("layout", f"Network Tools heading is not aligned with the breadcrumb ({title} vs {crumb})")
    shot("networktools-misleading-subtitle-cluster-nodes-and-misaligned")
    # the console (design v2): one target field, the tool is the section; no dead buttons
    pg.evaluate("ntConsole.open('trace')")
    pg.fill("#ntTarget", "")
    pg.click("#ntRunBtn")
    pg.wait_for_function("document.getElementById('ntTarget').closest('.zx-field').classList.contains('is-invalid')", timeout=3000)
    if pg.evaluate("document.activeElement.id") != "ntTarget":
        fail("netools", "an empty traceroute target must focus the field")
    shot("networktools-traceroute-empty-target-no-feedback")
    pg.evaluate("ntConsole.open('ping')")
    pg.fill("#ntTarget", "no-such-host.invalid")
    pg.click("#ntRunBtn")
    pg.wait_for_function("document.getElementById('ntResult').innerText.toLowerCase().includes('cannot resolve')", timeout=20000)
    if "Reply from :" in pg.inner_text("#ntResult"):
        fail("netools", "ping of an unresolvable host must not print empty replies")
    pg.evaluate("ntConsole.open('trace')")
    pg.fill("#ntTarget", "127.0.0.1")
    pg.click("#ntRunBtn")
    pg.wait_for_selector("#ntResActions:not([hidden])", state="attached", timeout=40000)
    res = pg.inner_text("#ntResult")
    if "not permitted" in res and "CAP_NET_RAW" not in res:
        fail("netools", "the raw ICMP error needs the CAP_NET_RAW hint: " + res)
    shot("networktools-traceroute-raw-go-ICMP-error-toast")
    if pg.locator("#ntRuns .ntRunItem").count() < 2:
        fail("netools", "the recent runs list must show the runs just made")
    pg.evaluate("ntConsole.open('whois')")
    pg.fill("#ntTarget", "")
    pg.click("#ntRunBtn")
    pg.wait_for_function("document.getElementById('ntTarget').closest('.zx-field').classList.contains('is-invalid')", timeout=3000)
    # forward proxy port
    pg.evaluate("ntConsole.open('fwd')")
    pg.wait_for_timeout(400)
    fwd_before = pg.evaluate("$.get('/api/tools/fwdproxy/port')")
    for bad in ("99999", admin_port, ""):
        pg.fill("#forwardProxyPort", bad)
        pg.click("#forwardProxyPortSave")
        pg.wait_for_timeout(900)
        t = toast_text()
        if "updated" in t.lower() and "invalid" not in t.lower():
            fail("fwdproxy", f"forward proxy port {bad!r} must not report 'updated': {t!r}")
        if pg.evaluate("$.get('/api/tools/fwdproxy/port')") != fwd_before:
            fail("fwdproxy", f"forward proxy port {bad!r} was stored")
    r = api("POST", "/api/tools/fwdproxy/port", {"port": admin_port})
    if not isinstance(r["body"], dict) or not r["body"].get("error"):
        fail("fwdproxy", f"the server must refuse the management port as forward proxy port: {r}")
    pg.fill("#forwardProxyPort", "99999")
    pg.click("#forwardProxyPortSave")
    wait_msgbox("invalid port")
    shot("networktools-forward-proxy-port-99999-says-updated")
    # diagnostics
    pg.evaluate("ntConsole.open('http')")
    pg.wait_for_timeout(400)
    pg.fill("#ntTarget", args.url + "/")
    pg.click("#ntRunBtn")
    pg.wait_for_selector("#diagHttpResult", state="visible", timeout=15000)
    pg.fill("#ntTarget", "javascript:alert(1)")
    pg.click("#ntRunBtn")
    # refused in the browser: an error at the field, nothing sent, and the previous result is gone
    pg.wait_for_function("document.getElementById('ntTarget').closest('.zx-field').classList.contains('is-invalid')", timeout=8000)
    if pg.locator("#diagHttpResult").count():
        fail("netools", "a refused URL must not leave the previous HTTP result visible")
    shot("networktools-diagnostics-http-invalid-url-leaves-stale-result")
    pg.evaluate("ntConsole.open('dns')")
    pg.fill("#ntTarget", "")
    pg.click("#ntRunBtn")
    pg.wait_for_function("document.getElementById('ntTarget').closest('.zx-field').classList.contains('is-invalid')", timeout=3000)
    if pg.evaluate("document.activeElement.id") != "ntTarget":
        fail("netools", "an empty DNS host must focus the field")
    shot("networktools-diagnostics-dns-empty-host-no-feedback")
    pg.fill("#ntTarget", "no-such-host.invalid")
    pg.click("#ntRunBtn")
    pg.wait_for_selector("#diagDnsNote, #diagDnsResult", timeout=30000)
    if pg.locator("#diagDnsResult").count() and not pg.locator("#diagDnsNote").count():
        fail("netools", "six 'no records' rows are not an answer")
    if not pg.is_visible("#ntCopyBtn"):
        fail("netools", "a result needs its Copy result button")
    # DNS responder: negative TTL
    pg.evaluate("ntConsole.open('dnsr')")
    pg.wait_for_selector("#dnsrTtl", state="visible", timeout=5000)
    pg.fill("#dnsrTtl", "-1")
    pg.click("#dnsrSave")
    wait_msgbox("must be a whole number")
    if "valid JSON" in toast_text():
        fail("dnsresponder", "a negative TTL must not be reported as invalid JSON")
    cfg = pg.evaluate("$.get('/api/tools/dnsresponder')")["config"]
    cfg["ttl"] = -1
    r = api("POST", "/api/tools/dnsresponder", {"config": json.dumps(cfg)})
    if not isinstance(r["body"], dict) or "valid JSON" in str(r["body"]) or "ttl" not in str(r["body"]).lower():
        fail("dnsresponder", f"the server must name the ttl field for a negative TTL: {r}")
    shot("networktools-dnsresponder-negative-ttl-says-not-valid-JSON")
    pg.fill("#dnsrTtl", "60")
    # mDNS popup: no missing script, no console error
    pop = ctx.new_page()
    popup_bad = []
    pop.on("response", lambda r: r.status >= 400 and popup_bad.append(f"{r.status} {r.url}"))
    pop.on("console", lambda m: m.type == "error" and popup_bad.append("console: " + m.text))
    pop.on("pageerror", lambda e: popup_bad.append("pageerror: " + str(e)))
    pop.set_viewport_size({"width": 1000, "height": 640})
    pop.goto(args.url + "/tools/mdns.html", wait_until="networkidle")
    pop.wait_for_timeout(800)
    if popup_bad:
        fail("mdns-popup", f"the mDNS popup raised errors: {popup_bad}")
    rows = pop.locator("#mdns-hosts tbody tr td:first-child").all_inner_texts()
    if len(rows) != len(set(rows)):
        fail("mdns-popup", f"two rows look identical (the port must tell services of one host apart): {rows}")
    pop.screenshot(path=os.path.join(after or args.out, "ISSUE-networktools-mdns-popup-404-ao_module-after.png"))
    pop.close()
    # 390px: Network Tools has a sectioned navigation (one select on phones); the Utilities tab bar scrolls and shows a cue
    pg.set_viewport_size({"width": 390, "height": 800})
    go("networktool", 700)
    pick = pg.evaluate("""() => { const p = document.querySelector('#ntNav .zx-sectionnav__picker select'); const it = document.querySelector('#ntNav .zx-sectionnav__item');
        return {picker: !!p && p.offsetParent !== null, items: !!it && it.offsetParent !== null, options: p ? p.options.length : 0} }""")
    if not pick["picker"] or pick["items"] or pick["options"] < 13:
        fail("overflow", f"Network Tools: the sections must be one select at 390px: {pick}")
    check_horizontal(pg, "Network Tools 390")
    pg.select_option("#ntNav .zx-sectionnav__picker select", "ping")
    pg.evaluate("$('#messageBox').stop(true, true).hide(); window.scrollTo(0, 0)")
    pg.wait_for_timeout(300)
    if not pg.is_visible("#ntRunBtn"):
        fail("netools", "choosing Ping in the section select must show the console")
    shot("networktools-390-tabs-cut-off")
    for tab, label in (("utils", "Utilities"),):
        # Utilities is a sectioned page since design v2: at 390px the sections are one select, not a tab bar that scrolls sideways
        go(tab, 700)
        pick = pg.evaluate("""() => { const n = document.querySelector('#utNav'), s = n.querySelector('.zx-sectionnav__picker select');
            return {select: !!s && s.offsetParent !== null, options: s ? s.options.length : 0, items: [...n.querySelectorAll('.zx-sectionnav__item')].filter(b => b.offsetParent !== null).length} }""")
        if not pick["select"] or pick["options"] < 8 or pick["items"]:
            fail("overflow", f"{label}: the sections must be one select at 390px: {pick}")
        check_horizontal(pg, f"{label} 390")
        pg.select_option("#utNav .zx-sectionnav__picker select", "logs")
        pg.wait_for_timeout(300)
        if not pg.is_visible("#logRotationEnabled"):
            fail("utils", "choosing Logs in the section select must show log rotation")
        check_horizontal(pg, f"{label} 390 Logs")
        pg.select_option("#utNav .zx-sectionnav__picker select", "overview")
    pg.set_viewport_size({"width": 1366, "height": 1000})

    # ================= Tunnels (zrok) and ECH =================
    current["page"] = "netsys/zrok"
    go("zrok", 1200)
    box = pg.evaluate("""() => { const p = document.querySelector('#zrokPanel').getBoundingClientRect(), c = document.querySelector('#zrokPanel .zx-card').getBoundingClientRect(),
        pill = document.getElementById('zkPill').getBoundingClientRect(); return {gap: c.left - p.left, pillGap: p.right - pill.right} }""")
    if box["gap"] < 16 or box["pillGap"] < 16:
        fail("layout", f"zrok cards/pill are flush to the panel edge: {box}")
    pg.evaluate("window.scrollTo(0, 0)")
    shot("zrok-and-ech-cards-flush-to-panel-edge-inconsistent-gutter")
    if pg.locator("#zkDisable").is_enabled():
        fail("zrok", "Disable environment must be off while the environment is not enabled")
    has_token = pg.evaluate("fetch('/api/zrok/status').then(r => r.json()).then(d => !!d.TokenSet)")
    if pg.locator("#zkClearToken").is_enabled() != has_token:
        fail("zrok", f"Forget token must be enabled exactly when a token is stored (token stored: {has_token})")
    if args.zrok_fake:
        pg.evaluate("document.getElementById('zkAdvanced').open = true")
        pg.fill("#zkBin", args.zrok_fake)
        pg.click("#zkSaveSettings")
        pg.wait_for_function("document.getElementById('zkInstall').style.display == 'none'", timeout=8000)
        pg.fill("#zkToken", "netsysToken123")
        pg.click("#zkEnable")
        pg.wait_for_selector("#zkEnableResult .zkBanner.good", timeout=15000)
        pg.wait_for_function("!document.getElementById('zkClearToken').disabled", timeout=5000)
        pg.click("#zkClearToken")
        pg.wait_for_selector("#zkConfirm", state="visible")
        pg.click("#zkRefresh")        # doing something else closes the open question
        pg.wait_for_timeout(300)
        if pg.is_visible("#zkConfirm"):
            fail("zrok", "the 'Forget the stored token?' panel stays open after the user moved on")
        pg.click("#zkClearToken")
        pg.wait_for_selector("#zkConfirm", state="visible")
        pg.fill("#zkName", "x")       # typing in the tunnel form closes it too
        pg.wait_for_timeout(300)
        if pg.is_visible("#zkConfirm"):
            fail("zrok", "the confirm panel stays open while the tunnel form is used")
        shot("zrok-forget-token-confirm-stays-open-after-enable")
        pg.fill("#zkName", "")
        pg.click("#zkDisable")
        pg.click("#zkConfirmYes")
        pg.wait_for_function("document.getElementById('zkPill').innerText.includes('not enabled')", timeout=15000)
        pg.click("#zkClearToken")
        pg.click("#zkConfirmYes")
        pg.wait_for_function("document.getElementById('zkClearToken').disabled", timeout=8000)
        pg.evaluate("document.getElementById('zkAdvanced').open = true")
        pg.fill("#zkBin", "")
        pg.click("#zkSaveSettings")
        pg.wait_for_timeout(600)
        if pg.is_visible("#zkEnableResult"):
            fail("zrok", "the 'Environment enabled' banner stays after the environment was disabled")
    current["page"] = "netsys/ech"
    go("ech", 1200)
    box = pg.evaluate("""() => { const p = document.querySelector('#echPanel').getBoundingClientRect(), c = document.querySelector('#echPanel .zx-card').getBoundingClientRect(),
        pill = document.getElementById('echStatePill').getBoundingClientRect(); return {gap: c.left - p.left, pillGap: p.right - pill.right} }""")
    if box["gap"] < 16 or box["pillGap"] < 16:
        fail("layout", f"ECH cards/pill are flush to the panel edge: {box}")
    if pg.locator("#echPrereq .echChip.bad:has-text('Public name missing')").count():
        fail("ech", "'Public name missing' must not be an error while ECH is disabled")
    pg.fill("#echMaxName", "999")   # refused by the server with the raw lower case message "max name length must be 1-255"
    pg.click("#echSave")
    pg.wait_for_function("document.getElementById('echNoticeText').offsetParent !== null && /max name length/i.test(document.getElementById('echNoticeText').innerText)", timeout=8000)
    notice = pg.inner_text("#echNoticeText").strip()
    if not notice or not notice[0].isupper():
        fail("ech", f"the inline notice must start with a capital letter, got {notice!r}")
    r = api("POST", "/api/ech/settings", {"enabled": "true", "publicname": "münchen.example.com"})
    if not isinstance(r["body"], dict) or "punycode" not in str(r["body"]):
        fail("ech", f"a non-ASCII public name must hint at punycode: {r}")
    shot("ech-inline-notice-lowercase-vs-capitalised-toast")
    go("ech", 400)

    # ================= Utilities =================
    current["page"] = "netsys/utils"
    go("utils", 1000)
    if not pg.is_visible("#utOvVersion") or pg.inner_text("#utOvVersion").strip() in ("", "-"):
        fail("utils", "Utilities must open on its Overview with the running version")
    pg.dispatch_event("#utNav [data-zx-section=info]", "click")
    pg.wait_for_timeout(600)
    boot = pg.inner_text("#dunreeinfo .boottime")
    if "1970" in boot or boot.strip() == "":
        fail("utils", f"Running Since shows epoch zero: {boot!r}")
    if pg.inner_text("#dunreeinfo .uuid").strip() == "Unauthorized":
        fail("utils", "Host UUID says Unauthorized under -noauth")
    pg.locator("#dunreeinfo").scroll_into_view_if_needed()
    shot("utilities-system-running-since-1-Jan-1970")
    pg.dispatch_event("#utNav [data-zx-section=calc]", "click")
    pg.wait_for_timeout(400)
    pg.fill("#startIpInput", "::1")
    pg.fill("#endIpInput", "::ffff")
    pg.click("#utilsPage [data-pane=calc] button:has-text('Convert') >> nth=0")
    pg.wait_for_function("document.getElementById('cidrOutput').innerText.includes('CIDR:')", timeout=5000)
    txt = pg.inner_text("#cidrOutput")
    if "0.0.0.0" in txt or "/128" not in txt:
        fail("utils", f"IPv6 range to CIDR is wrong: {txt!r}")
    pg.fill("#cidrInput", "::/0")
    pg.click("#cidrInput + button")
    pg.wait_for_function("document.getElementById('ipRangeOutput').innerText.includes('End IP')", timeout=5000)
    txt = pg.inner_text("#ipRangeOutput")
    if "255.255.255.255" in txt or "ffff" not in txt.lower():
        fail("utils", f"'::/0' must give an IPv6 range: {txt!r}")
    for bad in ("abc", "10.0.0.0/33", ""):
        pg.fill("#cidrInput", bad)
        pg.click("#cidrInput + button")
        pg.wait_for_timeout(800)
        txt = pg.inner_text("#ipRangeOutput")
        if "false" in txt or "0.0.0.0" in txt or "End IP" in txt:
            fail("utils", f"CIDR {bad!r} must give an error, not a bogus range: {txt!r}")
    shot("utilities-toolbox-ipv6-converter-wrong-and-End-IP-false")
    pg.dispatch_event("#utNav [data-zx-section=network]", "click")   # the Geo-IP lookup sits with the Geo-IP database
    pg.wait_for_timeout(400)
    pg.fill("#geoipInput", "999.1.1.1")
    pg.click("#geoipInput + button")
    pg.wait_for_function("document.getElementById('geoipError').offsetParent !== null", timeout=5000)
    if pg.is_visible("#geoipResult"):
        fail("utils", "Geo-IP lookup of an invalid address must not show a result table")
    shot("utilities-toolbox-geoip-invalid-ip-no-error")
    # the destructive actions live in one place, and the account menu / palette shortcuts still reach their section
    pg.dispatch_event("#utNav [data-zx-section=danger]", "click")
    pg.wait_for_timeout(300)
    if not pg.is_visible("#utilsPage .zx-card--danger button:has-text('Reset all statistics')"):
        fail("utils", "Reset all statistics must be in the Danger zone section")
    pg.evaluate("document.querySelector('#utilsPage b[data-ut-go=backup]').classList.add('zx-flash')")   # what the palette does to its target
    pg.wait_for_timeout(300)
    if not pg.is_visible("#utConfigToolsBtn"):
        fail("utils", "the palette entry 'Backup and restore' must open the Backup & restore section")
    pg.evaluate("ZxUtils.go('overview')")

    # ================= API tokens =================
    current["page"] = "netsys/apitokens"
    go("apitokens")
    rows_before = pg.locator("#atRows > tr.at-row").count()
    pg.fill("#atName", "netsys")
    pg.fill("#atDays", "-5")
    pg.click("#apiTokensPage button:has-text('Create token')")
    pg.wait_for_selector("#atFormError", state="visible", timeout=3000)
    if pg.evaluate("document.querySelector('#atReveal').hidden") is not True or pg.locator("#atRows > tr.at-row").count() != rows_before:
        fail("apitokens", "a negative expiry must not create a token")
    pg.fill("#atDays", "")
    pg.fill("#atCidrs", "not-a-cidr")
    pg.click("#apiTokensPage button:has-text('Create token')")
    pg.wait_for_function("document.getElementById('atFormError').innerText.includes('not-a-cidr')", timeout=3000)
    shot("apitokens-invalid-cidr-generic-HTTP-400-message")
    pg.fill("#atCidrs", "")
    pg.fill("#atName", "x" * 64)
    pg.fill("#atDays", "30")
    pg.click("#apiTokensPage button:has-text('Create token')")
    # the token is shown once, in the page (copy-once reveal), and is gone after "I have saved it"
    pg.wait_for_selector("#atReveal:not([hidden])", timeout=8000)
    shown = pg.inner_text("#atTokenValue").strip()
    if len(shown) < 20:
        fail("apitokens", f"the new token must be shown once after creating it: {shown!r}")
    shot("apitokens-copy-once-reveal")
    pg.click("#atRevealDone")
    pg.wait_for_timeout(600)
    if pg.is_visible("#atReveal") or pg.inner_text("#atTokenValue").strip() != "":
        fail("apitokens", "the token must leave the page after 'I have saved it'")
    row = pg.evaluate("""() => { const w = document.querySelector('#atTableWrap'), b = [...document.querySelectorAll('#atRows button')].map(x => x.getBoundingClientRect().right);
        const li = [...document.querySelectorAll('#atRows > tr.at-row')].find(x => x.innerText.includes('xxxxxxxx'));
        return {sw: w.scrollWidth, cw: w.clientWidth, wr: w.getBoundingClientRect().right, maxBtn: Math.max(...b), text: li ? li.innerText : ''} }""")
    if row["maxBtn"] > row["wr"] + 1 or row["sw"] > row["cw"] + 2:
        fail("apitokens", f"a long unbroken token name pushes Revoke out of view: {row}")
    for must in ("Active", "Read only", "Never used", "expires"):
        if must.lower() not in row["text"].lower():
            fail("apitokens", f"a token row must show state, scope, created, last used and expiry; {must!r} is missing: {row['text']!r}")
    check_horizontal(pg, "apitokens desktop")
    shot("apitokens-negative-days-never-huge-days-Invalid-Date-long-name-breaks-table")
    pg.set_viewport_size({"width": 390, "height": 800})
    pg.wait_for_timeout(300)
    fit = pg.evaluate("""() => { const vw = document.documentElement.clientWidth; return [...document.querySelectorAll('#atRows > tr.at-row *')].filter(e => e.offsetParent !== null && e.getBoundingClientRect().right > vw + 1).length }""")
    if fit:
        fail("apitokens", f"at 390px {fit} parts of a token row leave the screen")
    check_horizontal(pg, "apitokens 390")
    pg.locator("#atRows").scroll_into_view_if_needed()
    shot("apitokens-390-table-headers-stacked-apart-from-rows")
    pg.set_viewport_size({"width": 1366, "height": 1000})
    ids = pg.evaluate("$.get('./api/apitoken/list')")
    for t in ids:
        if t["name"] == "x" * 64:
            api("POST", "./api/apitoken/revoke", {"id": t["id"]})
            api("POST", "./api/apitoken/delete", {"id": t["id"]})

    # ================= Update =================
    current["page"] = "netsys/updater"
    go("updater", 1500)
    col = pg.evaluate("getComputedStyle(document.getElementById('upBtnReasons')).color")
    if col == "rgb(170, 51, 51)":
        fail("updater", "the reasons under the buttons are shown in error red")
    md = pg.evaluate("window.upRenderMarkdown('# Dunree fork\\n**bold** and *Listeners*\\n- one\\n- <img src=x onerror=alert(1)>')")
    if "<strong>bold</strong>" not in md or "<li>one</li>" not in md or "<img" in md or "<em>Listeners</em>" not in md:
        fail("updater", f"release notes Markdown is not rendered safely: {md!r}")
    lk = pg.evaluate("window.upRenderMarkdown('[fork.16](https://github.com/o/r/releases/tag/v1) and [bad](javascript:alert(1)) and [quote](https://x.test/a\"onmouseover=alert(1))')")
    if '<a href="https://github.com/o/r/releases/tag/v1" target="_blank" rel="noopener noreferrer">fork.16</a>' not in lk or "javascript:" in lk.replace("[bad](javascript:alert(1))", "") or 'href="javascript' in lk or "onmouseover=alert(1)\"" in lk:
        fail("updater", f"release notes links: https links must render, anything else must stay text: {lk!r}")
    pg.evaluate("md => { $('#upNotesWrap').show(); $('#upNotes').html(md) }", md)
    pg.evaluate("document.getElementById('upNotesWrap').scrollIntoView({block: 'center'})")  # a live update check can keep the card moving, so do not wait for it to hold still
    shot("update-release-notes-raw-markdown-and-red-rollback-text")

    # ================= Fleet and Cluster =================
    current["page"] = "netsys/fleet"
    go("fleet", 1200)
    if pg.get_attribute("#flJoinToken", "type") != "password":
        fail("fleet", "the join token field must be masked")
    pg.click("#flBecomeHub")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    shot("fleet-join-token-field-not-masked-and-native-confirm-for-hub-role")
    pg.click(".zx-dialog [data-zx-ok]")
    pg.wait_for_selector("#flHub", state="visible", timeout=8000)
    pg.click("#flTabs .item[data-tab=tokens]")
    pg.fill("#flTokName", "")
    pg.click("#flTokCreate")
    pg.wait_for_selector("#flTokShow", state="visible", timeout=8000)
    pg.fill("#flTokName", "<b>")
    pg.click("#flTokCreate")
    pg.wait_for_selector(".zx-toast--error", timeout=5000)
    if pg.is_visible("#flTokShow"):
        fail("fleet", "the old join token stays visible next to the error of a new request")
    if pg.locator("#flMsg").count():
        fail("fleet", "the error banner above the tiles is back")
    pg.fill("#flTokName", "")
    pg.fill("#flTokMin", "-5")
    pg.click("#flTokCreate")
    pg.wait_for_function("[...document.querySelectorAll('.zx-toast--error')].some(e => /minutes/i.test(e.innerText))", timeout=5000)
    shot("fleet-error-banner-and-stale-join-token-both-shown")
    pg.fill("#flTokMin", "15")
    pg.click("#flTabs .item[data-tab=groups]")
    no_group = pg.locator("#flPubGroup option[value='']").count() > 0
    if pg.locator("#flPublishBtn").is_disabled() != no_group:
        fail("fleet", f"Publish must be disabled exactly while no group exists (placeholder shown: {no_group})")
    pg.fill("#flGName", "g1")
    pg.fill("#flGVars", "o")
    pg.click("#flGSave")
    pg.wait_for_function("[...document.querySelectorAll('.zx-toast--error')].some(e => /JSON object/i.test(e.innerText))", timeout=5000)
    pg.fill("#flGVars", "")
    pg.click("#flGSave")
    pg.wait_for_function("[...document.querySelectorAll('.zx-toast--success')].some(e => /group saved/i.test(e.innerText))", timeout=5000)
    # Cluster page while this node is a hub: the roles look and are locked
    current["page"] = "netsys/cluster"
    go("cluster", 1200)
    pg.evaluate("ClusterPage.section('all')")   # every section at once: this check reads the cards of all of them
    # (the full flow with a hub and two nodes is fleet_cluster_run.sh)
    pg.wait_for_function("document.getElementById('clStatusTitle').innerText == 'This node is the Fleet hub'", timeout=4000)  # opened from the menu: never the old role
    if pg.locator("input[name=clRole]").first.is_visible() or pg.is_visible("#clSaveBtn") or not pg.is_visible("#clFleetLock") or pg.is_visible("#clRoleCard"):
        fail("cluster", "as a Fleet hub the Role card must be gone, with the reason in the status header")
    if pg.inner_text("#clFleetLockBtn").strip() != "Stop being a hub":
        fail("cluster", "as a Fleet hub the status header must offer the one way out: Stop being a hub")
    if pg.locator("#clusterPage .zx-pagetabs, #fleetPage .zx-pagetabs").count():
        fail("cluster", "Fleet and Cluster / HA are two pages: the cross-link tab strip is back")
    wraps = pg.evaluate("[...document.querySelectorAll('#clusterPage code.nobreak')].map(c => c.getClientRects().length)")
    if not wraps or any(n > 1 for n in wraps):
        fail("cluster", f"a flag like -health_port must not break across lines: {wraps}")
    pg.evaluate("document.querySelectorAll('.zx-toast').forEach(e => e.remove())")
    pg.locator("#clHealthUrl").scroll_into_view_if_needed()
    shot("cluster-health-text-wraps-after-dash-Use-dash-health_port")
    go("fleet", 800)
    pg.click("#flTabs .item[data-tab=groups]")
    pg.fill("#flGName", "")
    pg.click("#flTabs .item[data-tab=settings]")
    pg.click("#flBecomeStandalone")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    pg.click(".zx-dialog [data-zx-ok]")
    pg.wait_for_selector("#flStandalone", state="visible", timeout=8000)

    # ================= Add-ons (tag appstore) and Plugins =================
    current["page"] = "netsys/appstore"
    go("appstore", 1500)
    # ---- the page and its navigation entry are called "Add-ons" (docs/ux/terminology.md); nothing says "App Store"
    if pg.inner_text("#appstore .zx-page-header__title").strip() != "Add-ons":
        fail("appstore", "the page title must be 'Add-ons': " + pg.inner_text("#appstore .zx-page-header__title"))
    navlabel = pg.evaluate("(() => { const b = getTabButtonById('appstore'); const el = b && b[0]; return el ? el.textContent.trim() : ''; })()")
    if "Add-ons" not in navlabel:
        fail("appstore", f"the navigation entry must be 'Add-ons', got {navlabel!r}")
    old = pg.evaluate("[document.querySelector('#appstore'), document.querySelector('#plugins'), document.querySelector('#mainmenu'), document.querySelector('#asSettingsModal')].filter(Boolean).map(e => e.textContent).join(' ').includes('App Store')")
    if old:
        fail("appstore", "the old label 'App Store' is still in the Add-ons page, the Plugin Manager, the menu or the Sources dialog")
    # ---- Dunree ships without a store. This throw-away instance counts as an existing installation (run.sh), so it
    # carries the migrated third-party source: shown as such, removable, and with it gone the page says so and offers
    # the three ways to add a store (docs/plugins/addon-store.md).
    def store_setup():
        return api("GET", "/api/plugins/store/setup")["body"]
    def store_sources():
        return api("GET", "/api/plugins/store/sources")["body"]
    legacy = [x for x in store_sources() if x.get("kind") == "zoraxy-community"]
    if legacy:
        if legacy[0].get("official") or "third party" not in legacy[0].get("label", ""):
            fail("appstore", f"the migrated store of an existing installation must be a removable third-party source: {legacy[0]}")
        pg.evaluate("asOpenSettings()")
        pg.wait_for_selector("#asSettingsModal.visible", timeout=6000)
        if "Zoraxy community store (third party)" not in pg.inner_text("#asSourceTable"):  # rebrand:keep
            fail("appstore", "the Sources dialog must name the migrated source as third party: " + pg.inner_text("#asSourceTable")[:200])
        shot("appstore-sources-migrated-third-party")
        pg.evaluate("$('#asSettingsModal').modal('hide')")
        pg.wait_for_timeout(500)
    for x in store_sources():
        if not x.get("official"):
            api("POST", "/api/plugins/store/sources/remove", {"url": x["url"]})
    setup = store_setup()
    if setup.get("configured") or setup.get("sources") != 0:
        fail("appstore", f"with every source removed no store is configured: {setup}")
    pg.evaluate("asLoadData()")
    try:
        pg.wait_for_selector("#asNoStore", state="visible", timeout=8000)
    except Exception:
        fail("appstore", "without a source the page must show the 'No add-on store configured' state")
    text = pg.inner_text("#asNoStore")
    for must in ("No add-on store configured", "Dunree add-on store", "Custom index URL", "Local folder"):
        if must not in text:
            fail("appstore", f"the no-store state lacks {must!r}: {text[:300]!r}")
    if pg.is_visible("#asSearchInput") or pg.is_visible("#asAppGrid"):
        fail("appstore", "the app list and its toolbar must be hidden while no store is configured")
    if not setup.get("dunreeStore", {}).get("ready"):
        # this build only carries the placeholder address: the one-click choice says so and is not clickable
        if not pg.is_disabled("#asDunreeStoreBtn") or "not open yet" not in pg.inner_text("#asDunreeStoreText"):
            fail("appstore", "the Dunree add-on store of a placeholder build must be shown as not available yet")
        r = api("POST", "/api/plugins/store/sources/add", {"kind": "dunree"})
        if not isinstance(r["body"], dict) or "not open yet" not in str(r["body"].get("error")):
            fail("appstore", f"choosing the placeholder store must be refused in words: {r}")
    shot("appstore-no-store-configured")
    pg.set_viewport_size({"width": 390, "height": 844})
    pg.wait_for_timeout(300)
    if pg.evaluate("document.documentElement.scrollWidth > window.innerWidth + 1"):
        fail("appstore", "the no-store state scrolls sideways at 390px")
    shot("appstore-no-store-configured-390")
    pg.set_viewport_size({"width": 1366, "height": 1000})
    # "Local folder": a folder with an index.json in the Dunree add-on index format, added through the dialog
    import hashlib, json as _json, tempfile
    folder = tempfile.mkdtemp(prefix="dunree-smoke-store-")
    blob = b"not a real program, the smoke test never installs it"
    with open(os.path.join(folder, "demo_linux_amd64"), "wb") as fh:
        fh.write(blob)
    with open(os.path.join(folder, "index.json"), "w") as fh:
        _json.dump({"format": "dunree-addon-index", "version": 1, "serial": 1, "addons": [{
            "id": "ie.example.smoke-demo", "name": "Smoke <b>demo</b>", "publisher": "Example <i>Ltd</i>", "description": "Shown by the UI smoke test. <img src=x onerror=window.__xss=1>",
            "licence": "AGPL-3.0-only", "version": "1.2.3", "api_version": 1, "min_host_version": "99.0.0", "type": "utility", "categories": ["Testing"], "featured": True,
            "changelog": [{"version": "1.2.3", "date": "2026-11-24", "notes": "First <u>release</u>"}],
            "artifacts": {"linux_amd64": {"url": "demo_linux_amd64", "sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob)}}}]}, fh)
    pg.click("#asNoStore button:has-text('Choose a folder')")
    pg.wait_for_selector("#asSettingsModal.visible", timeout=6000)
    pg.fill("#asNewSourceFolder", folder)
    shot("appstore-sources-dialog-three-kinds")
    pg.click("#asSettingsModal button:has-text('Add folder')")
    try:
        pg.wait_for_function("f => [...document.querySelectorAll('#asSourceTable tr')].some(r => r.innerText.includes(f))", arg=folder, timeout=15000)
    except Exception:
        fail("appstore", "the local folder did not appear in the Sources dialog: " + toast_text())
    if "Local folder" not in pg.inner_text("#asSourceTable"):
        fail("appstore", "the folder source must be labelled 'Local folder'")
    pg.evaluate("$('#asSettingsModal').modal('hide')")
    pg.wait_for_timeout(600)
    if pg.is_visible("#asNoStore") or not pg.is_visible("#asSearchInput"):
        fail("appstore", "with a source configured the app list must replace the no-store state")
    card = pg.locator("#asAppGrid .as-app-card[data-appid='ie.example.smoke-demo']")
    if card.count() != 1:
        fail("appstore", "the add-on of the local index is not listed")
    else:
        if "Smoke <b>demo</b>" not in card.inner_text() or card.locator("b, i, img[src='x']").count():
            fail("appstore", "text of an add-on index must be shown as text: " + card.inner_text()[:200])
        if "Needs a newer Dunree" not in card.inner_text() or card.locator("[data-as-install]").count():
            fail("appstore", "an add-on that needs a newer Dunree must not offer Install: " + card.inner_text()[:200])
        card.locator("[data-as-details]").click()
        pg.wait_for_selector("#asAppDetailModal.visible", timeout=6000)
        details = pg.inner_text("#asAppDetailTable")
        for must in ("Publisher", "Example <i>Ltd</i>", "AGPL-3.0-only", "99.0.0 or newer", "First <u>release</u>", "Cannot be installed"):
            if must not in details:
                fail("appstore", f"the details of an add-on lack {must!r}: {details[:400]!r}")
        shot("appstore-addon-details")
        pg.evaluate("$('#asAppDetailModal').modal('hide')")
        pg.wait_for_timeout(500)
    if pg.evaluate("window.__xss === 1"):
        fail("appstore", "markup of an add-on index was executed")
    r = api("POST", "/api/plugins/store/install", {"pluginID": "ie.example.smoke-demo"})
    # The server refuses it either for the version (mod/plugins store_addon_test.go covers that text) or, since add-on signatures are enforced by
    # default, because this folder source is not a source it can verify: both are a refusal of the install and nothing gets installed.
    err = str(r["body"].get("error")) if isinstance(r["body"], dict) else ""
    if not err or ("needs Dunree 99.0.0 or newer" not in err and "signed" not in err and "genuine" not in err):
        fail("appstore", f"the install of an add-on for a newer Dunree must be refused by the server: {r}")
    featured_before = pg.is_visible("#asFeaturedBanner")
    pg.fill("#asSearchInput", "zzzznotfound")
    pg.wait_for_timeout(500)
    if pg.is_visible("#asFeaturedBanner"):
        fail("appstore", "the featured app must not show above 'No apps match your filters'")
    shot("appstore-search-no-match-still-shows-featured-app")
    pg.fill("#asSearchInput", "")
    pg.wait_for_timeout(300)
    if featured_before and not pg.is_visible("#asFeaturedBanner"):
        fail("appstore", "the featured app must come back when the search is cleared")
    r = api("POST", "/api/plugins/store/sources/add", {"url": "https://example.invalid/index.json"})
    if not r["ok"] or not isinstance(r["body"], dict) or not r["body"].get("error"):
        fail("appstore", f"adding an unreachable source must answer a readable JSON error: {r}")
    pg.evaluate("$('#asNewSourceURL').val('https://example.invalid/index.json'); asAddSource();")
    pg.wait_for_function("() => { const b = document.getElementById('messageBox'); return b && getComputedStyle(b).display !== 'none' && b.innerText.trim().length > 3 }", timeout=15000)
    if "HTTP 200" in toast_text():
        fail("appstore", "the add source failure still says 'Request failed (HTTP 200)': " + toast_text())
    shot("appstore-add-unreachable-source-says-Request-failed-HTTP-200")
    # leave the instance as Dunree ships: no store source
    for x in store_sources():
        if not x.get("official"):
            api("POST", "/api/plugins/store/sources/remove", {"url": x["url"]})
    import shutil
    shutil.rmtree(folder, ignore_errors=True)
    current["page"] = "netsys/plugins"
    go("plugins", 1200)
    if pg.locator("#plugins i.green.check, #pluginMenu i.green").count():
        fail("plugins", "an empty state uses a green success check")
    if pg.locator("#pluginMenu i.grey.info").count() == 0 and pg.locator("#pluginMenu .item").count() == 1:
        fail("plugins", "the sidebar footer 'No Plugins Installed' lost its neutral icon")
    warns = []
    p2 = ctx.new_page()
    p2.on("console", lambda m: m.type == "warning" and warns.append(m.text))
    p2.goto(args.url + "/", wait_until="networkidle")
    p2.wait_for_timeout(1200)
    p2.close()
    if any("Unrecognized feature" in w for w in warns):
        fail("plugins", f"the plugin iframe still raises a permissions policy warning: {warns}")
    shot("plugins-green-check-icons-on-empty-states-and-iframe-console-warnings")

    if dialogs:
        fail("dialog", f"native dialogs used on the Network / System pages: {dialogs}")
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "overview_smoke.py")).read(), "overview_smoke.py", "exec"))  # defines overview_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "blocked_smoke.py")).read(), "blocked_smoke.py", "exec"))  # defines blocked_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "editor_layout_smoke.py")).read(), "editor_layout_smoke.py", "exec"))  # defines editor_layout_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "visitors_drawer_smoke.py")).read(), "visitors_drawer_smoke.py", "exec"))  # defines visitors_drawer_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "newrule_cert_smoke.py")).read(), "newrule_cert_smoke.py", "exec"))  # defines newrule_cert_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dbusage_smoke.py")).read(), "dbusage_smoke.py", "exec"))  # defines dbusage_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tpl_default_smoke.py")).read(), "tpl_default_smoke.py", "exec"))  # defines tpl_default_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "renew_notice_smoke.py")).read(), "renew_notice_smoke.py", "exec"))  # defines renew_notice_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ca_profiles_smoke.py")).read(), "ca_profiles_smoke.py", "exec"))  # defines ca_profiles_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "topnav_smoke.py")).read(), "topnav_smoke.py", "exec"))  # defines topnav_ui, topnav_auth_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "brand_smoke.py")).read(), "brand_smoke.py", "exec"))  # defines brand_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ech_fallback_smoke.py")).read(), "ech_fallback_smoke.py", "exec"))  # defines ech_fallback_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "help_smoke.py")).read(), "help_smoke.py", "exec"))  # defines help_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "exempt_smoke.py")).read(), "exempt_smoke.py", "exec"))  # defines exempt_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "live_map_smoke.py")).read(), "live_map_smoke.py", "exec"))  # defines live_map_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "live_sites_smoke.py")).read(), "live_sites_smoke.py", "exec"))  # defines live_sites_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "enterprise_smoke.py")).read(), "enterprise_smoke.py", "exec"))  # defines enterprise_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "crowdsec_smoke.py")).read(), "crowdsec_smoke.py", "exec"))  # defines crowdsec_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "crowdsec_setup_smoke.py")).read(), "crowdsec_setup_smoke.py", "exec"))  # defines crowdsec_setup_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "phase4_smoke.py")).read(), "phase4_smoke.py", "exec"))  # defines phase4_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "baseline_smoke.py")).read(), "baseline_smoke.py", "exec"))  # defines baseline_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugins_smoke.py")).read(), "plugins_smoke.py", "exec"))  # defines plugins_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "errorpages_smoke.py")).read(), "errorpages_smoke.py", "exec"))  # defines errorpages_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "storage_smoke.py")).read(), "storage_smoke.py", "exec"))  # defines storage_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "authaudit_smoke.py")).read(), "authaudit_smoke.py", "exec"))  # defines authaudit_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "headerrules_smoke.py")).read(), "headerrules_smoke.py", "exec"))  # defines headerrules_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "export_smoke.py")).read(), "export_smoke.py", "exec"))  # defines export_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cluster_vip_smoke.py")).read(), "cluster_vip_smoke.py", "exec"))  # defines cluster_vip_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cluster_dash_smoke.py")).read(), "cluster_dash_smoke.py", "exec"))  # defines cluster_dash_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "phone_smoke.py")).read(), "phone_smoke.py", "exec"))  # defines phone_ui
exec(compile(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pwa_smoke.py")).read(), "pwa_smoke.py", "exec"))  # defines pwa_ui

def main():
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 1366, "height": 800})
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: fail("pageerror", str(e) + " @ " + " | ".join((e.stack or "").splitlines()[1:3])))
        pg.on("console", lambda m: m.type == "error" and fail("console.error", m.text + " " + m.location.get("url", "")))
        pg.on("requestfailed", lambda r: fail("requestfailed", f"{r.url} {r.failure}"))
        pg.on("response", lambda r: r.status >= 400 and fail("http", f"{r.status} {r.url}"))
        pg.goto(args.url + "/", wait_until="networkidle")
        # Pages with views (Listeners, Tunnels, ...) show one group at a time. The scenarios below were written for the whole page, so this
        # browser shows every view at once (the "show all views" preference); motion_smoke.py tests the switch itself.
        pg.evaluate("zxStore.set('dunree_views_all', '1')")
        pg.reload(wait_until="networkidle")
        pg.wait_for_selector("#mainmenu .item", state="attached")
        pg.wait_for_timeout(800)
        current["page"] = "landing"
        qs = pg.evaluate("fetch('/api/quickstart').then(r => r.json())")
        want = "#qstart" if qs.get("show") else "#home"
        if pg.evaluate("location.hash") != want:
            fail("quickstart", f"landed on {pg.evaluate('location.hash')}, expected {want} (quickstart state {qs})")

        if args.phone_only:
            phone_ui(pg, ctx)
            b.close()
            return
        if args.pwa_only:
            pwa_ui(pg, ctx)
            b.close()
            return
        if args.authaudit_only:
            authaudit_ui(pg, ctx)
            b.close()
            return
        if args.export_only:
            export_ui(pg, ctx)
            b.close()
            return
        if args.headerrules_only:
            headerrules_ui(pg, ctx)
            b.close()
            return
        if args.cluster_vip_only:
            cluster_vip_ui(pg, ctx)
            b.close()
            return
        if args.cluster_dash_only:
            cluster_dash_ui(pg, ctx)
            b.close()
            return
        if args.db_usage_only:
            dbusage_ui(pg, ctx)
            b.close()
            return
        if args.tpl_default_only:
            tpl_default_ui(pg, ctx)
            b.close()
            return
        if args.renew_notice_only:
            renew_notice_ui(pg, ctx)
            b.close()
            return
        if args.xss_only:
            __import__("xss_smoke").run(ctx.browser, args.url, fail)
            b.close()
            return
        if args.ca_profiles_only:
            ca_profiles_ui(pg, ctx)
            b.close()
            return
        if args.storage_only:
            storage_ui(pg, ctx)
            __import__("storage_migration_smoke").run(ctx.browser, args.url, fail)  # storage keys of the earlier product name are copied once
            b.close()
            return
        if args.plugins_only:
            plugins_ui(pg, ctx)
            b.close()
            return
        if args.errorpages_only:
            errorpages_ui(pg, ctx)
            b.close()
            return
        if args.brand_only:
            brand_ui(pg, ctx)
            b.close()
            return
        if args.topnav_only:
            topnav_ui(pg, ctx)
            if args.topnav_auth_url:
                topnav_auth_ui(b, args.topnav_auth_url)
            b.close()
            return
        if args.newrule_cert_only:
            newrule_cert_ui(pg, ctx)
            b.close()
            return
        if args.input_ring_only:
            input_ring_ui(pg, ctx)
            b.close()
            return
        if args.editor_layout_only:
            editor_layout_ui(pg, ctx)
            b.close()
            return
        if args.visitors_drawer_only:
            visitors_drawer_ui(pg, ctx)
            b.close()
            return
        if args.ech_fallback_only:
            ech_fallback_ui(pg, ctx)
            b.close()
            return
        if args.live_sites_only:
            live_sites_ui(pg, ctx)
            b.close()
            return
        if args.enterprise_only:
            enterprise_ui(pg, ctx)
            b.close()
            return
        if args.crowdsec_only:
            crowdsec_ui(pg, ctx)
            b.close()
            return
        if args.crowdsec_setup_only:
            crowdsec_setup_ui(pg, ctx)
            b.close()
            return
        if args.phase4_only:
            phase4_ui(pg, ctx)
            b.close()
            return
        if args.baseline_only:
            baseline_ui(pg, ctx)
            b.close()
            return
        if args.helpkit_only:
            help_ui(pg, ctx)
            b.close()
            return
        if args.exempt_only:
            exempt_ui(pg, ctx)
            b.close()
            return
        if args.live_map_only:
            live_map_ui(pg, ctx)
            b.close()
            return
        if args.blocked_only:
            blocked_ui(pg, ctx)
            b.close()
            return
        if args.sites_only:
            sites_ui(pg, ctx)
            b.close()
            return
        if args.proxy_ux_only:
            proxy_ux(pg, ctx)
            b.close()
            return
        if args.consistency_only:
            consistency_ui(pg, ctx)
            b.close()
            return
        if args.securityfix_only:
            securityfix_ui(pg, ctx)
            b.close()
            return
        if args.central_captcha_only:
            central_captcha_ui(pg, ctx)
            b.close()
            return
        if args.certs_traffic_only:
            certs_traffic_ui(pg, ctx)
            b.close()
            return
        if args.navscroll_only:
            nav_scroll(pg, ctx)
            b.close()
            return
        if args.navpalette_only:
            nav_palette(pg, ctx)
            b.close()
            return
        if args.overview_only:
            overview_ui(pg, ctx)
            b.close()
            return
        if args.i18n_only:
            i18n_checks(pg, ctx)
            b.close()
            return
        if args.netsys_only:
            network_system_ui(pg, ctx)
            b.close()
            return
        if args.ai_only:
            ai_assistant_ui(pg, ctx)
            b.close()
            return
        if args.posture_only:
            current["page"] = "posture"
            posture_ui(pg, ctx)
            b.close()
            return
        if args.site_editor_only:
            current["page"] = "site-editor"
            site_editor_ui(pg, ctx)
            b.close()
            return
        if args.rules_only:
            rules_scenario(pg, ctx)
            b.close()
            return
        if args.waf_tuning_only:
            current["page"] = "waf-tuning"
            waf_tuning_ui(pg)
            b.close()
            return
        consistency_ui(pg, ctx)
        sites_ui(pg, ctx)
        export_ui(pg, ctx)  # HTTP Proxy > Export: the list is served from fixtures for the scenario and the real one is back afterwards
        certs_traffic_ui(pg, ctx)
        central_captcha_ui(pg, ctx)
        enterprise_ui(pg, ctx)
        current["page"] = "xss"
        __import__("xss_smoke").run(ctx.browser, args.url, fail)  # no value from the API may become markup or script on any page
        plugins_ui(pg, ctx)  # mocked plugin API (works without plugins); the part with real plugins runs in plugins_run.sh
        errorpages_ui(pg, ctx)  # Sites > Error pages: saves a customisation and resets it at the end
        cluster_vip_ui(pg, ctx)  # Cluster / HA > Floating IP: saves placeholder settings on this standalone instance and switches them off again
        cluster_dash_ui(pg, ctx)  # Cluster / HA: the section switch, the Dashboard and the state driven Floating IP flow, all answered by fixtures
        storage_ui(pg, ctx)  # blocked localStorage / sessionStorage in fresh contexts, then the dark theme keeps kit colours; reads only
        current["page"] = "storage-migration"
        __import__("storage_migration_smoke").run(ctx.browser, args.url, fail)  # storage keys of the earlier product name are copied once (safestorage.js); own browser contexts
        brand_ui(pg, ctx)  # Dunree logo, icons, attribution footer, About and login page; reads only
        phone_ui(pg, ctx)  # phone mode on emulated phones: Home, bottom bar, More sheet, cards, site editor sheet, safe areas; makes and removes its own sites
        pwa_ui(pg, ctx)  # app install, service worker, offline page; the instance is -dev, so the test switches the worker on; --pwa-auth-url / --pwa-tls-url add the log out and self-signed checks
        tabs = pg.eval_on_selector_all("#mainmenu .item[tag]", "els => els.map(e => e.getAttribute('tag'))")
        tabs = list(dict.fromkeys(tabs))
        if args.no_page_sweep:
            tabs = []
        print(f"{len(tabs)} tabs: {tabs}")
        for theme in ("light", "dark"):
            is_dark = pg.evaluate("document.body.classList.contains('darkTheme')")
            if (theme == "dark") != is_dark:
                pg.evaluate("toggleTheme()")
            for t in tabs:
                current["page"] = f"{t}/{theme}"
                print("page", current["page"])
                pg.evaluate("t => openTabById(t)", t)
                settle(pg)
                vis = pg.evaluate("""t => { const e = document.getElementById(t); if (!e) return 'missing';
                    return (e.offsetParent !== null ? 'visible' : 'hidden') + ':' + e.innerText.trim().length }""", t)
                if vis.startswith("missing") or vis.startswith("hidden"):
                    fail("tab", f"container #{t} is {vis}")
                elif vis.endswith(":0"):
                    fail("tab", f"container #{t} is empty (component not loaded?)")
                check_horizontal(pg, "desktop")
                pg.screenshot(path=os.path.join(args.out, f"{t}-{theme}.png"))

        # ---- nav: the Recent block must not repeat the always visible top level items ----
        current["page"] = "nav-recent"
        recent = pg.eval_on_selector_all("#group-recent .recent-item", "els => els.map(e => e.getAttribute('title'))")
        if len(set(recent)) != len(recent):
            fail("nav", f"Recent lists an entry twice: {recent}")
        if len(recent) == 0 and tabs:
            fail("nav", "Recent is empty after visiting every page")

        # ---- standalone pages: access log search, notifications, statistics filters ----
        for name in ("logsearch", "notifications", "statsFilters"):
            current["page"] = "snippet/" + name
            print("page", current["page"])
            sp = ctx.new_page()
            sp.on("pageerror", lambda e: fail("pageerror", str(e)))
            sp.on("console", lambda m: m.type == "error" and fail("console.error", m.text + " " + m.location.get("url", "")))
            sp.on("response", lambda r: r.status >= 400 and fail("http", f"{r.status} {r.url}"))
            sp.goto(args.url + "/snippet/" + name + ".html", wait_until="networkidle")
            sp.wait_for_timeout(700)
            if sp.evaluate("document.body.innerText.trim().length") < 50:
                fail("page", f"{name} rendered (almost) nothing")
            check_horizontal(sp, name)
            if name == "statsFilters":
                # retention: off by default, a value round-trips through the API and is shown, and turning it off restores the default
                if sp.evaluate("document.getElementById('retentionDays').value") != "0":
                    fail("statsFilters", "retention must default to Forever (0)")
                post = """b => new Promise(res => $.cjax({url: '/api/stats/settings', method: 'POST', contentType: 'application/json', data: JSON.stringify(b), success: r => res(r), error: x => res({error: 'HTTP ' + x.status})}))"""
                for want in (90, 0):
                    r = sp.evaluate(post, {"ExcludeNetworks": [], "ExcludeBlocked": False, "QueryMode": "strip", "RetentionDays": want})
                    if r.get("Settings", {}).get("RetentionDays") != want:
                        fail("statsFilters", f"retention {want} did not round-trip: {r}")
                bad = sp.evaluate(post, {"RetentionDays": 3})
                if "error" not in bad:
                    fail("statsFilters", f"a retention of 3 days must be refused, got {bad}")
            sp.screenshot(path=os.path.join(args.out, f"snippet-{name}.png"))
            sp.close()

        # ---- Security Center sub tabs and the Access rule Options tab ----
        current["page"] = "seccenter-tabs"
        pg.evaluate("openTabById('seccenter')")
        settle(pg)
        for sec in pg.eval_on_selector_all("#secTabs .item", "els => els.map(e => e.getAttribute('data-sec'))"):
            current["page"] = f"seccenter/{sec}"
            pg.dispatch_event(f"#secTabs .item[data-sec='{sec}']", "click")
            settle(pg, 900)
            if pg.evaluate("document.getElementById('secPane').innerText.trim().length") < 20:
                fail("tab", f"security tab {sec} is empty")
            check_horizontal(pg, "desktop")
            pg.screenshot(path=os.path.join(args.out, f"seccenter-{sec}.png"))
        current["page"] = "access-options"
        pg.evaluate("openTabById('access')")
        settle(pg)
        pg.click(".menu .accesscontrol.item[data-tab='tab_options']")
        settle(pg, 900)
        if pg.evaluate("document.getElementById('accessOptionsPane').innerText.trim().length") < 20:
            fail("tab", "access Options tab is empty")
        pg.screenshot(path=os.path.join(args.out, "access-options.png"))

        # ---- nav scroll behaviour at a short viewport ----
        nav_scroll(pg, ctx)

        # ---- UX kit: "/" shortcut (opens the search, which took over from the menu filter box), aria labels ----
        current["page"] = "uxkit"
        pg.set_viewport_size({"width": 1366, "height": 800})
        pg.evaluate("openTabById('status')")
        pg.wait_for_timeout(300)
        menu_items = "[...document.querySelectorAll('#mainmenu a.item[tag]')].filter(a => a.offsetParent !== null).map(a => a.getAttribute('tag'))"
        before = pg.evaluate(menu_items)
        pg.keyboard.press("/")
        if not pg.evaluate("!!(document.activeElement && document.activeElement.matches('#zxPalette input'))"):
            fail("uxkit", "'/' did not put the cursor in the search")
        pg.keyboard.type("updat")
        pg.wait_for_timeout(200)
        hits = pg.evaluate("""() => { const g = [...document.querySelectorAll('#zxPalette [role=group]')].find(g => g.firstElementChild.textContent.trim() === 'Pages');
            return g ? [...g.querySelectorAll('[role=option] .zx-palette__label')].map(e => e.textContent) : []; }""")
        sel = pg.evaluate("[...document.querySelectorAll('#zxPalette [role=option][aria-selected=true] .zx-palette__label')].map(e => e.textContent)")
        # the search also matches keywords (Home lists "update"), so: Update first and selected, and no other page NAMED like the query
        if hits[:1] != ["Update"] or [h for h in hits if "updat" in h.lower()] != ["Update"] or sel != ["Update"]:
            fail("uxkit", f"searching 'updat' should list the Update page first and select it, got pages {hits}, selected {sel}")
        pg.screenshot(path=os.path.join(args.out, "nav-filter.png"))
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(200)
        tags = pg.evaluate(menu_items)
        # searching never touches the menu: after Esc the search is gone and the same items show (the one open group, without updater)
        if pg.evaluate("document.querySelector('#zxPalette').hidden") is not True or tags != before or "status" not in tags or "updater" in tags:
            fail("uxkit", f"closing the search did not leave the menu as it was, visible items: {tags}")
        unlabeled = pg.evaluate("""() => [...document.querySelectorAll('button, a.button')].filter(b => b.offsetParent !== null
            && !b.textContent.trim() && !b.getAttribute('aria-label') && !b.getAttribute('title')).map(b => b.outerHTML.slice(0, 90))""")
        if unlabeled:
            fail("a11y", f"{len(unlabeled)} visible icon-only buttons without a label, e.g. {unlabeled[0]}")

        # ---- HTTP proxy rule editor: create a rule, open editor, unsaved-changes guard ----
        current["page"] = "editor"
        pg.evaluate("openTabById('httprp')")
        settle(pg)
        host = "smoke-test.invalid"
        pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/add', method: 'POST',
            data: {type: 'host', rootname: host, ep: '127.0.0.1:9', tls: false, tlsval: false, bypassGlobalTLS: false}, success: res, error: res}))""", host)
        pg.evaluate("listProxyEndpoints()")
        settle(pg, 900)
        try:
            pg.screenshot(path=os.path.join(args.out, "httprp-with-rule.png"))
            # bulk edit: selection checkbox, action bar and a modal
            if pg.locator("#httpProxyList .bulkSel").count() < 1:
                fail("bulk", "no selection checkbox in the proxy rule table")
            else:
                pg.click("#httpProxyList .bulkSel")
                if not pg.is_visible("#bulkBar"):
                    fail("bulk", "bulk action bar did not appear after selecting a rule")
                else:
                    pg.click("#bulkBar button[data-act=tags]")
                    pg.wait_for_selector("#bulkModal", state="visible", timeout=5000)
                    pg.screenshot(path=os.path.join(args.out, "httprp-bulk-modal.png"))
                    pg.evaluate("$('#bulkModal').modal('hide')")
                    pg.wait_for_timeout(400)
                    pg.click("#bulkBar button[data-act=clear]")
            # per rule ops editor (error pages, static responses, CORS, bandwidth)
            current["page"] = "opseditor"
            pg.goto(args.url + "/snippet/opsEditor.html#" + "%7B%22ept%22%3A%22host%22%2C%22ep%22%3A%22smoke-test.invalid%22%7D", wait_until="networkidle")
            pg.wait_for_timeout(600)
            pg.screenshot(path=os.path.join(args.out, "ops-editor.png"))
            # platform features: Lua script editor (with a test run) and Sablier editor
            hash_ = "#%7B%22ept%22%3A%22host%22%2C%22ep%22%3A%22smoke-test.invalid%22%7D"
            current["page"] = "script-editor"
            pg.goto(args.url + "/snippet/scriptEditor.html" + hash_, wait_until="networkidle")
            pg.wait_for_timeout(500)
            pg.click("button:has-text('Insert robots.txt sample')")
            pg.fill("#tPath", "/robots.txt")
            pg.click("button:has-text('Test run')")
            pg.wait_for_selector("#tOut", state="visible", timeout=5000)
            if "Disallow" not in pg.inner_text("#tBodyOut"):
                fail("script", "test run did not return the script output: " + pg.inner_text("#tOut")[:200])
            pg.screenshot(path=os.path.join(args.out, "script-editor.png"))
            current["page"] = "sablier-editor"
            pg.goto(args.url + "/snippet/sablierEditor.html" + hash_, wait_until="networkidle")
            pg.wait_for_timeout(500)
            pg.select_option("#sbStrategy", "blocking")
            pg.screenshot(path=os.path.join(args.out, "sablier-editor.png"))
            pg.goto(args.url + "/snippet/globalErrorPages.html", wait_until="networkidle")
            pg.wait_for_timeout(400)
            pg.goto(args.url + "/", wait_until="networkidle")
            pg.evaluate("openTabById('httprp')")
            settle(pg)
            current["page"] = "editor"
            pg.click("#httpProxyList .editBtn")
            pg.wait_for_selector("#httprpEditModal", state="visible", timeout=5000)
            settle(pg, 800)
            pg.screenshot(path=os.path.join(args.out, "httprp-editor.png"))
            pg.click("#httprpEditModalWrapper .httpProxyEditClosePC")  # clean: closes at once
            pg.wait_for_selector("#httprpEditModal", state="hidden", timeout=5000)
            # the WAF tab of the rule editor carries the sections of every WAF feature (bands, response, API, variable exclusions)
            current["page"] = "editor-waf"
            pg.click("#httpProxyList .editBtn")
            pg.wait_for_selector("#httprpEditModal", state="visible", timeout=5000)
            settle(pg, 600)
            editor_section(pg, "waf")
            settle(pg, 900)
            for sel, what in (("#httprpEditModal .wafRespEditor", "response protection"), ("#httprpEditModal .wafApiEditor", "API protection")):
                if not pg.locator(sel).first.is_visible():
                    fail("editor-waf", f"the {what} section is not visible in the rule editor WAF tab")
            pg.evaluate("$('#httprpEditModal .wafSource').dropdown('set selected', 'inherit')")
            settle(pg, 500)
            if not pg.locator("#httprpEditModal .wafChallengeOverride").first.is_visible():
                fail("editor-waf", "the challenge band override is not shown for a rule that follows the global policy")
            pg.screenshot(path=os.path.join(args.out, "httprp-editor-waf-light.png"))
            pg.evaluate("$('#httprpEditModal .wafSource').dropdown('set selected', 'block')")
            settle(pg, 500)
            for sel, what in (("#httprpEditModal .wafChallenge", "challenge threshold"), ("#httprpEditModal .wafIgnoreCookies", "analytics cookie option")):
                if pg.locator(sel).count() != 1:
                    fail("editor-waf", f"expected exactly one {what} field in the rule editor")
            pg.evaluate("document.body.classList.add('darkTheme')")
            settle(pg, 400)
            pg.screenshot(path=os.path.join(args.out, "httprp-editor-waf-dark.png"))
            pg.evaluate("document.body.classList.remove('darkTheme')")
            pg.click("#httprpEditModalWrapper .httpProxyEditClosePC")
            pg.wait_for_timeout(400)
            if pg.is_visible("#confirmBox"):
                pg.evaluate("$('#confirmBox').hide()")
                pg.evaluate("window.resetEditorDirty && window.resetEditorDirty()")
                pg.click("#httprpEditModalWrapper .httpProxyEditClosePC")
            pg.wait_for_selector("#httprpEditModal", state="hidden", timeout=5000)
            pg.click("#httpProxyList .editBtn")
            pg.wait_for_selector("#httprpEditModal", state="visible", timeout=5000)
            settle(pg, 800)
            pg.evaluate("HrpEditor.setMode('advanced')")
            pg.click("#httprpEditModal .hrpedit_menu_item[cfgpage=upstreams]")   # the health check path sits on the Upstreams tab
            inp = pg.locator("#httprpEditModal .UptimeMonitorURI")
            inp.press("x")  # real keystroke = user edit
            pg.click("#httprpEditModalWrapper .httpProxyEditClosePC")
            pg.wait_for_timeout(400)
            if not pg.is_visible("#confirmBox"):
                fail("editor", "closing a modified editor did not ask for confirmation")
            elif not pg.is_visible("#httprpEditModal"):
                fail("editor", "editor closed before the confirmation was answered")
            else:
                pg.screenshot(path=os.path.join(args.out, "httprp-editor-unsaved.png"))
                pg.click("#confirmBox .ui.red.button")  # keep editing
                pg.wait_for_timeout(300)
                if not pg.is_visible("#httprpEditModal"):
                    fail("editor", "editor closed although 'keep editing' was chosen")
                pg.click("#httprpEditModalWrapper .httpProxyEditClosePC")
                pg.wait_for_timeout(300)
                pg.click("#confirmBox .ui.green.button")  # discard
                pg.wait_for_selector("#httprpEditModal", state="hidden", timeout=5000)
        except Exception as ex:
            fail("editor", f"editor flow failed: {" ".join(str(ex).split()[:30])}"); pg.screenshot(path=os.path.join(args.out, "editor-failure.png"))
        finally:
            pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/del', method: 'POST', data: {ep: host}, success: res, error: res}))""", host)
            pg.evaluate("listProxyEndpoints()")

        # ---- Quick Start tour: the "subdomain" walkthrough goes through HTTP Proxy + the New proxy rule dialog ----
        current["page"] = "quickstart-tour"
        try:
            pg.evaluate("openTabById('qstart')")
            settle(pg)
            pg.evaluate("currentQuickSetupClass = 'subdomain'; startQuickStartTour();")
            total = pg.evaluate("tourSteps['subdomain'].length")
            if total < 8:
                fail("tour", f"subdomain tour has only {total} steps")
            focus_expected = ("Domain", "Upstream (where the app runs)", "Upstream uses HTTPS", "Ignore Certificate", "Template", "More Options", "Save New Proxy Rule", "Create New Proxy Rule")
            for i in range(total):
                pg.wait_for_timeout(1900)
                info = pg.evaluate("""() => ({title: $('#tourModal .tourStepTitle').text(), focus: $('.tourFocusObject').length,
                    overlay: $('#tourModalOverlay').is(':visible') ? $('#tourModalOverlay').width() : 0,
                    dialog: $('#newRuleModal').hasClass('visible'), tab: location.hash})""")
                t = info["title"]
                print("  tour step", i + 1, t, info)
                if any(t.endswith(k) for k in focus_expected):
                    if info["focus"] != 1 or info["overlay"] <= 0:
                        fail("tour", f"step '{t}' highlights nothing: {info}")
                if any(t.endswith(k) for k in focus_expected[:7]) and "Create New Proxy Rule" not in t and not info["dialog"]:
                    fail("tour", f"step '{t}' expects the New proxy rule dialog to be open")
                if i in (3, total - 4):
                    pg.screenshot(path=os.path.join(args.out, f"tour-step-{i + 1}.png"))
                if i < total - 1:
                    pg.evaluate("nextTourStep()")
            pg.evaluate("endTourFocus()")
            pg.wait_for_timeout(800)
            if pg.evaluate("$('#newRuleModal').hasClass('visible')"):
                fail("tour", "the New proxy rule dialog stayed open after the tour ended")
        except Exception as ex:
            fail("tour", f"tour check failed: {' '.join(str(ex).split()[:30])}")
            pg.screenshot(path=os.path.join(args.out, "tour-failure.png"))
            pg.evaluate("endTourFocus()")
        pg.evaluate("openTabById('status')")

        # ---- Rule template manager: create, validation errors, live preview, picker, clone, delete ----
        current["page"] = "rule-templates"
        try:
            pg.evaluate("openTabById('httprp')")
            settle(pg)
            pg.click("#ptTemplates")
            pg.wait_for_selector("#ruleTplModal .rtTable", timeout=5000)
            if "Secure web app" not in pg.inner_text("#ruleTplModal"):
                fail("templates", "built in templates are not listed")
            pg.click("#rtNew")
            pg.wait_for_selector("#rtForm", timeout=5000)
            # an invalid name is reported by the server and blocks saving
            pg.fill("#rtName", "-bad name")
            pg.wait_for_timeout(900)
            if "template name must be" not in pg.inner_text("#rtPreview") or "disabled" not in (pg.get_attribute("#rtSave", "class") or ""):
                fail("templates", "an invalid name is not reported / Save is not disabled")
            pg.fill("#rtName", "Smoke template")
            pg.fill("#rtDesc", "Created by the UI smoke test")
            pg.check("#rtHstsOn")
            pg.fill("#rtHsts", "31536000")
            pg.check("#rtRateOn")
            pg.fill("#rtRate", "20")
            pg.fill("#rtTags", "smoke, tpl")
            pg.select_option("#rtWaf", "block")
            pg.click("#rtAddHdr")
            pg.fill("#rtHdrs .rtHKey", "X-Smoke")
            pg.fill("#rtHdrs .rtHVal", "1")
            pg.wait_for_timeout(1100)
            prev = pg.inner_text("#rtPreview")
            for want in ("HSTS max age", "Rate limit (req/s)", "Tags", "WAF source", "Header X-Smoke"):
                if want not in prev:
                    fail("templates", f"live preview lacks '{want}': {prev[:200]}")
            pg.screenshot(path=os.path.join(args.out, "template-editor.png"), full_page=True)
            pg.click("#rtSave")
            pg.wait_for_selector("#ruleTplModal .rtTable", timeout=5000)
            if "Smoke template" not in pg.inner_text("#ruleTplModal"):
                fail("templates", "the saved template is not listed")
            # clone, then delete the clone
            pg.click("#ruleTplModal tr:has-text('Smoke template') .rtCloneBtn")
            pg.wait_for_selector("#rtForm", timeout=5000)
            if pg.input_value("#rtName") != "Smoke template copy":
                fail("templates", "clone did not pre-fill the name")
            pg.click("#rtSave")
            pg.wait_for_selector("#ruleTplModal .rtTable", timeout=5000)
            pg.screenshot(path=os.path.join(args.out, "template-list.png"), full_page=True)
            pg.click("#rtClose")
            pg.wait_for_timeout(600)
            # the new rule dialog offers the custom template
            pg.evaluate("openNewRuleDialog()")
            pg.wait_for_selector("#nrTplGrid .nrTpl", timeout=5000)
            pg.wait_for_timeout(600)
            if "Smoke template" not in pg.inner_text("#nrTplGrid"):
                fail("templates", "the New proxy rule dialog does not list the custom template")
            pg.click("#nrCancel")
            pg.wait_for_timeout(500)
            pg.click("#ptTemplates")
            pg.wait_for_selector("#ruleTplModal .rtTable", timeout=5000)
            for name in ("Smoke template copy", "Smoke template"):
                row = f"#ruleTplModal tr:has-text('{name}') .rtDelBtn"
                pg.click(row)
                pg.click(row)
                pg.wait_for_timeout(700)
            if "Smoke template" in pg.inner_text("#ruleTplModal"):
                fail("templates", "deleting the templates did not remove them")
            pg.click("#rtClose")
        except Exception as ex:
            fail("templates", f"template manager flow failed: {' '.join(str(ex).split()[:30])}")
            pg.screenshot(path=os.path.join(args.out, "templates-failure.png"))
        pg.wait_for_timeout(500)

        # ---- Status page visitor map must not be created while hidden (jsVectorMap logs scale(NaN)) ----
        current["page"] = "status-map"
        try:
            pg.route("**/api/stats/countries", lambda route: route.fulfill(status=200, content_type="application/json", body='{"US": 5, "DE": 2, "JP": 1}'))
            pg.evaluate("openTabById('seccenter')")
            settle(pg)
            pg.evaluate("updateVisitorLocations()")
            pg.wait_for_timeout(600)
            if pg.evaluate("typeof worldMap !== 'undefined' && worldMap !== undefined"):
                fail("status-map", "the world map was created while the Status tab was hidden")
            pg.evaluate("openTabById('status')")
            pg.wait_for_timeout(1200)
            if not pg.evaluate("typeof worldMap !== 'undefined' && worldMap !== undefined"):
                fail("status-map", "the world map was not created once the Status tab became visible")
            if pg.evaluate("document.querySelectorAll('#worldMap svg').length") < 1:
                fail("status-map", "the world map has no SVG")
            pg.screenshot(path=os.path.join(args.out, "status-map.png"), full_page=True)
        except Exception as ex:
            fail("status-map", f"status map check failed: {' '.join(str(ex).split()[:30])}")
        finally:
            pg.unroute("**/api/stats/countries")
            pg.evaluate("updateVisitorLocations()")

        # ---- CAPTCHA / Bot check page ----
        current["page"] = "captcha-page"
        host = "smoke-captcha.invalid"
        try:
            pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/add', method: 'POST',
                data: {type: 'host', rootname: host, ep: '127.0.0.1:9', tls: false, tlsval: false, bypassGlobalTLS: false}, success: res, error: res}))""", host)
            pg.evaluate("openTabById('captcha')")
            settle(pg, 900)
            row = f"#cpRows tr[data-ep='{host}']"
            pg.wait_for_selector(row, timeout=5000)
            pg.click(row + " .cpEdit")
            pg.wait_for_selector("#cpEditor", state="visible", timeout=5000)
            pg.check("#cpEnable") if not pg.is_checked("#cpEnable") else None
            # public Turnstile test keys through the helper button
            pg.click("#cpTestKeys")
            if pg.input_value("#cpSiteKey") != "1x00000000000000000000AA":
                fail("captcha", "test keys button did not fill the Turnstile test site key")
            pg.fill("#cpForm [data-cp=captchaHeading]", "Smoke heading")
            pg.wait_for_timeout(1500)  # debounced live preview
            frame = next((f for f in pg.frames if f.name == "cpPreviewFrame"), None)
            if frame is None or "Smoke heading" not in frame.content():
                fail("captcha", "live preview did not show the edited heading")
            pg.click("#cpPageBtns [data-page=blocked]")
            pg.wait_for_timeout(1000)
            pg.click("#cpWidthBtns [data-w=mobile]")
            pg.screenshot(path=os.path.join(args.out, "captcha-editor.png"), full_page=True)
            pg.click("#cpSave")
            pg.wait_for_timeout(1200)
            saved = pg.evaluate("""host => fetch('/api/proxy/detail?type=host&epname=' + host).then(r => r.json())""", host)
            if not saved.get("RequireCaptcha") or (saved.get("CaptchaConfig") or {}).get("Branding", {}).get("Heading") != "Smoke heading":
                fail("captcha", "saving the CAPTCHA page did not persist the settings")
            # Friendly Captcha: provider option, endpoint select, provider dependent sections, save, reopen, preview
            pg.click("div.ui.dropdown:has(> #cpProvider)")
            pg.click("div.ui.dropdown:has(> #cpProvider) .menu .item[data-value='3']")
            if not pg.is_visible(".cpProviderFriendly") or pg.is_visible(".cpTurnstileSeg") or pg.is_visible(".cpProviderRecaptcha"):
                fail("captcha", "provider sections are wrong for Friendly Captcha")
            pg.click("div.ui.dropdown:has(> #cpFriendlyEndpoint)")
            pg.click("div.ui.dropdown:has(> #cpFriendlyEndpoint) .menu .item[data-value='eu']")
            pg.fill("#cpSiteKey", "FCMSMOKESITEKEY")
            pg.fill("#cpSecretKey", "A1SMOKEAPIKEY")
            pg.click("#cpPageBtns [data-page=challenge]")
            pg.wait_for_timeout(1800)
            frame = next((f for f in pg.frames if f.name == "cpPreviewFrame"), None)
            html = frame.content().lower() if frame is not None else ""
            if "friendly" not in html:
                fail("captcha", "the preview does not render the Friendly Captcha widget page")
            open(os.path.join(args.out, "captcha-friendly-preview.html"), "w").write(html)
            pg.screenshot(path=os.path.join(args.out, "captcha-friendly.png"), full_page=True)
            pg.click("#cpSave")
            pg.wait_for_timeout(1200)
            saved = pg.evaluate("""host => fetch('/api/proxy/detail?type=host&epname=' + host).then(r => r.json())""", host)
            cc = saved.get("CaptchaConfig") or {}
            if cc.get("Provider") != 3 or cc.get("FriendlyEndpoint") != "eu" or cc.get("SiteKey") != "FCMSMOKESITEKEY":
                fail("captcha", f"Friendly Captcha settings were not persisted: {cc.get('Provider')} {cc.get('FriendlyEndpoint')}")
            pg.click("#cpBack")
            pg.wait_for_selector("#cpOverview", state="visible", timeout=5000)
            if "Friendly Captcha" not in pg.inner_text(row):
                fail("captcha", "overview does not name the Friendly Captcha provider")
            pg.click(row + " .cpEdit")
            pg.wait_for_selector("#cpEditor", state="visible", timeout=5000)
            shown = pg.inner_text("div.ui.dropdown:has(> #cpProvider) > .text") + "|" + pg.inner_text("div.ui.dropdown:has(> #cpFriendlyEndpoint) > .text")
            if pg.input_value("#cpProvider") != "3" or pg.input_value("#cpFriendlyEndpoint") != "eu" or not pg.is_visible(".cpProviderFriendly") \
                    or "Friendly" not in shown or "EU" not in shown:
                fail("captcha", "reopened editor did not restore the Friendly Captcha settings")
            pg.click("#cpBack")
            pg.wait_for_selector("#cpOverview", state="visible", timeout=5000)
            pg.click("#cpGlobalBtn")
            pg.wait_for_selector("#cpEditor", state="visible", timeout=5000)
            pg.screenshot(path=os.path.join(args.out, "captcha-global.png"), full_page=True)
            pg.click("#cpBack")
        except Exception as ex:
            fail("captcha", f"captcha page flow failed: {' '.join(str(ex).split()[:30])}")
            pg.screenshot(path=os.path.join(args.out, "captcha-failure.png"))
        finally:
            pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/del', method: 'POST', data: {ep: host}, success: res, error: res}))""", host)

        # ---- WAF page: tabs, mode cards, exclusions list ----
        current["page"] = "waf-page"
        try:
            pg.evaluate("openTabById('waf')")
            settle(pg, 900)
            if pg.locator("#wafStatus [data-wafmode]").count() != 3:
                fail("waf", "mode selector does not show three modes")
            for t in ("events", "coverage", "policy", "profiles", "exclusions", "rules"):
                pg.dispatch_event(f"#wafTabs .item[data-tab=waf-{t}]", "click")
                settle(pg, 700)
                pg.screenshot(path=os.path.join(args.out, f"waf-{t}.png"), full_page=True)
            pg.dispatch_event("#wafTabs .item[data-tab=waf-exclusions]", "click")
            pg.fill("#wafxRule", "942999")
            pg.click("#wafxAdd")
            for _ in range(80):  # up to 8 s: the save is a GET + POST + reload of the policy and a history snapshot follows
                if "942999" in pg.inner_text("#wafxBody"):
                    break
                pg.wait_for_timeout(100)
            if "942999" not in pg.inner_text("#wafxBody"):
                fail("waf", "added exclusion is not listed")
            pg.fill("#wafxFilter", "942999")
            pg.click("#wafxBody .wafxDel")
            pg.wait_for_timeout(1200)
            if "942999" in pg.inner_text("#wafxBody"):
                fail("waf", "removed exclusion is still listed")
            pg.fill("#wafxFilter", "")
            waf_graduated_ui(pg)
        except Exception as ex:
            fail("waf", f"waf page flow failed: {' '.join(str(ex).split()[:30])}")
        current["page"] = "waf-tuning"
        waf_tuning_ui(pg)

        # ---- WAF page: response protection (outbound leak detection) ----
        current["page"] = "waf-response"
        try:
            def resp_theme(want_dark):
                if pg.evaluate("document.body.classList.contains('darkTheme')") != want_dark:
                    pg.evaluate("toggleTheme()")
                    pg.wait_for_timeout(300)
            pg.evaluate("openTabById('waf')")
            settle(pg, 700)
            pg.dispatch_event("#wafTabs .item[data-tab=waf-response]", "click")
            settle(pg, 900)
            if pg.locator("#wafRespPolicyBox .wafRespSel").count() != 5:
                fail("waf-response", "response protection tab does not show the five groups")
            pg.select_option("#wafRespPolicyBox .wafRespSel[data-g=stacktrace]", "log")
            pg.select_option("#wafRespPolicyBox .wafRespSel[data-g=headers]", "strip")
            pg.fill("#wafRespPolicyBoxWin", "32")
            pg.click("#wafRespSave")
            pg.wait_for_timeout(1500)
            pol = pg.evaluate("() => fetch('/api/waf/policy').then(r => r.json())")
            rc = pol.get("Response") or {}
            if (rc.get("Groups") or {}).get("stacktrace") != "log" or (rc.get("Groups") or {}).get("headers") != "strip" or rc.get("WindowKiB") != 32:
                fail("waf-response", f"policy response settings were not saved: {rc}")
            pg.dispatch_event("#wafTabs .item[data-tab=waf-events]", "click")
            settle(pg, 500)
            pg.dispatch_event("#wafTabs .item[data-tab=waf-response]", "click")
            settle(pg, 700)
            if pg.input_value("#wafRespPolicyBox .wafRespSel[data-g=stacktrace]") != "log" or pg.input_value("#wafRespPolicyBoxWin") != "32":
                fail("waf-response", "saved response settings were not shown again")
            pg.click("#wafRespSigTitle")
            pg.wait_for_selector("#wafRespSigBody tr td code", timeout=5000)
            if pg.locator("#wafRespSigBody tr").count() < 25:
                fail("waf-response", "signature reference is too short")
            if pg.locator("#wafevKind").count() != 1:
                fail("waf-response", "events tab has no kind filter")
            pg.screenshot(path=os.path.join(args.out, "waf-response-light.png"), full_page=True)
            resp_theme(True)
            pg.screenshot(path=os.path.join(args.out, "waf-response-dark.png"), full_page=True)
            pg.set_viewport_size({"width": 390, "height": 800})
            pg.wait_for_timeout(300)
            check_horizontal(pg, "waf response mobile")
            pg.screenshot(path=os.path.join(args.out, "waf-response-dark-390.png"), full_page=True)
            resp_theme(False)
            pg.screenshot(path=os.path.join(args.out, "waf-response-light-390.png"), full_page=True)
            # the profile editor carries the same section, with an Inherit choice
            pg.dispatch_event("#wafTabs .item[data-tab=waf-profiles]", "click")
            settle(pg, 600)
            pg.click("#wafPrNew")
            settle(pg, 400)
            if pg.locator("#wafprRespBox .wafRespSel").count() != 5 or pg.input_value("#wafprRespBox .wafRespSel[data-g=secrets]") != "":
                fail("waf-response", "profile editor does not offer the response protection groups with Inherit")
            pg.screenshot(path=os.path.join(args.out, "waf-profile-response-390.png"), full_page=True)
            pg.set_viewport_size({"width": 1366, "height": 900})
            pg.wait_for_timeout(300)
            pg.screenshot(path=os.path.join(args.out, "waf-profile-response.png"), full_page=True)
            # put the policy back
            pg.evaluate("""() => fetch('/api/waf/policy').then(r => r.json()).then(p => { delete p.Response;
                return new Promise(res => $.cjax({url: '/api/waf/policy', method: 'POST', data: {policy: JSON.stringify(p)}, success: res, error: res})) })""")
        except Exception as ex:
            fail("waf-response", f"response protection flow failed: {' '.join(str(ex).split()[:30])}")
            pg.set_viewport_size({"width": 1366, "height": 900})

        # ---- WAF page: API protection (policy defaults, profile picker, per-rule editor), light / dark / 390px ----
        current["page"] = "waf-api"
        api_host = "smoke-api.invalid"
        api_get = lambda q: pg.evaluate("q => fetch('/api/waf/api/get?' + q).then(r => r.json())", q)
        smoke_spec = "openapi: 3.0.0\\ninfo: {title: Smoke, version: '1'}\\npaths:\\n  /a:\\n    get: {responses: {'200': {description: ok}}}\\n  /b:\\n    post: {responses: {'200': {description: ok}}}\\n"
        try:
            pg.set_viewport_size({"width": 1366, "height": 900})
            pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/add', method: 'POST',
                data: {type: 'host', rootname: host, ep: '127.0.0.1:9', tls: false, tlsval: false, bypassGlobalTLS: false}, success: res, error: res}))""", api_host)
            pg.evaluate("openTabById('waf')")
            settle(pg, 900)
            pg.dispatch_event("#wafTabs .item[data-tab=waf-api]", "click")
            pg.wait_for_selector("#wafApiPolicy .wfa", timeout=5000)
            settle(pg, 700)
            if pg.locator("#wafApiPolicy .wfaN").count() < 12:
                fail("waf-api", "limits form is incomplete")
            if pg.get_attribute("#wafApiPolicy .wfaN[data-k=JSONMaxDepth]", "placeholder") != "20":
                fail("waf-api", "default JSON depth (20) is not shown")
            pg.select_option("#wafApiPolicy .wfaMode", "log")
            pg.locator("#wafApiPolicy .wfaCustom").check(force=True)
            pg.fill("#wafApiPolicy .wfaN[data-k=JSONMaxDepth]", "7")
            pg.click("#wafApiPolicy .wfaAddRule")
            pg.fill("#wafApiPolicy .wfaAllowBody tr:last-child .wfaP", "/api")
            pg.fill("#wafApiPolicy .wfaAllowBody tr:last-child .wfaM", "get, post")
            pg.click("#wafApiPolicy .wfaSave")
            pg.wait_for_timeout(1500)
            v = api_get("scope=policy")
            c = v.get("config") or {}
            if c.get("Mode") != "log" or (c.get("Limits") or {}).get("JSONMaxDepth") != 7 or (c.get("AllowList") or [{}])[0].get("Methods") != ["GET", "POST"]:
                fail("waf-api", "policy API protection was not saved as entered: " + str(c)[:200])
            # an invalid value is refused with a message and nothing is saved
            pg.fill("#wafApiPolicy .wfaN[data-k=JSONMaxKeys]", "-7")
            pg.click("#wafApiPolicy .wfaSave")
            pg.wait_for_timeout(1200)
            if (api_get("scope=policy").get("config") or {}).get("Limits", {}).get("JSONMaxKeys"):
                fail("waf-api", "an invalid limit was saved")
            pg.fill("#wafApiPolicy .wfaN[data-k=JSONMaxKeys]", "")
            # profile picker: built-in profiles are read-only
            pg.select_option("#wafApiProfileSel", "Strict")
            pg.wait_for_timeout(500)
            if "read-only" not in pg.inner_text("#wafApiProfileMsg"):
                fail("waf-api", "built-in profile did not show the read-only note")
            pg.screenshot(path=os.path.join(args.out, "waf-api-policy.png"), full_page=True)

            # per-rule editor with an OpenAPI spec
            pg.evaluate("openTabById('httprp')")
            settle(pg, 900)
            pg.click(f"#httpProxyList tr.ptRow[data-ep='{api_host}'] .editBtn")
            pg.wait_for_selector("#httprpEditModal", state="visible", timeout=5000)
            settle(pg, 600)
            editor_section(pg, "waf")
            pg.wait_for_selector("#httprpEditModal .wafApiMount .wfa", timeout=5000)
            settle(pg, 600)
            pg.select_option("#httprpEditModal .wafApiMount .wfaMode", "block")
            pg.fill("#httprpEditModal .wafApiMount .wfaSpec", "this is not a spec")
            pg.click("#httprpEditModal .wafApiMount .wfaCheckSpec")
            pg.wait_for_selector("#httprpEditModal .wafApiMount .wfaResult.bad", timeout=5000)
            pg.fill("#httprpEditModal .wafApiMount .wfaSpec", smoke_spec.replace("\\n", "\n"))
            pg.click("#httprpEditModal .wafApiMount .wfaCheckSpec")
            pg.wait_for_selector("#httprpEditModal .wafApiMount .wfaResult.ok", timeout=5000)
            summary = pg.inner_text("#httprpEditModal .wafApiMount .wfaResult")
            if "2 paths" not in summary or "2 operations" not in summary:
                fail("waf-api", "spec summary is wrong: " + summary)
            pg.click("#httprpEditModal .wafApiMount .wfaSave")
            pg.wait_for_timeout(1500)
            v = api_get("scope=endpoint&name=" + api_host)
            if (v.get("config") or {}).get("Mode") != "block" or not v.get("spec") or v["spec"].get("paths") != 2:
                fail("waf-api", "rule API protection / spec not saved: " + str(v)[:200])
            pg.screenshot(path=os.path.join(args.out, "waf-api-rule-light.png"), full_page=True)
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)
            pg.screenshot(path=os.path.join(args.out, "waf-api-rule-dark.png"), full_page=True)
            pg.set_viewport_size({"width": 390, "height": 800})
            pg.wait_for_timeout(400)
            pg.evaluate("document.querySelector('#httprpEditModal .wafApiMount').scrollIntoView()")
            pg.screenshot(path=os.path.join(args.out, "waf-api-rule-390-dark.png"))
            check_horizontal(pg, "waf-api rule editor 390px")
            pg.evaluate("toggleTheme()")
            pg.set_viewport_size({"width": 1366, "height": 900})
            pg.click("#httprpEditModalWrapper .httpProxyEditClosePC")
            pg.wait_for_timeout(500)

            # events tab has the type filter; 390px view of the policy tab in both themes
            pg.evaluate("openTabById('waf')")
            settle(pg, 700)
            pg.dispatch_event("#wafTabs .item[data-tab=waf-events]", "click")
            settle(pg, 500)
            if not pg.is_visible("#wafevKind"):
                pg.click("#wafevMoreBtn")
                settle(pg, 300)
            if not pg.is_visible("#wafevKind"):
                fail("waf-api", "events type filter is missing")
            pg.select_option("#wafevKind", "api")
            settle(pg, 500)
            pg.select_option("#wafevKind", "")
            pg.dispatch_event("#wafTabs .item[data-tab=waf-api]", "click")
            settle(pg, 500)
            pg.set_viewport_size({"width": 390, "height": 800})
            pg.wait_for_timeout(400)
            pg.screenshot(path=os.path.join(args.out, "waf-api-policy-390-light.png"), full_page=True)
            check_horizontal(pg, "waf-api tab 390px")
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)
            pg.screenshot(path=os.path.join(args.out, "waf-api-policy-390-dark.png"), full_page=True)
            pg.evaluate("toggleTheme()")
            pg.set_viewport_size({"width": 1366, "height": 900})
        except Exception as ex:
            fail("waf-api", f"API protection flow failed: {' '.join(str(ex).split()[:30])}")
            pg.screenshot(path=os.path.join(args.out, "waf-api-failure.png"))
        finally:
            pg.evaluate("""host => new Promise(res => $.cjax({url: '/api/proxy/del', method: 'POST', data: {ep: host}, success: res, error: res}))""", api_host)
            pg.evaluate("""() => new Promise(res => $.cjax({url: '/api/waf/api/set', method: 'POST', data: {scope: 'policy', name: '', config: ''}, success: res, error: res}))""")

        # ---- SSO: OAuth2 provider manager and per-rule provider selection ----
        # Two fake OIDC providers (discovery only) are started here; two proxy rules are bound to them and
        # the sign-in redirect of each rule must lead to its own provider.
        current["page"] = "sso-providers"
        idps = [FakeOIDC(0), FakeOIDC(0)]
        hostA, hostB = "sso-a.smoke.invalid", "sso-b.smoke.invalid"
        api = lambda path, data: pg.evaluate("""([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d,
            success: r => res(r), error: e => res({error: 'http ' + e.status})}))""", [path, data])
        try:
            pg.goto(args.url + "/", wait_until="networkidle")
            pg.evaluate("openTabById('sso')")
            settle(pg)
            pg.click(".ssoTabs .item[data-tab='oauth2_tab']")
            pg.wait_for_selector("#oauth2ProviderList", state="visible")
            for i, (pid, idp) in enumerate(zip(("idpa", "idpb"), idps)):
                pg.click("#oauth2NewProvider")
                pg.fill("#oauth2ProviderId", pid)
                pg.fill("#oauth2ProviderName", "Fake IdP " + pid[-1].upper())
                pg.fill("#oauth2Issuer", idp.issuer)
                pg.fill("#oauth2ClientId", "client-" + pid)
                pg.fill("#oauth2ClientSecret", "secret-" + pid + "-0123456789")
                pg.click("#oauth2TestDiscovery")
                pg.wait_for_selector("#oauth2DiscoveryResult .message", timeout=8000)
                txt = pg.inner_text("#oauth2DiscoveryResult")
                if idp.issuer not in txt:
                    fail("sso-providers", "discovery test did not report the issuer: " + txt[:120])
                if i == 0:
                    pg.screenshot(path=os.path.join(args.out, "sso-provider-editor.png"), full_page=True)
                pg.click("#oauth2Settings button[type=submit]")
                pg.wait_for_selector(f"#oauth2ProviderList tr[data-id='{pid}']", timeout=8000)
            pg.screenshot(path=os.path.join(args.out, "sso-providers.png"), full_page=True)
            # the secret is never sent back to the browser
            listing = pg.evaluate("fetch('/api/sso/OAuth2/providers').then(r => r.text())")
            if "secret-idp" in listing:
                fail("sso-providers", "provider list leaks a client secret")
            # editing keeps the stored secret when the field is left empty
            pg.click("#oauth2ProviderList tr[data-id='idpa'] .oauth2EditBtn")
            if pg.input_value("#oauth2ClientSecret") != "":
                fail("sso-providers", "secret field is not empty when editing")
            pg.fill("#oauth2ProviderName", "Fake IdP A (edited)")
            pg.click("#oauth2Settings button[type=submit]")
            pg.wait_for_function("document.querySelector(\"#oauth2ProviderList tr[data-id='idpa']\").innerText.includes('edited')", timeout=8000)

            # two rules, bound to the two providers
            for host, pid in ((hostA, "idpa"), (hostB, "idpb")):
                r = api("/api/proxy/add", {"type": "host", "rootname": host, "ep": "127.0.0.1:9", "tls": False, "tlsval": False, "bypassGlobalTLS": True})
                r = r if isinstance(r, dict) else {}
            api("/api/proxy/edit", {"rootname": hostA, "authprovider": 3, "oauth2provider": "idpa"})

            # rule B is assigned through the rule editor
            pg.evaluate("openTabById('httprp')")
            settle(pg)
            pg.evaluate("listProxyEndpoints()")
            settle(pg, 900)
            pg.evaluate("h => { const b = [...document.querySelectorAll('#httpProxyList .editBtn')].find(e => e.getAttribute('rootname') === h || e.closest('tr').innerText.includes(h)); b.click(); }", hostB)
            pg.wait_for_selector("#httprpEditModal", state="visible", timeout=5000)
            settle(pg, 800)
            editor_section(pg, "security")
            pg.click(".authProviderPicker input[value='3']", force=True)
            pg.wait_for_selector(".oauth2RuleSettings", state="visible", timeout=5000)
            settle(pg, 600)
            opts = pg.eval_on_selector_all(".oauth2ProviderSelect option", "els => els.map(e => e.value)")
            if "idpa" not in opts or "idpb" not in opts:
                fail("rule-provider", f"provider dropdown lacks the configured providers: {opts}")
            pg.select_option(".oauth2ProviderSelect", "idpb")  # collected by the Save bar of the editor
            pg.fill(".oauth2RuleGroups", "staff")
            pg.press(".oauth2RuleGroups", "Tab")
            pg.click("#httprpEditModal [data-zx-save]")  # one explicit Save for the whole editor
            pg.wait_for_selector("#httprpEditModal .zx-savebar.is-success", timeout=8000)
            settle(pg, 600)
            pg.screenshot(path=os.path.join(args.out, "rule-oauth2-provider.png"))
            pg.evaluate("closeHttpRuleEditor()")
            detail = pg.evaluate("h => fetch('/api/proxy/detail?type=host&epname=' + encodeURIComponent(h)).then(r => r.json())", hostB)
            ap = (detail or {}).get("AuthenticationProvider") or {}
            if ap.get("AuthMethod") != 3 or ap.get("OAuth2ProviderID") != "idpb":
                # fall back to the API when the inline save button differs, so the routing check below still runs
                api("/api/proxy/edit", {"rootname": hostB, "authprovider": 3, "oauth2provider": "idpb", "oauth2groups": "staff"})
                detail = pg.evaluate("h => fetch('/api/proxy/detail?type=host&epname=' + encodeURIComponent(h)).then(r => r.json())", hostB)
                ap = (detail or {}).get("AuthenticationProvider") or {}
                fail("rule-provider", "rule editor did not persist the provider by itself (API fallback used)")
            if ap.get("OAuth2AllowedGroups") != "staff":
                fail("rule-provider", f"per rule group list not stored: {ap}")

            # a provider that rules use cannot be deleted
            pg.evaluate("openTabById('sso')")
            settle(pg)
            pg.click(".ssoTabs .item[data-tab='oauth2_tab']")
            pg.click("#oauth2ProviderList tr[data-id='idpa'] .oauth2EditBtn")
            pg.click("#oauth2Clear")
            # the page says why before it asks the server: a dialog that names the site, with no delete button
            pg.wait_for_selector(".zx-dialog", timeout=4000)
            dlg = pg.inner_text(".zx-dialog")
            if hostA not in dlg or "in use" not in dlg:
                fail("sso-providers", "deleting a provider in use does not name the site that uses it: " + dlg[:160])
            if pg.locator(".zx-dialog .zx-btn--danger").count():
                fail("sso-providers", "the dialog for a provider in use offers a delete button")
            pg.screenshot(path=os.path.join(args.out, "sso-provider-delete-refused.png"))
            pg.click(".zx-dialog [data-zx-cancel]")
            pg.wait_for_timeout(600)
            if pg.locator("#oauth2ProviderList tr[data-id='idpa']").count() != 1:
                fail("sso-providers", "a provider in use was deleted")
            # the server refuses as well, whatever the page does
            refused = pg.evaluate("() => new Promise(res => $.cjax({url: '/api/sso/OAuth2/providers?id=idpa', method: 'DELETE', success: res, error: e => res({error: 'http ' + e.status})}))")
            if not (refused or {}).get("error"):
                fail("sso-providers", "the API deleted a provider that a rule uses")
            used = pg.evaluate("fetch('/api/sso/OAuth2/providers').then(r => r.json())")
            if not any(p["id"] == "idpa" and hostA in (p.get("usedBy") or []) for p in used):
                fail("sso-providers", "usedBy does not list the rule that uses the provider")

            # real routing: plain HTTP listener on loopback, each Host must be sent to its own provider
            import socket
            _s = socket.socket(); _s.bind(("127.0.0.1", 0)); proxy_port = _s.getsockname()[1]; _s.close()
            api("/api/proxy/httpListenAddr", {"addr": f"127.0.0.1:{proxy_port}"})
            api("/api/proxy/useHttpsRedirect", {"set": False})
            api("/api/proxy/listenPort80", {"enable": True})
            pg.wait_for_timeout(1500)
            import http.client
            def first_hop(host, path="/private"):
                for attempt in range(40):  # the listener starts asynchronously; a loaded machine needs more than the fixed wait above
                    c = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=8)
                    try:
                        c.request("GET", path, headers={"Host": host})
                        break
                    except ConnectionRefusedError:
                        if attempt == 39:
                            raise
                        pg.wait_for_timeout(500)
                resp = c.getresponse()
                resp.read(200)
                return resp.status, resp.getheader("Location") or ""
            for host, idp, pid in ((hostA, idps[0], "idpa"), (hostB, idps[1], "idpb")):
                st, loc = first_hop(host)
                if st != 302 or not loc.startswith(idp.base + "/authorize"):
                    fail("rule-routing", f"{host}: expected a redirect to {idp.base}/authorize, got {st} {loc[:100]}")
                elif f"%2Finternal%2Foauth2%2Fp%2F{pid}" not in loc:
                    fail("rule-routing", f"{host}: redirect_uri does not carry the provider callback path: {loc[:160]}")
                else:
                    print(f"  {host} -> {loc.split('?')[0]} (ok)")
            # an exempt path works for both providers
            for host in (hostA, hostB):
                added = api("/api/proxy/auth/sso/exceptions/add", {"ep": host, "type": 0, "pattern": "/webhook", "mode": "prefix"})
                pg.wait_for_timeout(500)
                st, loc = first_hop(host, "/webhook/x")
                if st == 302 and "authorize" in loc:
                    fail("rule-routing", f"{host}: exempt path was sent to sign-in (add result {added})")
        except Exception as ex:
            fail("sso-providers", f"flow failed: {' '.join(str(ex).split()[:40])}")
            pg.screenshot(path=os.path.join(args.out, "sso-providers-failure.png"))
        finally:
            for host in (hostA, hostB):
                api("/api/proxy/del", {"ep": host})
            api("/api/proxy/listenPort80", {"enable": False})
            for idp in idps:
                idp.stop()
            for pid in ("idpa", "idpb"):
                pg.evaluate("p => new Promise(res => $.cjax({url: '/api/sso/OAuth2/providers?id=' + p, method: 'DELETE', success: res, error: res}))", pid)

        # ---- Status board: skeletons resolved, empty states, traffic map controls ----
        current["page"] = "status-board"
        pg.set_viewport_size({"width": 1366, "height": 800})
        pg.evaluate("openTabById('status')")
        settle(pg, 1500)
        if pg.evaluate("document.querySelectorAll('#glancePanel .kpiCard.skel').length") > 0:
            fail("status", "KPI cards are still in the loading (skeleton) state")
        for sel in ("#upstreamList", "#certList", "#alertList", "#latestVisitors"):
            st = pg.evaluate("sel => { const e = document.querySelector(sel); return {skel: e.querySelectorAll('.healthSkel').length, text: e.innerText.trim().length} }", sel)
            if st["skel"] or st["text"] < 5:
                fail("status", f"{sel} did not render (skeleton {st['skel']}, text {st['text']})")
        pg.click("#diagramHideBtn")
        if pg.evaluate("!!document.getElementById('trafficFlowDiagram').getAttribute('src')"):
            fail("status", "hiding the traffic map did not unload the iframe")
        pg.click("#diagramHideBtn")
        pg.wait_for_timeout(500)
        if not pg.evaluate("!!document.getElementById('trafficFlowDiagram').getAttribute('src')"):
            fail("status", "showing the traffic map did not reload the iframe")
        pg.click("#diagramAnimBtn")
        pg.wait_for_timeout(300)
        if "Resume" not in pg.inner_text("#diagramAnimBtn"):
            fail("status", "pause animation button did not switch to Resume")
        pg.click("#diagramAnimBtn")
        pg.screenshot(path=os.path.join(args.out, "status-board.png"), full_page=True)

        # ---- Visitors page ----
        current["page"] = "visitors"
        pg.evaluate("openTabById('visitors')")
        settle(pg, 1200)
        if pg.evaluate("document.querySelectorAll('#vBody .vSkel').length") > 0:
            fail("visitors", "table is still showing the loading skeleton")
        if pg.evaluate("document.getElementById('vBody').innerText.trim().length") < 10:
            fail("visitors", "table shows neither rows nor the empty state")
        api = pg.evaluate("""async () => { const o = {}; for (const u of ['/api/visitors/list?sort=password', '/api/visitors/list?via=evil', '/api/visitors/detail?ip=nope', '/api/visitors/export?format=xml'])
            o[u] = (await (await fetch(u)).json()).error || ''; return o }""")
        for u, err in api.items():
            if not err:
                fail("visitors", f"{u} was accepted")
        ex = pg.evaluate("""async () => { const r = await fetch('/api/visitors/export?format=csv'); return [r.status, r.headers.get('content-disposition') || '', (await r.text()).split('\\n')[0]] }""")
        if ex[0] != 200 or "attachment" not in ex[1] or not ex[2].startswith("ip,country"):
            fail("visitors", f"CSV export wrong: {ex}")
        pg.click("#vTabs .item[data-vtab=recent]")
        settle(pg, 800)
        for _ in range(12):
            if pg.evaluate("document.getElementById('vrBody').innerText.trim().length") >= 10:
                break
            pg.wait_for_timeout(500)
        if pg.evaluate("document.getElementById('vrBody').innerText.trim().length") < 10:
            fail("visitors", "recent visits tab shows neither rows nor the empty state")
        pg.click("#vSettingsBtn")
        settle(pg, 500)
        pg.fill("#vsAge", "45")
        pg.click("#vsSave")
        pg.wait_for_timeout(700)
        if "Saved" not in pg.inner_text("#vsMsg"):
            fail("visitors", "saving the settings did not confirm")
        pg.screenshot(path=os.path.join(args.out, "visitors-settings.png"), full_page=True)
        pg.click("#vsPurge")
        if not pg.is_visible("#vsPurgeYes"):
            fail("visitors", "purge needs a second confirmation click")
        pg.click("#vsPurgeNo")
        pg.click("#vTabs .item[data-vtab=list]")

        nav_palette(pg, ctx)

        proxy_ux(pg, ctx)

        ech_zrok_ui(pg, ctx)

        posture_ui(pg, ctx)

        history_ui(pg, ctx)

        overview_ui(pg, ctx)

        current["page"] = "site-editor"
        site_editor_ui(pg, ctx)

        ai_assistant_ui(pg, ctx)

        rules_scenario(pg, ctx)

        securityfix_ui(pg, ctx)
        input_ring_ui(pg, ctx)  # number inputs keep a real width, a focused chip has one ring
        network_system_ui(pg, ctx)

        # ---- narrow / mobile layout ----
        current["page"] = "mobile"
        pg.set_viewport_size({"width": 390, "height": 700})
        pg.reload(wait_until="networkidle")
        pg.wait_for_timeout(600)
        pg.screenshot(path=os.path.join(args.out, "mobile-closed.png"))
        # phones have no burger: the menu is the More sheet of the bottom bar
        pg.click("#zxBottomNav [data-key=more]")
        pg.wait_for_timeout(600)
        pg.evaluate("document.querySelectorAll('#mainmenu .menugroup-items').forEach(e => e.style.display='block')")
        m = pg.evaluate("""() => { const n = document.querySelector('.toolbar'); const r = n.getBoundingClientRect();
            return {sh: n.scrollHeight, ch: n.clientHeight, bottom: r.bottom, ih: innerHeight, shown: r.width > 0} }""")
        print("mobile nav metrics", m)
        if not m["shown"]:
            fail("mobile-nav", "More sheet did not open")
        if m["bottom"] > m["ih"] + 1:
            fail("mobile-nav", f"drawer extends below viewport ({m['bottom']} > {m['ih']})")
        pt = hoverpoint(pg, ".toolbar")
        pg.mouse.move(pt["x"], pt["y"])
        y0 = pg.evaluate("window.scrollY")
        pg.mouse.wheel(0, 400)
        pg.wait_for_timeout(500)
        s = pg.evaluate("[document.querySelector('.toolbar').scrollTop, window.scrollY]")
        if s[0] <= 0 or s[1] != y0:
            fail("mobile-nav", f"drawer wheel scroll wrong: nav scrollTop {s[0]}, page scrollY {s[1]}")
        pg.screenshot(path=os.path.join(args.out, "mobile-open.png"))
        for t in tabs:
            current["page"] = f"mobile/{t}"
            pg.evaluate("t => openTabById(t)", t)
            settle(pg, 500)
            check_horizontal(pg, "mobile")
            pg.screenshot(path=os.path.join(args.out, f"mobile-{t}.png"))
        blocked_view(pg)
        i18n_checks(pg, ctx)
        # runs last: it creates blocked-request records and opens Status, which the fresh-instance checks above assume absent
        crowdsec_ui(pg, ctx)
        crowdsec_setup_ui(pg, ctx)
        # runs after crowdsec_ui and last of all: it needs a fresh network plan and briefly makes this instance a Fleet hub (and puts it back)
        phase4_ui(pg, ctx)
        # the very last: it applies and undoes the enterprise baseline (and puts every setting back); it needs an existing-style instance (run.sh seeds one)
        baseline_ui(pg, ctx)
        b.close()


main()
print()
if failures:
    print(f"{len(failures)} FAILURE(S)")
    sys.exit(1)
print("OK, screenshots in", args.out)
