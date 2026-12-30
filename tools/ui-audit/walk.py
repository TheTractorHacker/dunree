#!/usr/bin/env python3
"""Whole-app walk: every page of the new menu, as admin and as viewer, at 390 / 820 / 1366 px, light and dark.

Starts its own throw-away instance (auth on, HTTPS auto, like a real install), registers an admin, creates a viewer, adds a few
sites and sends some served and blocked traffic, then for every role x width x theme opens every page of ZxNav.pages() and checks:
console errors / uncaught exceptions, HTTP >= 400 answers, a horizontally scrolling page, nested scroll boxes, visible cards or
tiles with nothing in them, and pages of the app that the menu cannot reach. It also tries Ctrl K, the Recent menu and the
old #tag deep links. A full-page screenshot of every state goes to OUT/shots/<role>-<width>-<theme>/<tag>.png.
Usage: walk.py --out DIR [--roles admin,viewer] [--widths 390,820,1366] [--themes light,dark] [--tags a,b]
Exit 1 on any finding. Needs a python with playwright (see DEVELOPMENT.md, "UI smoke test").
"""
import argparse, json, os, re, ssl, subprocess, sys, threading, time, http.server, urllib.request, urllib.error

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.abspath(os.path.join(here, "..", ".."))
sys.path.insert(0, os.path.join(root, "tools", "e2e-admin"))
import lib  # noqa: E402
from lib import Instance  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--out", required=True)
ap.add_argument("--roles", default="admin,viewer")
ap.add_argument("--widths", default="390,820,1366")
ap.add_argument("--themes", default="light,dark")
ap.add_argument("--tags", default="")
ap.add_argument("--audit", action="store_true", help="also run audit.py (sub tabs, icons, labels, contrast, console, requests) for each role at 390 / 820 / 1366")
ap.add_argument("--probe", default="", help="JS to evaluate on each opened page at the first width (debugging)")
ap.add_argument("--allow", action="append", default=[], help="regex of console / request messages to ignore")
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)

NESTED_JS = open(os.path.join(root, "tools", "ui-smoke", "nested_scroll_smoke.py")).read().split('JS = r"""')[1].split('"""')[0]

CHECK_JS = r"""
() => {
  const out = {hscroll: 0, wide: [], empty: [], clipped: [], toast: []};
  const mb = document.getElementById('messageBox'); if (mb && mb.offsetParent !== null && /red/.test(mb.className)) out.toast.push('msgbox: ' + mb.textContent.trim().slice(0, 100));
  document.querySelectorAll('.zx-toast--error, .zx-toast--danger').forEach(e => { if (e.offsetParent !== null) out.toast.push('toast: ' + e.textContent.trim().slice(0, 100)); });
  const de = document.documentElement;
  out.hscroll = de.scrollWidth - de.clientWidth;
  if (out.hscroll > 1) {
    out.wide = [...document.querySelectorAll('.contentWindow *')].filter(e => e.offsetParent !== null && e.getBoundingClientRect().right > de.clientWidth + 1 && !e.closest('.zx-scrollx, pre, table, .zx-codebox'))
      .slice(0, 5).map(e => e.tagName.toLowerCase() + '.' + String(e.className).split(' ').slice(0, 2).join('.') + ' right=' + Math.round(e.getBoundingClientRect().right));
  }
  // a visible card / tile with nothing in it (no text, picture, svg, canvas, input)
  document.querySelectorAll('.contentWindow .zx-card, .contentWindow [class*="tile"], .contentWindow [class*="Tile"]').forEach(e => {
    if (e.offsetParent === null) return;
    const r = e.getBoundingClientRect(); if (r.width < 40 || r.height < 20) return;
    if (e.children.length > 6) return;
    if ((e.textContent || '').trim() === '' && !e.querySelector('svg, img, canvas, input, select, textarea, iframe, i.icon')) {
      out.empty.push(e.tagName.toLowerCase() + '#' + e.id + '.' + String(e.className).split(' ').slice(0, 3).join('.'));
    }
  });
  // text cut off without a title and without an ellipsis (overflow hidden, content wider than the box)
  document.querySelectorAll('.contentWindow *').forEach(e => {
    if (e.offsetParent === null || e.children.length > 0 || e.closest('.zx-sr-only, .sr-only')) return;
    const cs = getComputedStyle(e);
    if (cs.overflowX !== 'hidden' && cs.overflow !== 'hidden') return;
    if (e.scrollWidth > e.clientWidth + 2 && e.clientWidth > 0 && !e.title && !e.closest('[title]') && cs.textOverflow !== 'ellipsis' && (e.textContent || '').trim().length > 2) {
      out.clipped.push(e.tagName.toLowerCase() + '.' + String(e.className).split(' ').slice(0, 2).join('.') + ' "' + (e.textContent || '').trim().slice(0, 40) + '" ' + e.scrollWidth + '>' + e.clientWidth);
    }
  });
  return out;
}
"""

ARRIVED_JS = "s => { const e = document.querySelector(s); return !!e && (e.offsetParent !== null || e.classList.contains('active')); }"
allow = [re.compile(a) for a in args.allow] + [re.compile(r"favicon"), re.compile(r"ERR_(NAME_NOT_RESOLVED|INTERNET_DISCONNECTED|CONNECTION|ABORTED|BLOCKED_BY)")]
findings = []


def bad(role, w, theme, page, kind, detail):
    findings.append((role, w, theme, page, kind, detail))
    print(f"  FINDING {role}/{w}/{theme} {page}: {kind}: {detail}", flush=True)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
bport = srv.server_address[1]

BIN = os.path.join(args.out, "dunree-walk")
subprocess.check_call(["go", "build", "-o", BIN, "."], cwd=os.path.join(root, "src"), env=dict(os.environ, GOTMPDIR=os.path.expanduser("~/.cache/go-tmp")))
lib.BIN = BIN
inst = Instance("walk", noauth=False, tls=True, flags=["-webui_tls", "auto"])
inbound = lib.alloc_port()
inst.flags += ["-default_inbound_port", str(inbound)]
inst.start()
try:
    c = inst.client
    c.refresh_csrf()
    c.post("/api/auth/register", username="admin", password="adminpass1", email="admin@example.com")
    c.login("admin", "adminpass1")
    st, js = c.post("/api/users/action", action="create", username="viewer", password="viewerpass1", role="viewer")
    print("create viewer", st, js)
    hosts = ["app.lan", "files.lan", "wiki.lan", "grafana.lan", "nas.lan", "git.lan", "phone-a-very-long-subdomain-name-for-the-phone-test.internal.example.org"]
    for h in hosts:
        c.post("/api/proxy/add", type="host", rootname=h, ep=f"127.0.0.1:{bport}", tls="false", tlsval="false", bypassGlobalTLS="false")

    def hit(host):
        for scheme in ("https", "http"):
            try:
                x = ssl.create_default_context(); x.check_hostname = False; x.verify_mode = ssl.CERT_NONE
                return urllib.request.urlopen(urllib.request.Request(f"{scheme}://127.0.0.1:{inbound}/", headers={"Host": host}), timeout=5, context=x).status
            except urllib.error.HTTPError as e:
                if e.code == 400: continue
                return e.code
            except Exception: continue
        return 0
    time.sleep(1)
    for n in range(120): hit(hosts[n % len(hosts)])
    c.post("/api/blacklist/ip/add", ip="127.0.0.1"); c.post("/api/blacklist/enable", enable="true")
    for n in range(30): hit(hosts[n % 3])
    c.post("/api/blacklist/enable", enable="false"); c.post("/api/blacklist/ip/remove", ip="127.0.0.1")
    for n in range(30): hit(hosts[n % len(hosts)])
    time.sleep(2)

    cookies = {}
    for role, (u, p) in {"admin": ("admin", "adminpass1"), "viewer": ("viewer", "viewerpass1")}.items():
        cl = lib.Client(inst.url)
        st, js = cl.login(u, p)
        print("login", role, st)
        cookies[role] = [{"name": ck.name, "value": ck.value, "url": inst.url} for ck in cl.jar]

    functiontabs = re.findall(r'class="functiontab"[^>]*', open(os.path.join(root, "src/web/index.html")).read())
    index_ids = re.findall(r'<div id="([^"]+)" class="functiontab"', open(os.path.join(root, "src/web/index.html")).read())
    with sync_playwright() as p:
        b = p.chromium.launch()
        for role in args.roles.split(","):
            for w in [int(x) for x in args.widths.split(",")]:
                for theme in args.themes.split(","):
                    h = 800 if w > 700 else 844   # 800: a laptop window, so a menu that needs a scrollbar of its own shows up
                    ctx = b.new_context(viewport={"width": w, "height": h}, color_scheme=theme, ignore_https_errors=True, has_touch=w < 700, is_mobile=w < 700)
                    ctx.add_cookies(cookies[role])
                    pg = ctx.new_page()
                    cur = {"page": "init"}

                    def on_console(m, role=role, w=w, theme=theme, cur=cur):
                        if m.type == "error":
                            msg = m.text + " " + m.location.get("url", "")
                            if not any(a.search(msg) for a in allow): bad(role, w, theme, cur["page"], "console", msg[:200])
                    def on_resp(r, role=role, w=w, theme=theme, cur=cur):
                        if r.status >= 400:
                            msg = f"{r.status} {r.url}"
                            if not any(a.search(msg) for a in allow): bad(role, w, theme, cur["page"], "http", msg[:200])
                    pg.on("console", on_console)
                    pg.on("pageerror", lambda e, role=role, w=w, theme=theme, cur=cur: bad(role, w, theme, cur["page"], "uncaught", str(e)[:200]))
                    pg.on("response", on_resp)
                    pg.goto(inst.url + "/", wait_until="networkidle")
                    pg.wait_for_selector("#mainmenu .item", state="attached")
                    if theme == "dark" and not pg.evaluate("document.body.classList.contains('darkTheme')"):
                        pg.evaluate("toggleTheme()"); pg.wait_for_timeout(300)
                    if theme == "light" and pg.evaluate("document.body.classList.contains('darkTheme')"):
                        pg.evaluate("toggleTheme()"); pg.wait_for_timeout(300)
                    pages = pg.evaluate("ZxNav.pages().map(p => p.tag)")
                    # menu shortcuts have no container of their own: they open a section of another page
                    shortcuts = pg.evaluate("Object.fromEntries(ZxNav.pages().filter(p => p.go).map(p => [p.tag, p.go]))")
                    if not (role == "admin" and w == 1366 and theme == "light"):
                        pass
                    else:
                        # menu coverage: every page container of index.html must be a menu entry (or one of the known helper containers)
                        missing = [i for i in index_ids if i not in pages and i not in ("qstart", "pluginContextWindow")]
                        if missing: bad(role, w, theme, "navigation", "unreachable", "page containers not in the menu: " + ", ".join(missing))
                    tags = args.tags.split(",") if args.tags else pages
                    d = os.path.join(args.out, "shots", f"{role}-{w}-{theme}"); os.makedirs(d, exist_ok=True)
                    print(f"[{role}/{w}/{theme}] {len(tags)} pages", flush=True)
                    for tag in tags:
                        cur["page"] = tag
                        try:
                            go = shortcuts.get(tag)
                            if go:   # as a click on the menu entry does it
                                pg.goto(inst.url + "/#home"); pg.wait_for_timeout(700)
                                pg.evaluate("t => document.querySelector('a.item[data-go=\"' + t + '\"]').click()", tag)
                                pg.wait_for_timeout(1500)
                            else:
                                pg.goto(inst.url + "/#" + tag); pg.evaluate("t => openTabById(t)", tag)
                            pg.wait_for_timeout(1500)
                            try: pg.wait_for_load_state("networkidle", timeout=4000)
                            except Exception: pass
                            shown = go["page"] if go else tag
                            if not pg.evaluate("t => { const e = document.getElementById(t); return !!e && e.offsetParent !== null; }", shown):
                                bad(role, w, theme, tag, "not-shown", "the page container is not visible after opening it"); continue
                            if go and go.get("at") and not pg.evaluate(ARRIVED_JS, go["at"]):
                                bad(role, w, theme, tag, "not-shown", "the menu shortcut did not bring up " + go["at"]); continue
                            if args.probe: print("  PROBE", tag, pg.evaluate(args.probe), flush=True)
                            r = pg.evaluate(CHECK_JS)
                            if r["hscroll"] > 1: bad(role, w, theme, tag, "hscroll", f"page scrolls sideways by {r['hscroll']}px; " + "; ".join(r["wide"]))
                            for e in r["toast"][:3]: bad(role, w, theme, tag, "error-toast", e)
                            for e in r["empty"][:5]: bad(role, w, theme, tag, "empty-tile", e)
                            for e in r["clipped"][:5]: bad(role, w, theme, tag, "clipped", e)
                            for e in pg.evaluate(NESTED_JS): bad(role, w, theme, tag, "nested-scroll", e)
                            if w >= 749:   # the navigation column must fit its window: no scrollbar inside the menu
                                nv = pg.evaluate("(() => { const t = document.querySelector('.toolbar'); const m = document.getElementById('mainmenu'); if (!t) return 0; const o = t.scrollHeight - t.clientHeight; const o2 = m && getComputedStyle(m).overflowY !== 'visible' ? m.scrollHeight - m.clientHeight : 0; return Math.max(o, o2); })()")
                                if nv > 1: bad(role, w, theme, tag, "nav-overflow", f"the navigation column is {nv}px taller than its window (it would scroll inside)")
                            pg.screenshot(path=os.path.join(d, tag + ".png"), full_page=True)
                        except Exception as ex:
                            bad(role, w, theme, tag, "crash", str(ex).splitlines()[0][:200])
                    # Ctrl K must open a menu shortcut too
                    for tag, go in (shortcuts.items() if theme == "light" and not args.tags or set(args.tags.split(",")) & set(shortcuts) else []):
                        cur["page"] = "palette/" + tag
                        try:
                            pg.goto(inst.url + "/#home"); pg.wait_for_timeout(1200)
                            label = pg.evaluate("t => ZxNav.pages().find(p => p.tag === t).label", tag)
                            pg.keyboard.press("Control+k"); pg.wait_for_timeout(400)
                            pg.keyboard.type(label); pg.wait_for_timeout(400); pg.keyboard.press("Enter"); pg.wait_for_timeout(2000)
                            if not pg.evaluate(ARRIVED_JS, go["at"]): bad(role, w, theme, "palette", "ctrl-k", "Ctrl K + '" + label + "' did not bring up " + go["at"])
                        except Exception as ex:
                            bad(role, w, theme, "palette/" + tag, "crash", str(ex).splitlines()[0][:200])
                    cur["page"] = "palette/recent"
                    if theme == "light":
                        try:
                            pg.goto(inst.url + "/#home"); pg.wait_for_timeout(1200)
                            pg.keyboard.press("Control+k"); pg.wait_for_timeout(400)
                            pg.keyboard.type("waf"); pg.wait_for_timeout(300); pg.keyboard.press("Enter"); pg.wait_for_timeout(900)
                            if not pg.evaluate("location.hash.indexOf('waf') >= 0"): bad(role, w, theme, "palette", "ctrl-k", "Ctrl K + 'waf' + Enter did not open the WAF page (hash " + pg.evaluate("location.hash") + ")")
                            rec = pg.locator('#zxRecentBtn').first
                            if w >= 820:
                                if rec.count() == 0 or not rec.is_visible(): bad(role, w, theme, "recent", "missing", "no Recent control in the top bar")
                                else:
                                    rec.click(); pg.wait_for_timeout(400)
                                    n = pg.evaluate("document.querySelectorAll('.zx-menu a, .zx-menu button, .zx-menu [role=menuitem]').length")
                                    if not n: bad(role, w, theme, "recent", "empty", "the Recent menu lists no pages after visiting several")
                                    pg.keyboard.press("Escape")
                        except Exception as ex:
                            bad(role, w, theme, "palette/recent", "crash", str(ex).splitlines()[0][:200])
                    ctx.close()
        b.close()
    if args.audit:
        for role in args.roles.split(","):
            cf = os.path.join(args.out, f"cookies-{role}.json"); json.dump(cookies[role], open(cf, "w"))
            od = os.path.join(args.out, f"audit-{role}")
            cmd = [sys.executable, os.path.join(here, "audit.py"), "--url", inst.url, "--out", od, "--cookies", cf, "--viewports", "mobile,tablet,desktop", "--report-only", "--max-contrast", "120"]
            for a in args.allow: cmd += ["--allow", a]
            print("audit", role, flush=True); subprocess.call(cmd)
finally:
    inst.stop(); srv.shutdown()

with open(os.path.join(args.out, "walk-report.json"), "w") as fh: json.dump(findings, fh, indent=1)
print(f"\n{len(findings)} findings. Report: {args.out}/walk-report.json")
sys.exit(1 if findings else 0)
