#!/usr/bin/env python3
"""Web terminal scenario (Playwright). Needs an instance WITH authentication and -sshlb and an sshd on 127.0.0.1
(webterm_run.sh starts both).

Opens the terminal from Network tools, accepts the host key, signs in with a key file, types a command, resizes,
disconnects and connects again, checks a refused password, that another website cannot open the WebSocket, that
signing out closes the terminal, and the layout at 1100 and 390 wide, light and dark (no page scroll, no scroll
box around the terminal). Exit code 0 = pass, 1 = failures."""
import argparse, getpass, os, sys
from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:18840")
ap.add_argument("--ssh-port", default="18842")
ap.add_argument("--key", required=True)
ap.add_argument("--out", default=os.path.expanduser("~/webterm-shots"))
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


def screen(pg):
    return pg.evaluate("""() => { const b = term.buffer.active; let s = [];
        for (let i = 0; i < b.length; i++) s.push(b.getLine(i).translateToString(true)); return s.join('\\n'); }""")


def wait_screen(pg, text):
    pg.wait_for_function("""t => { if (!window.term) return false; const b = term.buffer.active;
        for (let i = 0; i < b.length; i++) if (b.getLine(i).translateToString(true).includes(t)) return true; return false; }""",
                         arg=text, timeout=15000)


def scrollers(pg):
    """elements that scroll on their own"""
    return pg.evaluate("""() => Array.from(document.querySelectorAll('body *')).filter(e => {
        const s = getComputedStyle(e); return /(auto|scroll)/.test(s.overflowY) && e.scrollHeight > e.clientHeight + 1 && e.tagName !== 'TEXTAREA';
    }).map(e => e.className || e.tagName)""")


def page_scrolls(pg):
    return pg.evaluate("""() => { const d = document.documentElement;
        return d.scrollWidth > d.clientWidth + 1 || d.scrollHeight > d.clientHeight + 1; }""")


with sync_playwright() as p:
    br = p.chromium.launch()
    errors = []
    ctx = br.new_context(viewport={"width": 1280, "height": 800})
    ctx.on("page", lambda pg: (pg.on("pageerror", lambda e: errors.append(str(e))),
                               pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)))
    pg = ctx.new_page()
    pg.goto(args.url + "/login.html")
    pg.wait_for_selector("#regsiterbtn", state="visible", timeout=8000)
    pg.fill("#username", USER); pg.fill("#magic", PW); pg.fill("#repeatMagic", PW)
    pg.click("#regsiterbtn")
    pg.wait_for_selector("#loginbtn", state="visible", timeout=8000)
    pg.fill("#username", USER); pg.fill("#magic", PW); pg.click("#loginbtn")
    pg.wait_for_url(lambda u: "login.html" not in u, timeout=8000)
    errors.clear()   # the login page's own requests before sign-in are not this scenario

    # ---- the entry point
    pg.goto(args.url + "/")
    pg.wait_for_load_state("networkidle")
    pg.evaluate("openTabById('networktool')")
    pg.wait_for_selector('#networktool [data-nt="ssh"]', state="attached")
    pg.evaluate("""document.querySelector('#networktool [data-nt="ssh"]').click()""")   # a button or, narrow, a picker
    pg.fill("#ssh_server", "127.0.0.1")
    pg.fill("#ssh_port", args.ssh_port)
    pg.fill("#ssh_username", getpass.getuser())
    with ctx.expect_page() as popup:
        pg.click("#websshTool >> text=Use a key file")
    t = popup.value
    t.set_viewport_size({"width": 1100, "height": 700})
    t.wait_for_selector("#wtKey", state="visible")
    check(t.input_value("#wtServer") == "127.0.0.1" and t.input_value("#wtPort") == args.ssh_port, "the form is filled in from Network tools")
    t.screenshot(path=f"{args.out}/1-form.png", full_page=True)
    t.set_input_files("#wtKey", args.key)
    t.click("#wtGo")

    # ---- first connection: the host key is shown first
    t.wait_for_selector("#wtHostKey", state="visible", timeout=15000)
    check("SHA256:" in t.inner_text("#wtFingerprint"), "fingerprint of the new server is shown")
    t.screenshot(path=f"{args.out}/2-hostkey.png", full_page=True)
    t.click("#wtTrust")
    t.wait_for_selector("#wtTerm .xterm", timeout=15000)
    t.keyboard.type("echo mark-$((6*7)); echo term=$TERM\n")
    wait_screen(t, "mark-42")
    wait_screen(t, "term=xterm-256color")
    check(True, "typing reaches the server and its output is shown")
    check(t.inner_text("#wtTitle").endswith("@127.0.0.1:" + args.ssh_port), "the title names the server", t.inner_text("#wtTitle"))
    t.set_viewport_size({"width": 800, "height": 500})
    t.wait_for_timeout(500)
    cols, rows = t.evaluate("[term.cols, term.rows]")
    t.keyboard.type("sleep 0.5; stty size\n")
    wait_screen(t, f"{rows} {cols}")
    check(True, "the server follows the window size", f"{rows} {cols}")
    t.keyboard.type("seq 1 200\n")
    wait_screen(t, "200")
    for w, h, name in ((1100, 700, "wide"), (390, 740, "phone")):
        t.set_viewport_size({"width": w, "height": h})
        t.wait_for_timeout(400)
        check(not page_scrolls(t), f"{name}: the page itself does not scroll")
        extra = [c for c in scrollers(t) if "xterm" not in str(c)]
        check(not extra, f"{name}: no scroll box besides the terminal", str(extra))
        t.screenshot(path=f"{args.out}/3-terminal-{name}.png")

    # ---- disconnect, connect again (the key is on record now)
    t.click("#wtDisconnect")
    t.wait_for_selector("#wtReconnect", state="visible")
    check(t.inner_text("#wtState") == "Disconnected", "disconnect ends the session")
    t.click("#wtReconnect")
    t.click("#wtGo")
    t.wait_for_selector("#wtTerm .xterm", timeout=15000)
    check(not t.is_visible("#wtHostKey"), "a known server is not asked about again")

    # ---- another website cannot open the socket, and a ticket works once
    other = br.new_context()
    op = other.new_page()
    refused = op.evaluate("""u => new Promise(r => { const s = new WebSocket(u); s.onopen = () => r(false); s.onerror = () => r(true); })""",
                          args.url.replace("http", "ws", 1) + "/api/tools/webssh/terminal?id=x")
    check(refused, "a page that is not signed in cannot open the terminal socket")
    other.close()
    used = pg.evaluate("""() => new Promise(r => { const s = new WebSocket(location.origin.replace('http', 'ws') + '/api/tools/webssh/terminal?id=nothing');
        s.onmessage = e => r(JSON.parse(e.data).code); s.onerror = () => r('error'); })""")
    check(used == "link", "an unknown ticket is refused", used)

    # ---- a password that is refused
    t2 = ctx.new_page()
    t2.set_viewport_size({"width": 390, "height": 740})
    t2.goto(args.url + "/tools/sshconn.html")
    t2.fill("#wtServer", "127.0.0.1"); t2.fill("#wtPort", args.ssh_port); t2.fill("#wtUser", getpass.getuser())
    t2.click("#wtGo")
    either = """() => ['wtPrompt', 'wtEnd'].some(i => { const e = document.getElementById(i); return e && e.offsetParent !== null; })"""
    asked = 0
    for _ in range(4):
        t2.wait_for_function(either, timeout=30000)
        if t2.is_visible("#wtEnd"):
            break
        asked += 1
        t2.screenshot(path=f"{args.out}/4-password-phone.png", full_page=True)
        t2.fill("#wtAnswer0", "not-the-password")
        t2.click("#wtAnswerForm button")
        t2.wait_for_timeout(300)
    t2.wait_for_selector("#wtEnd", state="visible", timeout=30000)
    check(asked > 0, "the password is asked for")
    check("refused" in t2.inner_text("#wtEndText"), "a wrong password is explained", t2.inner_text("#wtEndText"))
    check(t2.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), "phone: no sideways scroll")
    t2.screenshot(path=f"{args.out}/5-refused-phone.png", full_page=True)
    t2.evaluate("localStorage.setItem('theme', 'dark')")
    t2.reload()
    t2.screenshot(path=f"{args.out}/6-form-dark-phone.png", full_page=True)
    t2.evaluate("localStorage.setItem('theme', 'light')")

    # ---- a link alone never connects; a window that Dunree opened does
    link = pg.evaluate("""a => location.origin + '/tools/sshconn.html#' + encodeURIComponent(JSON.stringify(a))""",
                       {"server": "127.0.0.1", "port": args.ssh_port, "username": getpass.getuser(), "key": False})
    t3 = ctx.new_page()
    t3.goto(link)
    t3.wait_for_timeout(1500)
    check(t3.is_visible("#wtGo") and t3.input_value("#wtServer") == "127.0.0.1", "a link only fills in the form")
    t3.close()
    with ctx.expect_page() as opened:
        pg.evaluate("u => { window.open(u, 'own'); }", link)
    t4 = opened.value
    t4.wait_for_selector("#wtAnswer0", state="visible", timeout=30000)
    check(t4.inner_text("#wtTarget").endswith("@127.0.0.1:" + args.ssh_port), "the password question names the server", t4.inner_text("#wtTarget"))
    t4.close()

    # ---- signing out closes the open terminal
    pg.evaluate("""() => $.cjax({url: '/api/auth/logout', method: 'POST'})""")
    t.wait_for_selector("#wtReconnect", state="visible", timeout=15000)
    wait_screen(t, "signed out")
    check(True, "signing out closes the terminal")
    t.screenshot(path=f"{args.out}/7-signed-out.png")

    # the refused sockets and the admin page's polling after sign-out are expected
    real = [e for e in errors if "WebSocket" not in e and "401" not in e and "Unauthorized" not in e]
    check(not real, "no script or console errors", str(real[:5]))
    br.close()

print("\n%d failure(s)" % len(failures))
sys.exit(1 if failures else 0)
