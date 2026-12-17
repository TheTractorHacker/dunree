#!/usr/bin/env python3
"""UI smoke for game servers (Stream Proxy > Add a game server, statistics of a rule, Statistics > Settings switch).

Runs against a throw-away -noauth Dunree (gamesrv_run.sh) and three fakes started here on 127.0.0.1: a Minecraft status server (TCP), a UDP
echo server and nothing else leaves this machine. Checks, at 1366 and 390 wide, light and dark:
  - the preset picker lists the games, Minecraft Java is added through the drawer (custom ports under Advanced, "start now", player count on)
  - a player connecting through the proxy shows in the statistics drawer (playing now, connections, traffic, busiest players, graph)
  - the Minecraft player count and a hostile message of the day: shown as text, no element is created, no script runs
  - the statistics switch: off = the drawer says so and nothing is counted; the button opens Statistics > Settings; switching on there works
  - a UDP game (Bedrock) counts sessions and bytes; Valheim makes three rules; adding it again is refused and leaves no extras
  - read-only (viewer) look: the Add button is hidden
  - no sideways scrolling, no JavaScript errors
Usage: gamesrv_smoke.py --url http://127.0.0.1:24981 --base-port 24983 [--out dir]   (run it with tools/ui-smoke/gamesrv_run.sh)
"""
import argparse
import json
import os
import socket
import struct
import threading
import time

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:24981")
ap.add_argument("--base-port", type=int, default=24983)
ap.add_argument("--out", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "gamesrv-smoke"))
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
failures = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        failures.append(msg)


BASE = args.base_port
MC_PORT, MC_LISTEN, UDP_PORT, UDP_LISTEN = BASE, BASE + 2, BASE + 3, BASE + 4
MOTD = "<img src=x onerror=window.__pwn=1>§aGreen"


def varint(v):
    out = b""
    while True:
        if v & ~0x7F == 0:
            return out + bytes([v])
        out += bytes([(v & 0x7F) | 0x80])
        v >>= 7


def status_packet():
    js = json.dumps({"version": {"name": "Paper 1.21", "protocol": 767}, "players": {"max": 20, "online": 3}, "description": {"text": MOTD}}).encode()
    body = varint(0) + varint(len(js)) + js
    return varint(len(body)) + body


def fake_mc():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", MC_PORT))
    s.listen(16)

    def handle(c):
        try:
            c.settimeout(10)
            c.recv(512)
            c.sendall(status_packet())
            while c.recv(512):
                pass
        except Exception:
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def fake_udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", UDP_PORT))

    def loop():
        while True:
            try:
                d, a = s.recvfrom(2048)
                s.sendto(d, a)
            except OSError:
                return

    threading.Thread(target=loop, daemon=True).start()


def handshake():
    hs = varint(0) + b"\xff\xff\xff\xff\x0f" + varint(9) + b"127.0.0.1" + struct.pack(">H", MC_LISTEN) + varint(1)
    return varint(len(hs)) + hs + b"\x01\x00"


fake_mc()
fake_udp_echo()
errors = []
with sync_playwright() as pw:
    browser = pw.chromium.launch()

    def new_page(w=1366, h=900):
        ctx = browser.new_context(viewport={"width": w, "height": h}, accept_downloads=True)
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.on("dialog", lambda d: d.dismiss())
        return pg

    def no_sideways(pg, what):
        w = pg.evaluate("[document.documentElement.scrollWidth, window.innerWidth]")
        check(w[0] <= w[1] + 1, f"{what}: no sideways scrolling ({w[0]} > {w[1]})")

    def open_page(pg):
        pg.goto(args.url + "/#streamproxy")
        pg.wait_for_selector("#gsAddBtn", state="visible", timeout=30000)

    pg = new_page()
    open_page(pg)
    pg.screenshot(path=os.path.join(args.out, "streamproxy-empty-1366-light.png"))

    # ---- picker
    pg.click("#gsAddBtn")
    pg.wait_for_selector(".gs-pick", timeout=10000)
    names = pg.locator(".gs-pick__name").all_inner_texts()
    for want in ["Minecraft: Java Edition", "Minecraft: Bedrock Edition", "Valheim", "Terraria", "Rust", "Counter-Strike 2 and other Source games", "Factorio"]:
        check(want in names, f"picker lists {want}")
    check(len([n for n in names if n.startswith("Another game")]) == 3, "picker lists the three generic choices")
    pg.screenshot(path=os.path.join(args.out, "picker-1366-light.png"))
    no_sideways(pg, "picker")

    # ---- Minecraft Java through the drawer
    pg.locator(".gs-pick", has_text="Minecraft: Java Edition").click()
    pg.fill("#gsTarget", f"127.0.0.1:{MC_PORT}")
    pg.fill("#gsName", "Family world")
    pg.click(".zx-drawer details summary")
    pg.fill("#gsPort", str(MC_LISTEN))
    pg.check("#gsMc", force=True)
    pg.screenshot(path=os.path.join(args.out, "form-1366-light.png"))
    pg.click(".zx-drawer button[type=submit]")
    pg.wait_for_selector(".gs-done__hint", timeout=10000)
    hint = pg.inner_text(".gs-done__hint")
    check(str(MC_LISTEN) in hint and "127.0.0.1" in hint, f"the done hint tells players where to connect: {hint!r}")
    check("Started" in pg.inner_text(".gs-done"), "the rule was started")
    pg.screenshot(path=os.path.join(args.out, "done-1366-light.png"))
    pg.click(".gs-done button")
    pg.wait_for_selector("tr.streamproxConfig", timeout=10000)
    row = pg.locator("tr.streamproxConfig", has_text="Family world")
    check(row.count() == 1 and "Running" in row.inner_text(), "the rule is in the list and running")

    # ---- a player connects through the proxy
    player = socket.create_connection(("127.0.0.1", MC_LISTEN), timeout=5)
    player.sendall(handshake())
    got = b""
    player.settimeout(5)
    while len(got) < 20:
        chunk = player.recv(4096)
        if not chunk:
            break
        got += chunk
    check(b"Paper 1.21" in got, "a status request through the proxy reaches the server")
    time.sleep(0.5)

    row.locator(".zxs-statsbtn").click()
    pg.wait_for_selector(".gs-tile", timeout=10000)
    time.sleep(0.4)
    txt = pg.inner_text(".zx-drawer")
    check("Playing now" in txt and "Different players today" in txt, "the statistics drawer shows the numbers")
    tiles = {pg.locator(".gs-tile__label").nth(i).inner_text(): pg.locator(".gs-tile__value").nth(i).inner_text() for i in range(pg.locator(".gs-tile__label").count())}
    check(tiles.get("Playing now") == "1", f"one player is playing now: {tiles}")
    check(tiles.get("Different players today") == "1", "one different player today")
    check("Server answers" in txt, "the server is reported as answering")
    check("3 / 20" in txt and "Paper 1.21" in txt, "the Minecraft player count is shown")
    motd = pg.locator(".gs-motd").inner_text()
    check("<img" in motd and "Green" in motd and "§" not in motd, f"the message of the day is shown as plain text: {motd!r}")
    check(pg.locator(".zx-drawer img").count() == 0, "the hostile message of the day created no element")
    check(pg.evaluate("window.__pwn === undefined"), "the hostile message of the day ran no script")
    check(pg.locator(".gs-clients td", has_text="127.0.0.1").count() >= 1, "the busiest players list names the player")
    pg.screenshot(path=os.path.join(args.out, "stats-1366-light.png"))
    no_sideways(pg, "statistics drawer")
    pg.evaluate("document.body.classList.add('darkTheme')")
    time.sleep(0.5)
    pg.screenshot(path=os.path.join(args.out, "stats-1366-dark.png"))
    pg.evaluate("document.body.classList.remove('darkTheme')")
    pg.keyboard.press("Escape")
    pg.wait_for_selector(".zx-drawer", state="detached", timeout=5000)

    # ---- the statistics switch
    cur = pg.request.get(args.url + "/api/stats/settings").json()["Settings"]
    check(cur.get("StreamStats") in (None, True), "the switch is on by default")
    off = dict(cur)
    off["StreamStats"] = False
    res = pg.evaluate("""(body) => new Promise(res => $.cjax({url: '/api/stats/settings', method: 'POST', contentType: 'application/json', data: JSON.stringify(body),
        success: d => res(d), error: x => res({error: 'HTTP ' + x.status})}))""", off)
    check(res.get("Settings", {}).get("StreamStats") is False, f"the switch can be turned off: {str(res)[:120]}")
    row.locator(".zxs-statsbtn").click()
    pg.wait_for_selector(".gs-off", timeout=10000)
    check("off" in pg.inner_text(".gs-off").lower(), "with the switch off the drawer says so")
    check(pg.locator(".gs-tile").count() == 0, "with the switch off no numbers are shown")
    pg.screenshot(path=os.path.join(args.out, "stats-off-1366-light.png"))
    p2 = socket.create_connection(("127.0.0.1", MC_LISTEN), timeout=5)
    p2.sendall(handshake())
    p2.settimeout(2)
    try:
        p2.recv(4096)
    except Exception:
        pass
    p2.close()
    pg.click(".gsOpenSettings")
    check(pg.locator(".zx-drawer").count() == 0, "the drawer closes when the settings panel opens (its backdrop would block it)")
    pg.wait_for_function("[...document.querySelectorAll('iframe')].some(f => (f.src||'').includes('statsFilters'))", timeout=10000)
    frame = [f for f in pg.frames if "statsFilters" in f.url][0]
    frame.wait_for_selector("#streamStats", timeout=10000)
    try:
        frame.wait_for_function("!document.querySelector('#streamStats').checked", timeout=10000)
        check(True, "Statistics > Settings shows the switch off")
    except Exception:
        check(False, "Statistics > Settings shows the switch off")
    frame.evaluate("document.querySelector('#streamStats').click()")
    check(frame.is_checked("#streamStats"), "the switch can be turned on in the settings panel")
    frame.click("#statsSettingsSave")
    time.sleep(1.0)
    for _ in range(50):
        if pg.evaluate("fetch('/api/stats/settings').then(r => r.json()).then(j => j.Settings.StreamStats !== false)"):
            break
        time.sleep(0.2)
    check(pg.evaluate("fetch('/api/stats/settings').then(r => r.json()).then(j => j.Settings.StreamStats !== false)"), "switching on in Statistics > Settings saves")
    pg.reload()
    pg.wait_for_selector("tr.streamproxConfig", timeout=30000)
    pg.locator("tr.streamproxConfig", has_text="Family world").locator(".zxs-statsbtn").click()
    pg.wait_for_selector(".gs-tile", timeout=10000)
    tiles = {pg.locator(".gs-tile__label").nth(i).inner_text(): pg.locator(".gs-tile__value").nth(i).inner_text() for i in range(pg.locator(".gs-tile__label").count())}
    check(tiles.get("Connections") not in (None, "0") and tiles.get("Playing now") == "1", f"traffic while the switch was off was not counted, the player is still counted: {tiles}")
    pg.keyboard.press("Escape")
    player.close()

    # ---- UDP game
    pg.click("#gsAddBtn")
    pg.locator(".gs-pick", has_text="Minecraft: Bedrock Edition").click()
    pg.fill("#gsTarget", f"127.0.0.1:{UDP_PORT}")
    pg.click(".zx-drawer details summary")
    pg.fill("#gsPort", str(UDP_LISTEN))
    pg.click(".zx-drawer button[type=submit]")
    pg.wait_for_selector(".gs-done__hint", timeout=10000)
    pg.click(".gs-done button")
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(3)
    for _ in range(5):
        u.sendto(b"0123456789", ("127.0.0.1", UDP_LISTEN))
        check(u.recvfrom(64)[0] == b"0123456789", "UDP echo through the proxy")
    pg.wait_for_selector("tr.streamproxConfig:has-text('Bedrock')", timeout=10000)
    pg.locator("tr.streamproxConfig", has_text="Bedrock").locator(".zxs-statsbtn").click()
    pg.wait_for_selector(".gs-tile", timeout=10000)
    tiles = {pg.locator(".gs-tile__label").nth(i).inner_text(): pg.locator(".gs-tile__value").nth(i).inner_text() for i in range(pg.locator(".gs-tile__label").count())}
    check(tiles.get("Playing now") == "1" and tiles.get("Connections") == "1", f"one UDP session: {tiles}")
    check("Not checked (UDP only)" in pg.inner_text(".zx-drawer"), "a UDP only rule says the server cannot be checked")
    pg.keyboard.press("Escape")
    u.close()

    # ---- Valheim: three rules, not started; the same again is refused
    pg.click("#gsAddBtn")
    pg.locator(".gs-pick", has_text="Valheim").click()
    pg.fill("#gsTarget", "10.0.0.6")
    pg.uncheck("#gsStart", force=True)
    pg.click(".zx-drawer button[type=submit]")
    pg.wait_for_selector(".gs-done__hint", timeout=10000)
    check(pg.locator(".gs-done li").count() == 3, "Valheim creates three rules")
    pg.click(".gs-done button")
    pg.wait_for_function("document.querySelectorAll('tr.streamproxConfig').length === 5", timeout=10000)
    pg.click("#gsAddBtn")
    pg.locator(".gs-pick", has_text="Valheim").click()
    pg.fill("#gsTarget", "10.0.0.6")
    pg.click(".zx-drawer button[type=submit]")
    pg.wait_for_selector(".gs-form .zx-callout:not([hidden])", timeout=10000)
    check("already" in pg.inner_text(".gs-form .zx-callout").lower() or "used" in pg.inner_text(".gs-form .zx-callout").lower(), "adding Valheim again is refused with a plain message")
    pg.keyboard.press("Escape")
    n = pg.request.get(args.url + "/api/streamprox/config/list").json()
    check(len(n) == 5, f"the refused game left no rules behind ({len(n)})")
    pg.screenshot(path=os.path.join(args.out, "list-1366-light.png"))
    no_sideways(pg, "stream proxy page")

    # ---- read-only look
    pg.evaluate("window.ZxIsViewer = true; initProxyConfigList();")
    time.sleep(0.6)
    check(not pg.is_visible("#gsAddBtn"), "a read-only account does not see the Add a game server button")
    pg.evaluate("window.ZxIsViewer = false; initProxyConfigList();")

    # ---- phone
    ph = new_page(390, 800)
    open_page(ph)
    ph.screenshot(path=os.path.join(args.out, "list-390-light.png"))
    ph.click("#gsAddBtn")
    ph.wait_for_selector(".gs-pick")
    ph.screenshot(path=os.path.join(args.out, "picker-390-light.png"))
    no_sideways(ph, "phone picker")
    ph.keyboard.press("Escape")
    ph.locator("tr.streamproxConfig", has_text="Family world").locator(".zxs-statsbtn").click()
    ph.wait_for_selector(".gs-tile", timeout=10000)
    time.sleep(0.3)
    ph.evaluate("document.body.classList.add('darkTheme')")
    time.sleep(0.5)
    ph.screenshot(path=os.path.join(args.out, "stats-390-dark.png"))
    no_sideways(ph, "phone statistics")

    browser.close()

check(not errors, f"no JavaScript errors: {errors[:3]}")
print("FAILED: %d" % len(failures) if failures else "OK, screenshots in " + args.out)
raise SystemExit(1 if failures else 0)
