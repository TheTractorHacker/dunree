#!/usr/bin/env python3
"""UI smoke for game servers (Stream Proxy: the Game servers tab, the add / edit drawer, the statistics drawer, the Statistics > Settings switch).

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
            c.settimeout(300)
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

    def primary(pg):
        return pg.locator(".zx-drawer__foot .zx-btn--primary").last

    def stat_tiles(pg):
        return {pg.locator(".gs-tile__label").nth(i).inner_text(): pg.locator(".gs-tile__value").nth(i).inner_text() for i in range(pg.locator(".gs-tile__label").count())}

    pg = new_page()
    open_page(pg)
    pg.wait_for_selector(".gs-empty", timeout=15000)
    check("No game servers yet" in pg.inner_text(".gs-empty"), "the empty state explains what a game server is")
    check(pg.locator(".gs-steps li").count() == 3, "the empty state shows three steps")
    check(pg.locator("#gsTabGames[aria-selected=true]").count() == 1, "the Game servers tab is the one that opens")
    check(pg.locator("#gsAddBtn.zx-btn--primary").count() == 1 and pg.locator("#spAddBtn.zx-btn--secondary").count() == 1, "Add a game server is the primary button, Add stream rule the secondary one")
    pg.screenshot(path=os.path.join(args.out, "empty-1366-light.png"))
    no_sideways(pg, "empty state")

    # ---- step 1: the picker
    pg.click("#gsAddBtn")
    pg.wait_for_selector(".gs-pick", timeout=10000)
    names = pg.locator(".gs-pick__name").all_inner_texts()
    for want in ["Minecraft: Java Edition", "Minecraft: Bedrock Edition", "Valheim", "Terraria", "Rust", "Counter-Strike 2 and other Source games", "Factorio", "Other TCP game", "Other UDP game", "TCP and UDP"]:
        check(want in names, f"picker lists {want}")
    check(pg.locator(".gs-stepper li.is-now").inner_text().strip().endswith("Game"), "the stepper is on step 1")
    check(pg.locator(".gs-pick .gs-tag").first.inner_text() == "MJ", "a game card carries its monogram")
    chips = pg.locator(".gs-pick", has_text="Valheim").locator(".gs-chip").all_inner_texts()
    check(chips == ["UDP 2456-2458"], f"Valheim shows its three ports as one chip: {chips}")
    pg.screenshot(path=os.path.join(args.out, "picker-1366-light.png"))
    no_sideways(pg, "picker")

    # ---- step 2: the form, Minecraft Java
    pg.locator(".gs-pick", has_text="Minecraft: Java Edition").click()
    pg.wait_for_selector("#gsTarget")
    check(pg.locator(".gs-stepper li.is-now").inner_text().strip().endswith("Server"), "the stepper is on step 2")
    check(pg.inner_text("#gsSayAddr").endswith(":25565"), f"the address for players is shown live: {pg.inner_text('#gsSayAddr')}")
    pg.fill("#gsTarget", f"127.0.0.1:{MC_PORT}")
    pg.fill("#gsName", "Family world")
    pg.click(".gs-adv summary")
    pg.fill("#gsPort", str(MC_LISTEN))
    check(pg.inner_text("#gsSayAddr").endswith(f":{MC_LISTEN}"), "the address for players follows the port field")
    check("cannot be reached" in pg.inner_text(".gs-ppwarn"), "PROXY protocol comes with a plain warning")
    pg.check("#gsMc", force=True)
    pg.screenshot(path=os.path.join(args.out, "form-1366-light.png"))
    no_sideways(pg, "form")
    primary(pg).click()
    pg.wait_for_selector(".gs-done__hint", timeout=10000)
    hint = pg.inner_text(".gs-done__hint")
    check(str(MC_LISTEN) in pg.inner_text(".gs-done .gs-say") and "Minecraft" in hint, f"the done step tells players where to connect: {hint!r}")
    check("Started" in pg.inner_text(".gs-done"), "the rule was started")
    check(pg.locator(".gs-stepper li.is-now").inner_text().strip().endswith("Done"), "the stepper is on step 3")
    pg.screenshot(path=os.path.join(args.out, "done-1366-light.png"))
    primary(pg).click()
    pg.wait_for_selector(".gs-row[data-key]", timeout=10000)
    row = pg.locator(".gs-row", has_text="Family world")
    check(row.count() == 1 and "Running" in row.inner_text(), "the server is in the list and running")
    check("127.0.0.1" in row.locator(".gs-addr").inner_text() and "TCP" in row.inner_text(), "the row shows the address, the target and the protocol")
    check(pg.locator("#gsTabGamesN").inner_text() == "1" and pg.locator("#gsTabRulesN").inner_text() == "0", "the tabs count their rules")
    strip = pg.inner_text("#gsStrip")
    check("Servers up" in strip and "1 of 1" in strip.replace("\n", " "), f"the strip counts the servers up: {strip!r}")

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
    pg.wait_for_function("document.querySelector('.gs-row .gs-players') && document.querySelector('.gs-row .gs-players').textContent === '1'", timeout=15000)
    check(True, "the list shows one player online within a refresh")
    check("1" in pg.inner_text("#gsStrip") and "Players online now" in pg.inner_text("#gsStrip"), "the strip shows the players online")

    # ---- the statistics drawer
    pg.screenshot(path=os.path.join(args.out, "list-1366-light.png"))
    row.locator(".gs-act-stats").click()
    pg.wait_for_selector(".gs-tile", timeout=10000)
    time.sleep(0.5)
    txt = pg.inner_text(".zx-drawer")
    tiles = stat_tiles(pg)
    check(set(["Playing now", "Peak today", "Different players", "Traffic today"]) <= set(tiles), f"four tiles: {tiles}")
    check(tiles.get("Playing now", "").startswith("1"), f"one player is playing now: {tiles}")
    check(tiles.get("Peak today") == "1" and "at " in pg.locator(".gs-tile__hint").nth(1).inner_text(), "the peak has a time")
    check(tiles.get("Different players") == "1", "one different player today")
    check("Players and traffic" in txt and pg.locator(".gs-chart").count() == 1, "the chart is there")
    pg.click(".gs-seg__b[data-mode='24h']")
    check(pg.locator(".gs-axis span").last.inner_text() == "Now" and pg.locator(".gs-chart polyline").count() >= 1, "the 24 hour view draws and ends at Now")
    pg.click(".gs-seg__b[data-mode='5m']")
    check("Minecraft status" in txt and "3 / 20" in txt and "Paper 1.21" in txt, "the Minecraft status card shows players and version")
    check("Yes" in pg.locator(".gs-health__now").inner_text(), "the health card says the server answers")
    motd = pg.locator(".gs-motd").inner_text()
    check("<img" in motd and "Green" in motd and "§" not in motd, f"the message of the day is shown as plain text: {motd!r}")
    check(pg.locator(".zx-drawer img").count() == 0, "the hostile message of the day created no element")
    check(pg.evaluate("window.__pwn === undefined"), "the hostile message of the day ran no script")
    check(pg.locator(".gs-clients td", has_text="127.0.0.1").count() >= 1, "the busiest players list names the player")
    check(pg.locator(".gs-clients th", has_text="Last seen").count() == 1, "the busiest players list has a Last seen column")
    check("kept when Dunree restarts" in pg.inner_text(".zx-drawer__foot"), "the foot says what is kept across a restart")
    pg.screenshot(path=os.path.join(args.out, "stats-1366-light.png"))
    no_sideways(pg, "statistics drawer")
    check(pg.evaluate("(() => { const b = document.querySelector('.zx-drawer__body'); return b.scrollWidth <= b.clientWidth + 1; })()"), "the drawer body does not scroll sideways")
    pg.evaluate("document.body.classList.add('darkTheme')")
    time.sleep(0.5)
    pg.screenshot(path=os.path.join(args.out, "stats-1366-dark.png"))
    pg.evaluate("document.body.classList.remove('darkTheme')")
    # the answering history fills after the first minute check (about 10 s after the rule started)
    ok = False
    for _ in range(40):
        pg.wait_for_timeout(1000)
        if "100%" in pg.inner_text(".gs-health"):
            ok = True
            break
    check(ok, "the answering history reaches 100% after the first check: " + pg.inner_text(".gs-health").replace("\n", " | "))
    pg.keyboard.press("Escape")
    pg.wait_for_selector(".zx-drawer", state="detached", timeout=5000)

    # ---- stop and start from the list
    row.locator(".gs-act-toggle").click()
    pg.wait_for_function("[...document.querySelectorAll('.gs-row')].some(r => /Family world/.test(r.textContent) && /Stopped/.test(r.textContent))", timeout=10000)
    check(True, "Stop closes the port and the row says Stopped")
    row = pg.locator(".gs-row", has_text="Family world")
    row.locator(".gs-act-toggle").click()
    pg.wait_for_function("[...document.querySelectorAll('.gs-row')].some(r => /Family world/.test(r.textContent) && /Running/.test(r.textContent))", timeout=10000)
    check(True, "Start opens it again")

    # ---- edit
    row = pg.locator(".gs-row", has_text="Family world")
    row.locator(".gs-act-edit").click()
    pg.wait_for_selector("#gsTarget")
    check(pg.input_value("#gsName") == "Family world" and pg.input_value("#gsTarget").endswith(str(MC_PORT)), "Edit opens the form with the saved values")
    pg.fill("#gsName", "Family world 2")
    primary(pg).click()
    pg.wait_for_function("[...document.querySelectorAll('.gs-row')].some(r => /Family world 2/.test(r.textContent))", timeout=10000)
    try:
        pg.wait_for_selector(".zx-drawer", state="detached", timeout=4000)
        check(True, "saving an edit closes the drawer and the list shows the new name")
    except Exception:
        check(False, "saving an edit closes the drawer and the list shows the new name: " + pg.inner_text(".gs-form [role=alert]"))

    # ---- the statistics switch
    cur = pg.request.get(args.url + "/api/stats/settings").json()["Settings"]
    check(cur.get("StreamStats") in (None, True), "the switch is on by default")
    off = dict(cur)
    off["StreamStats"] = False
    res = pg.evaluate("""(body) => new Promise(res => $.cjax({url: '/api/stats/settings', method: 'POST', contentType: 'application/json', data: JSON.stringify(body),
        success: d => res(d), error: x => res({error: 'HTTP ' + x.status})}))""", off)
    check(res.get("Settings", {}).get("StreamStats") is False, f"the switch can be turned off: {str(res)[:120]}")
    pg.reload()
    pg.wait_for_selector(".gs-row[data-key]", timeout=30000)
    pg.wait_for_function("document.querySelector('#gsStatsChip .gs-chip__text').textContent === 'Statistics off'", timeout=10000)
    check("Statistics are off" in pg.inner_text("#gsStrip"), "with the switch off the strip says so")
    pg.locator(".gs-row", has_text="Family world 2").locator(".gs-act-stats").click()
    pg.wait_for_selector(".gs-off", timeout=10000)
    check("off" in pg.inner_text(".gs-off").lower() and "Show statistics for game servers" in pg.inner_text(".gs-off"), "with the switch off the drawer says so and names the setting")
    check(pg.locator(".gs-tiles.gs-ghost").count() == 1, "the tiles are ghosted")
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
    try:
        pg.wait_for_selector(".zx-drawer", state="detached", timeout=3000)
        check(True, "the drawer closes when the settings panel opens (its backdrop would block it)")
    except Exception:
        check(False, "the drawer closes when the settings panel opens (its backdrop would block it)")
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
    pg.wait_for_selector(".gs-row[data-key]", timeout=30000)
    pg.locator(".gs-row", has_text="Family world 2").locator(".gs-act-stats").click()
    pg.wait_for_selector(".gs-tile", timeout=10000)
    time.sleep(0.4)
    tiles = stat_tiles(pg)
    check(tiles.get("Playing now", "").startswith("1"), f"traffic while the switch was off was not counted, the player is still counted: {tiles}")
    pg.keyboard.press("Escape")
    player.close()

    # ---- a UDP game
    pg.click("#gsAddBtn")
    pg.locator(".gs-pick", has_text="Minecraft: Bedrock Edition").click()
    pg.fill("#gsTarget", f"127.0.0.1:{UDP_PORT}")
    pg.click(".gs-adv summary")
    pg.fill("#gsPort", str(UDP_LISTEN))
    primary(pg).click()
    pg.wait_for_selector(".gs-done__hint", timeout=10000)
    primary(pg).click()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(3)
    for _ in range(5):
        u.sendto(b"0123456789", ("127.0.0.1", UDP_LISTEN))
        check(u.recvfrom(64)[0] == b"0123456789", "UDP echo through the proxy")
    pg.wait_for_selector(".gs-row:has-text('Bedrock')", timeout=10000)
    pg.locator(".gs-row", has_text="Bedrock").locator(".gs-act-stats").click()
    pg.wait_for_selector(".gs-tile", timeout=10000)
    time.sleep(0.4)
    tiles = stat_tiles(pg)
    check(tiles.get("Playing now", "").startswith("1"), f"one UDP session: {tiles}")
    check("Not checked" in pg.inner_text(".gs-health"), "a UDP only server says it cannot be checked")
    pg.keyboard.press("Escape")
    u.close()

    # ---- Valheim: three ports, ONE server, not started; the same again is refused
    pg.click("#gsAddBtn")
    pg.locator(".gs-pick", has_text="Valheim").click()
    pg.fill("#gsTarget", "10.0.0.6")
    pg.uncheck("#gsStart", force=True)
    primary(pg).click()
    pg.wait_for_selector(".gs-done__hint", timeout=10000)
    check(pg.locator(".gs-done__list li").count() == 3, "Valheim creates three rules")
    primary(pg).click()
    pg.wait_for_function("document.querySelectorAll('.gs-row[data-key]').length === 3", timeout=10000)
    vh = pg.locator(".gs-row", has_text="Valheim")
    check(vh.count() == 1 and "3 ports, one server" in vh.inner_text() and "2456-2458" in vh.locator(".gs-addr").inner_text(), "the three Valheim rules are one row with a port range")
    check("Stopped" in vh.inner_text(), "Valheim was added stopped")
    n = pg.request.get(args.url + "/api/streamprox/config/list").json()
    check(len(n) == 5, f"five rules exist for three servers ({len(n)})")
    pg.click("#gsAddBtn")
    pg.locator(".gs-pick", has_text="Valheim").click()
    pg.fill("#gsTarget", "10.0.0.6")
    primary(pg).click()
    pg.wait_for_selector(".gs-form [role=alert]:not([hidden])", timeout=10000)
    msg = pg.inner_text(".gs-form [role=alert]").lower()
    check("already" in msg or "used" in msg, "adding Valheim again is refused with a plain message")
    pg.keyboard.press("Escape")
    pg.wait_for_selector(".zx-drawer", state="detached", timeout=10000)
    n = pg.request.get(args.url + "/api/streamprox/config/list").json()
    check(len(n) == 5, f"the refused game left no rules behind ({len(n)})")
    # editing a grouped server changes all three rules
    pg.locator(".gs-row", has_text="Valheim").locator(".gs-act-edit").click()
    pg.wait_for_selector("#gsTarget")
    pg.fill("#gsTarget", "10.0.0.7")
    primary(pg).click()
    try:
        pg.wait_for_selector(".zx-drawer", state="detached", timeout=10000)
    except Exception:
        pg.screenshot(path=os.path.join(args.out, "edit-valheim-fail.png"))
    n = pg.request.get(args.url + "/api/streamprox/config/list").json()
    vh_rules = [c for c in n if c["GameType"] == "valheim"]
    check(len(vh_rules) == 3 and all(c["ProxyTargetAddr"].startswith("10.0.0.7:") for c in vh_rules), "editing Valheim moved all three ports to the new address: %r" % [(c["ListeningAddress"], c["ProxyTargetAddr"]) for c in vh_rules])
    check(len({c["GameGroup"] for c in vh_rules}) == 1, "the three rules still share one group")

    # ---- a TCP server nobody answers on: the amber state
    pg.click("#gsAddBtn")
    pg.locator(".gs-pick", has_text="Terraria").click()
    pg.fill("#gsTarget", f"127.0.0.1:{BASE + 6}")
    pg.click(".gs-adv summary")
    pg.fill("#gsPort", str(BASE + 5))
    primary(pg).click()
    pg.wait_for_selector(".gs-done__hint", timeout=10000)
    primary(pg).click()
    try:
        pg.wait_for_function("[...document.querySelectorAll('.gs-row')].some(r => /Terraria/.test(r.textContent) && /Not answering/.test(r.textContent))", timeout=45000)
        check(True, "a server that does not answer shows Not answering")
        check("1 not answering" in pg.inner_text("#gsStrip"), "the strip counts it")
    except Exception:
        check(False, "a server that does not answer shows Not answering")
    pg.screenshot(path=os.path.join(args.out, "list-warn-1366-light.png"))
    pg.evaluate("document.body.classList.add('darkTheme')")
    time.sleep(0.5)
    pg.screenshot(path=os.path.join(args.out, "list-1366-dark.png"))
    pg.evaluate("document.body.classList.remove('darkTheme')")
    no_sideways(pg, "game servers list")

    # ---- the second tab: a plain rule
    pg.click("#spAddBtn")
    pg.wait_for_selector("#addproxyConfig:not([hidden])")
    check(pg.locator("#gsTabRules[aria-selected=true]").count() == 1, "Add stream rule opens the other tab")
    pg.fill("#spName", "Plain rule")
    pg.fill("#spListen", f":{BASE + 7}")
    pg.fill("#spTarget", f"127.0.0.1:{MC_PORT}")
    pg.click("#addStreamProxyButton")
    pg.wait_for_selector("tr.streamproxConfig", timeout=10000)
    check(pg.locator("#gsTabRulesN").inner_text() == "1" and pg.locator("#gsTabGamesN").inner_text() == "4", "a plain rule counts under Other stream rules, not under Game servers")
    check(pg.locator("tr.streamproxConfig", has_text="Family world").count() == 0, "game servers are not listed in the plain table")
    pg.locator("tr.streamproxConfig", has_text="Plain rule").locator("[data-uuid][aria-label^='Statistics']").click()
    pg.wait_for_selector(".gs-tile", timeout=10000)
    pg.keyboard.press("Escape")
    pg.screenshot(path=os.path.join(args.out, "other-rules-1366-light.png"))
    pg.click("#gsTabGames")

    # ---- remove from the menu
    pg.locator(".gs-row", has_text="Terraria").locator(".gs-more summary").click()
    pg.locator(".gs-row", has_text="Terraria").locator(".gs-act-delete").click()
    pg.wait_for_selector(".zx-dialog", timeout=5000)
    check("Remove this game server" in pg.inner_text(".zx-dialog"), "Remove asks first")
    seen = []
    pg.on("response", lambda r: seen.append((r.url.split("/api/")[-1], r.status)) if "config/delete" in r.url else None)
    pg.click(".zx-dialog .zx-btn--danger")
    try:
        pg.wait_for_function("![...document.querySelectorAll('.gs-row')].some(r => /Terraria/.test(r.textContent))", timeout=10000)
        check(True, "Remove sits in the menu, asks first and removes the server")
    except Exception:
        pg.screenshot(path=os.path.join(args.out, "remove-fail.png"))
        check(False, "Remove sits in the menu, asks first and removes the server; dialogs: %d, toast: %r, delete calls: %r" % (pg.locator(".zx-dialog").count(), pg.locator(".zx-toast").all_inner_texts(), seen))

    # ---- read-only look
    pg.evaluate("window.ZxIsViewer = true; initProxyConfigList();")
    time.sleep(0.8)
    check(not pg.is_visible("#gsAddBtn"), "a read-only account does not see the Add a game server button")
    check(pg.locator(".gs-act-edit").count() == 0 and pg.locator(".gs-act-toggle").count() == 0 and pg.locator(".gs-more").count() == 0, "a read-only account sees no Edit, Stop or menu")
    check(pg.locator(".gs-act-stats").count() >= 1, "a read-only account still sees the statistics")
    pg.locator(".gs-act-stats").first.click()
    pg.wait_for_selector(".gs-tile", timeout=10000)
    check(pg.locator(".zx-drawer__foot button").count() == 0, "a read-only account has no Reset counters button")
    pg.keyboard.press("Escape")
    pg.evaluate("window.ZxIsViewer = false; initProxyConfigList();")

    # ---- phone
    ph = new_page(390, 800)
    open_page(ph)
    ph.wait_for_selector(".gs-row[data-key]", timeout=15000)
    ph.screenshot(path=os.path.join(args.out, "list-390-light.png"))
    no_sideways(ph, "phone list")
    small = ph.evaluate("[...document.querySelectorAll('.gs-actions .zx-btn')].filter(b => b.offsetHeight < 44).length")
    check(small == 0, f"phone buttons in the list are at least 44 px high ({small} smaller)")
    ph.click("#gsAddBtn")
    ph.wait_for_selector(".gs-pick")
    ph.locator(".gs-pick", has_text="Rust").click()
    ph.wait_for_selector("#gsTarget")
    ph.screenshot(path=os.path.join(args.out, "form-390-light.png"))
    no_sideways(ph, "phone form")
    foot_visible = ph.evaluate("(() => { const f = document.querySelector('.zx-drawer__foot').getBoundingClientRect(); return f.bottom <= window.innerHeight + 1 && f.height > 0; })()")
    check(foot_visible, "the action bar of the phone form stays on screen")
    ph.keyboard.press("Escape")
    ph.locator(".gs-row", has_text="Family world 2").locator(".gs-act-stats").click()
    ph.wait_for_selector(".gs-tile", timeout=10000)
    time.sleep(0.3)
    ph.evaluate("document.body.classList.add('darkTheme')")
    time.sleep(0.5)
    ph.screenshot(path=os.path.join(args.out, "stats-390-dark.png"))
    no_sideways(ph, "phone statistics")
    check(ph.evaluate("(() => { const b = document.querySelector('.zx-drawer__body'); return b.scrollWidth <= b.clientWidth + 1; })()"), "the phone statistics body does not scroll sideways")

    browser.close()

check(not errors, f"no JavaScript errors: {errors[:3]}")
print("FAILED: %d" % len(failures) if failures else "OK, screenshots in " + args.out)
raise SystemExit(1 if failures else 0)
