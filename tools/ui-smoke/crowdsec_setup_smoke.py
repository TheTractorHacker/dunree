"""Smoke scenario of the one-click CrowdSec setup and removal (Security Center > CrowdSec: card "Turn on CrowdSec protection" and group
"Remove CrowdSec from this server"). exec()'d by smoke.py (namespace: fail, current, args, os, re, check_horizontal); run alone with
--crowdsec-setup-only (see crowdsec_setup_run.sh). Needs nothing but the admin port.

Real instance (not root, nothing is installed or removed): the card shows why the button is not offered; every refusal of the API (no
confirmation, no phrase, no session for the password check); "connect it by hand" opens the manual steps. The states that need root are shown
with the answers of the API replaced (page.route): the intro with the commands, the confirmation dialog, the progress list while it runs,
success in both modes, a failure with its way out, the removal form (confirmation words and password gate the button, keep / delete choice goes to
the server, the warning about other keys) and its progress. Light and dark at 1366 and 390 px without sideways scrolling or nested scrolling."""

import datetime
import json


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def crowdsec_setup_ui(pg, ctx):
    def js(expr, arg=None):
        return pg.evaluate(expr, arg) if arg is not None else pg.evaluate(expr)

    def post(path, data):
        return js("""([p, d]) => new Promise(res => $.cjax({url: p, method: 'POST', data: d, success: r => res(r), error: e => res({error: 'http ' + e.status})}))""", [path, data])

    def get(path):
        return js("p => fetch(p, {cache: 'no-store'}).then(r => r.json())", path)

    def shot(name):
        pg.screenshot(path=os.path.join(args.out, name), full_page=False)

    def text(sel):
        return js("s => (document.querySelector(s) || {innerText: ''}).innerText", sel)

    def visible(sel):
        return js("s => { const e = document.querySelector(s); return !!e && !e.hidden && e.getClientRects().length > 0; }", sel)

    def open_tab():
        js("openTabById('status')")   # leave the section so that it loads again (and asks the server again)
        pg.wait_for_timeout(300)
        js("openTabById('seccenter')")
        pg.wait_for_selector("#secTabs .item[data-sec='crowdsec']", state="attached", timeout=10000)
        other = js("() => { const e = [...document.querySelectorAll('#secTabs .item')].find(x => x.dataset.sec && x.dataset.sec !== 'crowdsec'); return e ? e.dataset.sec : ''; }")
        if other:   # the section is loaded again every time it is opened
            pg.dispatch_event("#secTabs .item[data-sec='%s']" % other, "click", timeout=6000)
            pg.wait_for_timeout(500)
        pg.dispatch_event("#secTabs .item[data-sec='crowdsec']", "click", timeout=6000)
        pg.wait_for_selector("#csForm", timeout=10000)
        pg.wait_for_function("document.getElementById('csUrl') && document.getElementById('csPoll').value !== ''", timeout=8000)
        pg.wait_for_timeout(700)

    pg.set_viewport_size({"width": 1366, "height": 900})
    pg.goto(args.url + "/", wait_until="networkidle")
    pg.wait_for_timeout(500)

    # ---- the real instance
    det = get("/api/crowdsec/setup/detect")
    for k in ("supported", "root", "installed", "canStart", "canUninstall", "commands", "bouncerName", "lapiUrl"):
        if k not in det:
            fail("cs-setup", f"detect answer misses {k}: {det}")
    if not str(det.get("bouncerName", "")).startswith("dunree-"):
        fail("cs-setup", f"bouncer name: {det.get('bouncerName')}")
    st = get("/api/crowdsec/setup/status")
    if st.get("state") not in ("idle", "running", "done", "failed"):
        fail("cs-setup", f"status: {st}")
    for label, path, data in (
        ("start without the confirmation", "/api/crowdsec/setup/start", {"mode": "log"}),
        ("start with a wrong mode", "/api/crowdsec/setup/start", {"mode": "nuke", "confirm": "true"}),
        ("uninstall without the words", "/api/crowdsec/setup/uninstall", {"password": "x"}),
        ("uninstall with the words but no signed-in account", "/api/crowdsec/setup/uninstall", {"confirmtext": "remove crowdsec", "password": "x"}),
    ):
        r = post(path, data)
        if not (isinstance(r, dict) and r.get("error")):
            fail("cs-setup", f"{label} was accepted: {r}")
    if not det.get("root"):
        r = post("/api/crowdsec/setup/start", {"mode": "log", "confirm": "true"})
        if not (isinstance(r, dict) and "administrator" in str(r.get("error", ""))):
            fail("cs-setup", f"start without root must say why: {r}")

    open_tab()
    if not visible("#csWizard"):
        fail("cs-setup", "the setup card is not shown while CrowdSec is off")
    if "Turn on CrowdSec protection" not in text("#csWzTitle"):
        fail("cs-setup", "title: " + text("#csWzTitle"))
    if not det.get("canStart"):
        if visible("#csWzGo"):
            fail("cs-setup", "the button is offered although this server cannot run the setup")
        if not text("#csWzBlock").strip():
            fail("cs-setup", "no reason is given when the button is not offered")
        if "installer script" not in text("#csWzBlock") and det.get("supported"):
            fail("cs-setup", "no way out is shown: " + text("#csWzBlock"))
    if visible("#csRemoveWrap") and not det.get("canUninstall") and not det.get("bouncerExists") and not det.get("enabled"):
        fail("cs-setup", "the removal group is shown although there is nothing to remove")
    shot("crowdsec-setup-real.png")
    js("document.getElementById('csSetup').open = false")
    pg.click("#csWzManual")
    pg.wait_for_timeout(300)
    if not js("document.getElementById('csSetup').open"):
        fail("cs-setup", "'connect it by hand' did not open the manual steps")

    # ---- states that need root: the answers are replaced
    base = {"supported": True, "root": True, "packageManager": "apt", "installed": False, "lapiListening": False, "lapiUrl": "http://127.0.0.1:8080",
            "enabled": False, "keySet": False, "mode": "log", "bouncerName": "dunree-proxy1", "bouncerExists": False, "otherBouncers": 0,
            "canUninstall": False, "handoff": False, "commands": ["apt-get update", "apt-get install -y crowdsec"], "running": False, "canStart": True}
    state = {"detect": dict(base), "status": {"state": "idle", "steps": []}, "posts": []}

    def steps(*pairs):
        ids = [("check", "Check this server"), ("install", "Install CrowdSec"), ("start", "Start CrowdSec"), ("key", "Create a key for Dunree"),
               ("connect", "Connect Dunree"), ("test", "Test the connection")]
        return [{"id": i, "label": l, "status": pairs[n] if n < len(pairs) else "pending", "detail": ""} for n, (i, l) in enumerate(ids)]

    def route(r):
        url, req = r.request.url, r.request
        if "/api/crowdsec/setup/detect" in url:
            r.fulfill(status=200, content_type="application/json", body=json.dumps(state["detect"]))
        elif "/api/crowdsec/setup/status" in url:
            r.fulfill(status=200, content_type="application/json", body=json.dumps(state["status"]))
        elif "/api/crowdsec/setup/start" in url or "/api/crowdsec/setup/uninstall" in url or "/api/crowdsec/setup/undo" in url:
            state["posts"].append((url.rsplit("/", 1)[1], req.post_data or ""))
            r.fulfill(status=200, content_type="application/json", body='"OK"' if "undo" not in url else '{"ok":true,"warning":""}')
        else:
            r.continue_()

    pg.route("**/api/crowdsec/setup/*", route)
    open_tab()
    if not visible("#csWzGo") or "Set up CrowdSec" not in text("#csWzGo"):
        fail("cs-setup", "the button is missing for a server that can run the setup")
    if js("document.querySelector('input[name=csWzMode]:checked').value") != "log":
        fail("cs-setup", "the safe mode is not the preselected one")
    js("document.querySelector('#csWzCmds').open = true")
    if "apt-get install -y crowdsec" not in text("#csWzCmdText"):
        fail("cs-setup", "the commands are not shown before they run: " + text("#csWzCmdText"))
    if "Install CrowdSec on this server" not in text("#csWzLiInstall"):
        fail("cs-setup", "step text: " + text("#csWzLiInstall"))
    shot("crowdsec-setup-intro.png")

    # cancel keeps everything
    pg.click("#csWzGo")
    pg.wait_for_selector(".zx-dialog [data-zx-cancel]", timeout=5000)
    if "apt-get install -y crowdsec" not in text(".zx-dialog"):
        fail("cs-setup", "the confirmation does not repeat the commands: " + text(".zx-dialog"))
    pg.click(".zx-dialog [data-zx-cancel]")
    pg.wait_for_timeout(500)
    if state["posts"]:
        fail("cs-setup", "cancel started the setup")

    # run: progress, then success (watch only)
    state["status"] = {"state": "running", "kind": "setup", "mode": "log", "steps": steps("ok", "running")}
    pg.click("#csWzGo")
    pg.wait_for_selector(".zx-dialog [data-zx-ok]", timeout=5000)
    pg.click(".zx-dialog [data-zx-ok]")
    pg.wait_for_selector("#csWzSteps li", timeout=6000)
    if state["posts"][-1][0] != "start" or "mode=log" not in state["posts"][-1][1] or "confirm=true" not in state["posts"][-1][1]:
        fail("cs-setup", f"start request: {state['posts']}")
    if visible("#csWzIntro"):
        fail("cs-setup", "the intro stays visible while the setup runs")
    if js("document.querySelectorAll('#csWzSteps li[data-s=running]').length") != 1 or "Install CrowdSec" not in text("#csWzSteps"):
        fail("cs-setup", "progress list: " + text("#csWzSteps"))
    shot("crowdsec-setup-running.png")
    state["status"] = {"state": "done", "kind": "setup", "mode": "log", "steps": steps("ok", "ok", "ok", "ok", "ok", "ok"), "finished": now_iso()}
    pg.wait_for_selector("#csWzClose", timeout=8000)
    if "CrowdSec is on" not in text("#csWzResult") or "watching only" not in text("#csWzResult"):
        fail("cs-setup", "success text: " + text("#csWzResult"))
    shot("crowdsec-setup-done.png")

    # failure: plain words and a way out
    state["detect"] = dict(base)
    pg.click("#csWzClose")
    pg.wait_for_timeout(400)
    state["status"] = {"state": "failed", "kind": "setup", "mode": "enforce", "error": "Installing CrowdSec failed: E: Unable to locate package crowdsec",
                       "hint": "Add CrowdSec's package source (see the guide) or install it by hand, then press the button again.", "finished": now_iso(),
                       "steps": steps("ok", "failed")}
    open_tab()
    try:
        pg.wait_for_selector("#csWzAgain", timeout=8000)
    except Exception:
        shot("crowdsec-setup-debug.png")
        fail("cs-setup", "failure view missing; wizard text: " + text("#csWizard")[:400] + " | hidden=" + str(js("document.getElementById('csWizard').hidden")) + " | status=" + json.dumps(state["status"])[:200])
        raise
    if "did not work" not in text("#csWzResult") or "Unable to locate" not in text("#csWzResult") or "package source" not in text("#csWzResult"):
        fail("cs-setup", "failure text: " + text("#csWzResult"))
    if not visible("#csWzUndoNow") or not visible("#csWzManual2"):
        fail("cs-setup", "the failure view lacks Undo or 'connect it by hand'")
    shot("crowdsec-setup-failed.png")
    pg.click("#csWzAgain")
    pg.wait_for_timeout(500)
    if not visible("#csWzIntro"):
        fail("cs-setup", "Try again did not return to the start")

    # enforce is only sent when it was chosen
    state["status"] = {"state": "idle", "steps": []}
    state["posts"].clear()
    pg.check("input[name=csWzMode][value=enforce]")
    pg.click("#csWzGo")
    pg.wait_for_selector(".zx-dialog [data-zx-ok]", timeout=5000)
    if "block visitors" not in text(".zx-dialog"):
        fail("cs-setup", "the confirmation does not say that enforce blocks: " + text(".zx-dialog"))
    pg.click(".zx-dialog [data-zx-ok]")
    pg.wait_for_timeout(600)
    if not state["posts"] or "mode=enforce" not in state["posts"][-1][1]:
        fail("cs-setup", f"enforce not sent: {state['posts']}")

    # ---- removal
    state["status"] = {"state": "idle", "steps": []}
    state["detect"] = dict(base, installed=True, canUninstall=True, enabled=True, keySet=True, bouncerExists=True, otherBouncers=2, commands=[])
    state["posts"].clear()
    open_tab()
    if not visible("#csRemoveWrap"):
        fail("cs-setup", "the removal group is missing for a server with CrowdSec installed")
    js("document.getElementById('csGrpRemove').open = true")
    pg.wait_for_timeout(200)
    if "2 more keys" not in text("#csRmWarn") and "2 more" not in text("#csRmWarn"):
        fail("cs-setup", "no warning about other programs: " + text("#csRmWarn"))
    if js("document.querySelector('input[name=csRmData]:checked').value") != "keep":
        fail("cs-setup", "keeping the data is not the default")
    if not js("document.getElementById('csRmGo').disabled"):
        fail("cs-setup", "the remove button is enabled before anything is typed")
    pg.fill("#csRmPhrase", "remove crowd")
    pg.fill("#csRmPw", "secret")
    if not js("document.getElementById('csRmGo').disabled"):
        fail("cs-setup", "the button works with a wrong phrase")
    pg.fill("#csRmPhrase", "  Remove   CrowdSec ")
    pg.fill("#csRmPw", "")
    if not js("document.getElementById('csRmGo').disabled"):
        fail("cs-setup", "the button works without a password")
    pg.fill("#csRmPw", "secret")
    if js("document.getElementById('csRmGo').disabled"):
        fail("cs-setup", "the button stays disabled with the phrase and the password")
    pg.check("input[name=csRmData][value=purge]")
    shot("crowdsec-setup-remove.png")
    state["status"] = {"state": "running", "kind": "uninstall", "purge": True, "steps": [
        {"id": "check", "label": "Check this server", "status": "ok"}, {"id": "undo", "label": "x", "status": "running"}, {"id": "stop", "label": "x", "status": "pending"},
        {"id": "remove", "label": "x", "status": "pending"}, {"id": "data", "label": "x", "status": "pending"}]}
    pg.click("#csRmGo")
    pg.wait_for_selector("#csRmSteps li", timeout=6000)
    body = state["posts"][-1][1] if state["posts"] else ""
    if "uninstall" not in str(state["posts"][-1:]) or "purge=true" not in body or "confirmtext=" not in body or "password=secret" not in body:
        fail("cs-setup", f"uninstall request: {state['posts']}")
    if js("document.getElementById('csRmPw').value") != "":
        fail("cs-setup", "the password stays in the field after sending")
    state["detect"] = dict(base)
    state["status"] = {"state": "done", "kind": "uninstall", "purge": True, "finished": now_iso(), "steps": [
        {"id": s, "label": s, "status": "ok"} for s in ("check", "undo", "stop", "remove", "data")]}
    pg.wait_for_function("document.getElementById('csRmResult').innerText.indexOf('was removed') >= 0", timeout=8000)
    if "deleted too" not in text("#csRmResult"):
        fail("cs-setup", "removal result: " + text("#csRmResult"))
    shot("crowdsec-setup-removed.png")

    # ---- layout: light and dark, desktop and phone
    state["detect"] = dict(base, installed=True, canUninstall=True, enabled=True, keySet=True, bouncerExists=True, otherBouncers=1, commands=[])
    state["status"] = {"state": "idle", "steps": []}
    for theme in ("light", "dark"):
        dark = js("document.body.classList.contains('darkTheme')")
        if dark != (theme == "dark"):
            js("toggleTheme()")
            pg.wait_for_timeout(300)
        for w, h, tag in ((1366, 900, "desktop"), (390, 844, "phone")):
            pg.set_viewport_size({"width": w, "height": h})
            pg.wait_for_timeout(300)
            state["detect"] = dict(base)   # intro
            open_tab()
            js("document.querySelectorAll('#csWizard details').forEach(d => { d.open = true; })")
            check_horizontal(pg, f"cs-setup intro {theme} {tag}")
            nested = js("""() => [...document.querySelectorAll('#csWizard *, #csGrpRemove *')].filter(e => { const o = getComputedStyle(e).overflowY; return (o === 'auto' || o === 'scroll') && e.scrollHeight > e.clientHeight + 1; }).map(e => e.tagName + '#' + e.id)""")
            if nested:
                fail("cs-setup", f"{theme} {tag}: a nested scroll area: {nested}")
            shot(f"crowdsec-setup-{theme}-{tag}.png")
            state["detect"] = dict(base, installed=True, canUninstall=True, enabled=True, keySet=True, bouncerExists=True, otherBouncers=1, commands=[])
            open_tab()
            js("document.getElementById('csGrpRemove').open = true")
            pg.wait_for_timeout(200)
            check_horizontal(pg, f"cs-setup remove {theme} {tag}")
            small = js("""() => [...document.querySelectorAll('#csWizard .zx-btn, #csGrpRemove .zx-btn')].filter(b => b.getClientRects().length && b.getBoundingClientRect().height < 30).map(b => b.id)""")
            if small:
                fail("cs-setup", f"{theme} {tag}: buttons too small to tap: {small}")
    if js("document.body.classList.contains('darkTheme')"):
        js("toggleTheme()")
    pg.set_viewport_size({"width": 1366, "height": 900})
    pg.unroute("**/api/crowdsec/setup/*")
    print("crowdsec setup: OK")
