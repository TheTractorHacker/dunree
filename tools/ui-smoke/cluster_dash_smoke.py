"""Smoke scenario of the Cluster / HA page after the restructure: the section switch, the Dashboard and the state driven Floating IP flow
(docs/cluster/vip-plan.md section 12). exec()'d by smoke.py (namespace: fail, current, args, os, re, json, settle, check_horizontal);
run alone with --cluster-dash-only on a throw-away instance.

Everything the page shows here is answered by fixtures (the routes of /api/cluster/dashboard, /events and /vip/*): a host that really
holds a floating IP, a follower with a failing sync or a Fleet node cannot be had in one smoke run. The decisions behind the answers
(verdict, flow state, reset, scripts) are tested in Go; this file tests what the page does with them. The two real processes (a primary
and a follower) are tools/ui-smoke/cluster_dash_run.sh.

Dashboard states: standalone and empty, primary with followers (all fine), a silent follower, a follower with a failing sync and a
fix, nobody holds the floating IP (red), more than one holds it, a Fleet node, a status that cannot be read, no events yet, the event
list (Show all, 25 at a time, no inner scroll). Switch: click, arrow keys, the address and the remembered choice, 390px.

Floating IP states: not set up, drafting (Cancel setup, with and without typing), first server pending (the other card folded, Cancel
setup, live progress), the other server done (one card, steps 1 and 2 folded into one line), this server done, both done (test, router,
the trusted proxy note), older settings, set up elsewhere, switched off, Start over (the confirmation, focus on Cancel, the servers
that still run it, what is sent), Turn off on this server (both choices, copy, the page notices that it ran).

In every state: no horizontal overflow, NO nested scroll area (scrollHeight == clientHeight of every card and tile), the verdict is an
aria-live region, a sensible keyboard order, and none of the expert words (priority, MASTER, VRID, ...) on the main path.
Screenshots (light, dark, 390px) go to --out as cluster-dash-*.png. All addresses are placeholders (192.0.2.0/24)."""

import json

DASH_EXPERT = r"\b(priority|VRRP|VRID|preempt\w*|MASTER|BACKUP state|unicast|multicast|GARP|fingerprint)\b"


def cluster_dash_ui(pg, ctx):
    out = lambda n: os.path.join(args.out, n)
    produced, want = [], []
    NOW = 1_700_000_000

    def theme(want_dark):
        if pg.evaluate("document.body.classList.contains('darkTheme')") != want_dark:
            pg.evaluate("toggleTheme()")
            pg.wait_for_timeout(300)

    def clear_toasts():
        pg.evaluate("document.querySelectorAll('.zx-toast').forEach(e => e.remove())")

    def toast(pattern):
        pg.wait_for_function("p => [...document.querySelectorAll('.zx-toast')].some(e => new RegExp(p, 'i').test(e.innerText))", arg=pattern, timeout=8000)
        clear_toasts()

    def visible(sel):
        return pg.locator(sel).first.is_visible()

    def text(sel):
        return " ".join(pg.inner_text(sel).split())

    def layout(label, root="#clusterPage"):
        check_horizontal(pg, label)
        bad = pg.evaluate("""([root, expert]) => {
            const msgs = [], page = document.querySelector(root), shown = e => e.offsetParent !== null;
            page.querySelectorAll('*').forEach(e => {
                if (!shown(e)) return;
                const cs = getComputedStyle(e);
                if (/(auto|scroll)/.test(cs.overflowY) && e.scrollHeight > e.clientHeight + 1) msgs.push('nested scroll area: ' + (e.id || e.className));
            });
            page.querySelectorAll('.cd-verdict, .cd-tile, .cd-server, .zx-card, .vipFlowBar').forEach(card => {
                if (!shown(card)) return;
                if (card.scrollHeight > card.clientHeight + 1 && getComputedStyle(card).overflow !== 'visible') msgs.push('a card clips its content: ' + (card.id || card.className));
                const cr = card.getBoundingClientRect();
                card.querySelectorAll('.zx-btn, .zx-badge, p, h3, h4, li, .zx-callout, code').forEach(el => {
                    if (!shown(el)) return;
                    const r = el.getBoundingClientRect();
                    if (r.width && (r.left < cr.left - 1 || r.right > cr.right + 1)) msgs.push((el.id || el.className || el.tagName) + ' leaves its card');
                });
            });
            // the main path: nothing visible outside <details>, code and popovers uses the expert words
            const live = page.cloneNode(true);
            page.querySelectorAll('*').forEach(e => { if (!shown(e) && e.tagName !== 'OPTION') e.setAttribute('data-gone', '1'); });
            const clone = page.cloneNode(true);
            page.querySelectorAll('[data-gone]').forEach(e => e.removeAttribute('data-gone'));
            clone.querySelectorAll('[data-gone], details, .zx-popover, pre, code').forEach(e => e.remove());
            const m = new RegExp(expert).exec(clone.textContent);
            if (m) msgs.push('an expert word is on the main path: ' + m[0]);
            return [...new Set(msgs)];
        }""", [root, DASH_EXPERT])
        for m in bad:
            fail("layout", f"{label}: {m}")

    def shots(name, variants=(("light", False, 1280), ("dark", True, 1280), ("390", False, 390)), sel=None):
        # the Cluster page and the Floating IP page are two pages: take the one that is up
        page_root = "#floatingipPage" if visible("#floatingipPage") else "#clusterPage"
        sel = sel or page_root
        for label, dark, w in variants:
            theme(dark)
            pg.set_viewport_size({"width": w, "height": 1000 if w > 700 else 900})
            pg.wait_for_timeout(350)
            clear_toasts()
            layout(f"{name}/{label}", page_root)
            pg.locator(sel).screenshot(path=out(f"cluster-dash-{name}-{label}.png"))
            produced.append(f"cluster-dash-{name}-{label}.png")
            want.append(f"cluster-dash-{name}-{label}.png")
        theme(False)
        pg.set_viewport_size({"width": 1280, "height": 900})
        pg.wait_for_timeout(250)

    # ================= fixtures =================
    members = [{"label": "proxy1", "address": "192.0.2.11", "priority": 150, "interfaceHint": "ens18"}, {"label": "proxy2", "address": "192.0.2.12", "priority": 100}]
    shared = {"enabled": True, "vip": "192.0.2.50", "prefix": 24, "vrid": 51, "advertInt": 1, "transport": "unicast", "members": members, "main": "192.0.2.11", "dhcpChecked": True,
              "auth": "password", "preempt": True, "preemptDelay": 60, "health": {"interval": 2, "timeout": 3, "fall": 3, "rise": 2}, "notifyLog": False, "garpRefresh": 0, "passwordSet": True, "clusterPassSet": False}

    def vnode(i, state, **kw):
        m = members[i]
        n = {"label": m["label"], "address": m["address"], "state": state, "held": state == "holding", "keepalived": "yes" if state in ("holding", "standby", "fault") else "no",
             "installed": state not in ("waiting", "unknown"), "installedFingerprint": "3f9a1c2e", "settingsMatch": state != "outdated", "reachable": state != "unknown", "version": "1.0.0-beta.3", "iface": "ens18"}
        if i == me["i"]:
            n["self"] = True
        n.update(kw)
        return n

    me = {"i": 0}
    step = lambda i, s: {"id": i, "status": s}

    def flow_for(states, enabled=True, editable=True, marker_only=False, exists=True):
        """what vip.FlowState answers (tested in Go): the page only renders it"""
        ns = [vnode(0, states[0]), vnode(1, states[1])]
        i = me["i"]
        done = lambda n: n["installed"] and n["settingsMatch"] and n["keepalived"] != "no"
        outdated = [k for k, n in enumerate(ns) if n["installed"] and not n["settingsMatch"]]
        others = [n for k, n in enumerate(ns) if k != i]
        sd, ao, anyi = done(ns[i]), all(done(n) for n in others), any(n["installed"] for n in ns)
        f = {"state": "", "headline": "", "steps": [], "secondary": [], "canCancel": False, "canStartOver": False, "canTurnOffHere": ns[i]["installed"] or ns[i]["keepalived"] == "yes", "outdated": outdated}
        if not exists:
            f.update(state="elsewhere" if marker_only else "not_set_up", canTurnOffHere=marker_only, canStartOver=marker_only, primary={"label": "x", "action": "link_cluster" if marker_only else "start"})
        elif not enabled:
            f.update(state="off", primary={"label": "Switch on", "action": "switch_on"}, canStartOver=editable)
        elif outdated:
            f.update(state="mismatch", primary={"label": "Update", "action": "update_this" if i in outdated else "update_other"}, canStartOver=editable)
        elif sd and ao:
            f.update(state="both_done", primary={"label": "Test it", "action": "test"}, canStartOver=editable)
        elif not sd and ao:
            f.update(state="other_done_this_pending", primary={"label": "Copy script", "action": "copy_this"}, canStartOver=editable)
        elif sd:
            f.update(state="this_done_other_pending", primary={"label": "Copy script", "action": "copy_other"}, canStartOver=editable)
        else:
            f.update(state="first_server_pending", primary={"label": "Copy script", "action": "copy_this"}, canCancel=not anyi and editable, canStartOver=anyi and editable)
        f["peerUnknown"] = any(not n["reachable"] for n in others) and not ao
        if exists and not editable and not f["canCancel"]:
            f["startOverHidden"] = True   # a follower: start over on the primary server
        return f

    vconf = {"exists": True, "shared": shared, "local": {}, "defaults": dict(shared, enabled=False, vip="", members=[], main="", dhcpChecked=False), "source": "local", "sharedEditable": True,
             "role": "standalone", "haveSecret": False, "nodeName": "proxy1", "fingerprint": "3f9a1c2e",
             "effective": {"member": "proxy1", "interface": "ens18", "interfaceSource": "detected", "priority": 150, "prioritySource": "shared", "sourceAddress": "192.0.2.11", "prefix": 24,
                           "healthUrl": "http://127.0.0.1:8081/.dunree/health"}}
    vstatus = {"exists": True, "enabled": True, "status": {"configured": True, "held": False, "isMember": True, "memberLabel": "proxy1", "interface": "ens18", "prefix": 24, "keepalivedInstalled": "yes",
               "keepalivedEnabled": "yes", "keepalivedRunning": "yes", "installedConfigMatches": "unknown", "fingerprint": "3f9a1c2e", "installed": True, "ufwEnabled": False}, "nodes": []}
    posts, scripts, copies = [], [], []
    ctl = {"reset_error": None, "off_error": None, "events_extra": 0}

    def set_vip(states, **kw):
        """the floating IP as the servers report it: states = (state of proxy1, state of proxy2); the page runs on server me[i]"""
        enabled = kw.pop("enabled", True)
        exists = kw.pop("exists", True)
        marker_only = kw.pop("marker_only", False)
        editable = kw.pop("editable", True)
        shared["enabled"] = enabled
        vconf["exists"] = exists
        vconf["sharedEditable"] = editable
        vconf["effective"].update(member=members[me["i"]]["label"], sourceAddress=members[me["i"]]["address"], priority=members[me["i"]]["priority"])
        ns = [vnode(0, states[0]), vnode(1, states[1])] if exists else []
        mine = states[me["i"]]
        st = vstatus["status"]
        st.update(held=mine == "holding", keepalivedRunning="yes" if mine in ("holding", "standby", "fault") else "no", installed=(mine not in ("waiting", "unknown")) or marker_only,
                  keepalivedInstalled="no" if mine == "waiting" else "yes")
        vstatus.update(exists=exists, enabled=enabled, nodes=ns)
        vstatus["flow"] = flow_for(states, enabled=enabled, editable=editable, marker_only=marker_only, exists=exists)
        if marker_only:
            vstatus["fallback"] = {"level": "ok", "word": "Stands by", "text": "keepalived runs here and stands ready to take over 192.0.2.50. It follows the main server.", "held": False, "vip": "192.0.2.50"}
        else:
            vstatus.pop("fallback", None)
        if not exists:
            vstatus["flowDraft"] = {"state": "drafting", "headline": "Set up a floating IP", "steps": [], "secondary": [], "canCancel": True, "canStartOver": False, "canTurnOffHere": False, "primary": {"label": "Save and continue", "action": "save"}}
        else:
            vstatus.pop("flowDraft", None)

    def script_body(kind, i=None):
        label = members[me["i"]]["label"]
        if kind in ("off", "remove"):
            return {"kind": kind, "title": {"label": label, "address": members[me["i"]]["address"]}, "vip": "192.0.2.50", "holdsNow": vstatus["status"]["held"], "holder": "",
                    "script": f"# Dunree: turn off floating IP on {label}\n if [ \"$(id -u)\" = 0 ]; then sh -s\nfi <<'DUNREE_SETUP_END'\nD_KIND='{kind}'\n# ... the rest ...\nDUNREE_SETUP_END\n",
                    "commands": ["systemctl stop keepalived", "systemctl disable keepalived"] + (["rm /etc/keepalived/dunree-installed"] if kind == "remove" else []), "present": {"marker": True, "keepalivedRunning": True}}
        m = members[i]
        role = "Main server" if m["address"] == shared["main"] else "Backup server"
        return {"link": ctl.get("link", {}).get(i, {"mode": "none"}), "title": {"label": m["label"], "address": m["address"], "role": role}, "script": f"# Dunree floating IP installer for {m['label']} ({m['address']}) - {role}\n# ...\n", "keepalivedConf": "# conf\n",
                "commands": {"install": "sudo apt install keepalived\n", "verify": "ip -br addr\n"}, "fingerprint": "3f9a1c2e", "healthUrl": "http://127.0.0.1:8081/.dunree/health", "interface": "ens18", "guessed": [], "warnings": [], "blockers": []}

    def vip_handler(route):
        req = route.request
        name = req.url.split("/api/cluster/vip/")[1].split("?")[0]
        ok = lambda body, status=200: route.fulfill(status=status, content_type="application/json", body=json.dumps(body))
        if req.method == "POST" and name == "reset":
            posts.append((name, req.post_data or ""))
            if ctl["reset_error"]:
                return ok(ctl["reset_error"], 409)
            if "mode=startover" in (req.post_data or "") or "mode=cancel" in (req.post_data or ""):
                set_vip(("waiting", "waiting"), exists=False)
            return ok({"ok": True})
        if req.method == "POST" and name in ("shared", "local"):
            posts.append((name, req.post_data or ""))
            return ok({"error": "mock: no write expected"}, 403)
        if name == "suggest":
            return ok({"network": {"cidr": "192.0.2.0/24", "first": "192.0.2.1", "last": "192.0.2.254"}, "gateway": "192.0.2.1", "candidates": [{"address": "192.0.2.50", "reason": "suggest.unanswered"}]})
        if name == "script":
            kind = re.search(r"kind=(\w+)", req.url)
            if kind and kind.group(1) in ("off", "remove"):
                if "copied=1" in req.url:   # the page tells the server the script left the page: the only thing that goes into the history
                    copies.append(kind.group(1))
                    return ok({"ok": True})
                scripts.append(kind.group(1))
                if "download=1" in req.url:
                    return route.fulfill(status=200, content_type="text/x-shellscript", body="#!/bin/sh\n")
                return ok(ctl["off_error"], 409) if ctl["off_error"] else ok(script_body(kind.group(1)))
            i = int(re.search(r"member=(\d+)", req.url).group(1))
            ctl.setdefault("urls", []).append(req.url)
            return ok(script_body("install", i))
        if name == "config":
            return ok(vconf)
        if name == "status":
            return ok(vstatus)
        if name == "preflight":
            return ok({"blocked": False, "checks": [{"id": "settings", "level": "ok", "message": "The settings are valid."}]})
        return ok({})

    def mk_node(name, role, health="healthy", ago=5, address="", **kw):
        n = {"name": name, "role": role, "health": health, "lastSeen": NOW - ago, "version": "1.0.0-beta.4", "address": address}
        n.update(kw)
        return n

    def dash(level, reason, fix="none", label="", role="standalone", nodes=None, sync=None, vip=None, events=None, title="", alt=None, details=None, fleet=None, more=False, now=NOW):
        v = {"level": level, "title": title or {"ok": "Everything is working", "attention": "Working, but one thing needs you", "problem": "Visitors may not be reaching your site", "off": "Not set up", "unknown": "Could not check just now"}[level],
             "reason": reason, "fixAction": fix}
        if label:
            v["fixLabel"] = label
        if alt:
            v["altAction"], v["altLabel"] = alt
        d = {"verdict": v, "role": role, "self": {"name": "proxy1"}, "nodes": nodes or [mk_node("proxy1", role, self=True, lastSeen=NOW)], "sync": sync or {"mode": "", "lastResult": "", "lastAt": 0, "interval": 60, "followersUpToDate": 0, "followersTotal": 0},
             "vip": vip or {"state": "not_set_up", "holders": 0, "nodesInstalled": 0, "nodesTotal": 0, "enabled": False, "known": True}, "events": events or [], "moreEvents": more, "now": now, "version": "1.0.0-beta.4",
             "details": details or ["Dunree version 1.0.0-beta.4", "Role " + role, "Sync interval 60 s"], "flow": {"state": "not_set_up"}}
        if fleet:
            d["fleet"] = fleet
        return d

    cur = {"dash": dash("off", "Each server runs on its own. Set up a cluster or a floating IP.", "open_settings", "Set up a cluster", alt=("open_vip", "Set up a floating IP"))}
    all_events = []
    status_real = {}

    def dash_handler(route):
        if cur.get("fail"):
            return route.abort()
        route.fulfill(status=200, content_type="application/json", body=json.dumps(cur["dash"]))

    def events_handler(route):
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"events": all_events[:100], "more": False}))

    def sync_handler(route):
        posts.append(("syncNow", route.request.post_data or ""))
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"lastResult": "unchanged", "lastSuccessAt": NOW}))

    nics = [{"Name": "lo", "ID": 1, "IPs": ["127.0.0.1/8"]}, {"Name": "ens18", "ID": 2, "IPs": ["192.0.2.11/24"]}]
    pg.route("**/api/stats/listnic", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(nics)))
    pg.route("**/api/cluster/vip/**", vip_handler)
    pg.route("**/api/cluster/dashboard*", dash_handler)
    pg.route("**/api/cluster/events*", events_handler)
    pg.route("**/api/cluster/syncNow", sync_handler)
    set_vip(("waiting", "waiting"), exists=False)

    def reveal():
        """the set-up view keeps the detailed steps behind "Show every detail of the scripts": open it with a click, as a user does"""
        try:   # the page says which view it shows once the saved settings and the status have arrived
            pg.wait_for_function("document.getElementById('fpLegacy3').getAttribute('data-fp') !== 'none'", timeout=3000)
        except Exception:
            pass   # nothing saved, switched off, or the settings are being changed: everything is shown as it is
        s = pg.locator("#fpLegacy3 > summary")
        if s.is_visible() and not pg.evaluate("document.getElementById('fpLegacy3').open"):
            s.click()

    def open_page(sec="", tweak=None):
        """a fresh load of the page on a section; the state of the fixtures is what the server 'answers'"""
        pg.evaluate("Object.keys(localStorage).filter(k => k.indexOf('dunree.cluster.') === 0).forEach(k => localStorage.removeItem(k))")
        if tweak:
            tweak()
        if sec == "floating-ip":
            pg.evaluate("openTabById('floatingip')")
            settle(pg, 500)
            pg.evaluate("FloatIpPage.reload()")
            settle(pg, 700)
            reveal()
            return
        pg.evaluate("openTabById('cluster')")
        settle(pg, 500)
        pg.evaluate("ClusterPage.reload(%s)" % json.dumps(sec or "dashboard"))
        settle(pg, 700)
        if sec == "dashboard" or not sec:
            pg.evaluate("ClusterDash.refresh()")
            pg.wait_for_function("document.querySelector('#cdVerdict')", timeout=6000)

    def dash_refresh():
        """Refresh and wait until the page shows the fixture now in force (not a fixed pause: a poll of the section just left can be late)."""
        want = json.dumps([cur["dash"]["verdict"]["reason"], cur["dash"]["now"], json.dumps(cur["dash"]["vip"], sort_keys=True)])
        js = "([r, n, v]) => { const d = ClusterDash.data(); return !!d && d.verdict.reason === r && d.now === n && JSON.stringify(Object.keys(d.vip).sort().reduce((o, k) => (o[k] = d.vip[k], o), {})) === v && !!document.getElementById('cdVerdict'); }"
        for _ in range(8):
            pg.evaluate("ClusterDash.refresh()")
            try:
                pg.wait_for_function(js, arg=json.loads(want), timeout=1500)
                break
            except Exception:
                pass
        pg.wait_for_timeout(150)

    def vip_poll(expect=None):
        """Ask the page to read the status again. With expect=(selector, text) wait until that text shows (poll again if a
        read was already running), instead of a fixed pause that a slow machine can outrun."""
        pg.evaluate("FloatIpPage.poll()")
        if not expect:
            pg.wait_for_timeout(450)
            reveal()
            return
        sel, want = expect
        for _ in range(6):
            try:
                pg.wait_for_function("([s, w]) => { const e = document.querySelector(s); return !!e && e.textContent.indexOf(w) >= 0; }", arg=[sel, want], timeout=1500)
                return
            except Exception:
                pg.evaluate("FloatIpPage.poll()")
        pg.wait_for_function("([s, w]) => { const e = document.querySelector(s); return !!e && e.textContent.indexOf(w) >= 0; }", arg=[sel, want], timeout=3000)

    theme(False)
    pg.set_viewport_size({"width": 1280, "height": 900})
    try:
        _cluster_dash_body(pg, locals())
        for n in want:
            if n not in produced or not os.path.exists(out(n)) or os.path.getsize(out(n)) < 2000:
                fail("cluster-dash", f"screenshot missing: {n}")
    except Exception as ex:
        fail("cluster-dash", f"scenario aborted: {' '.join(str(ex).split()[:50])}")
        pg.screenshot(path=out("cluster-dash-failure.png"), full_page=True)
    for pat in ("**/api/stats/listnic", "**/api/cluster/vip/**", "**/api/cluster/dashboard*", "**/api/cluster/events*", "**/api/cluster/syncNow"):
        pg.unroute(pat)
    pg.evaluate("Object.keys(localStorage).filter(k => k.indexOf('dunree.cluster.') === 0).forEach(k => localStorage.removeItem(k))")
    theme(False)
    pg.set_viewport_size({"width": 1366, "height": 800})
    pg.evaluate("window.ClusterPage && ClusterPage.reload('dashboard')")
    settle(pg, 400)


def _cluster_dash_body(pg, L):
    globals().update({k: v for k, v in L.items() if k not in ("pg",)})
    out, visible, text, layout, shots, toast, clear_toasts = L["out"], L["visible"], L["text"], L["layout"], L["shots"], L["toast"], L["clear_toasts"]
    open_page, dash_refresh, vip_poll, set_vip, dash, mk_node = L["open_page"], L["dash_refresh"], L["vip_poll"], L["set_vip"], L["dash"], L["mk_node"]
    cur, me, posts, scripts, ctl, all_events, NOW = L["cur"], L["me"], L["posts"], L["scripts"], L["ctl"], L["all_events"], L["NOW"]
    shared, members = L["shared"], L["members"]
    page = lambda: pg
    verdict = lambda: (pg.get_attribute("#cdVerdict", "data-level"), text("#cdVerdict .cd-verdict__title"), text("#cdVerdict .cd-verdict__reason"))
    sec_visible = lambda: [s for s in ("dashboard", "settings") if pg.locator(f"#clusterPage .clSec[data-cl-sec='{s}']").first.is_visible()]

    # ================= the switch =================
    current["page"] = "cluster-dash/switch"
    open_page("dashboard")
    tabs = pg.eval_on_selector_all("#clSwitch [role=tab]", "els => els.map(e => [e.textContent.trim(), e.getAttribute('aria-selected'), e.getAttribute('tabindex')])")
    if tabs != [["Dashboard", "true", "0"], ["Settings", "false", "-1"]] or pg.get_attribute("#clSwitch", "role") != "tablist":
        fail("cluster-dash", f"the switch must be one tablist of two, Dashboard selected: {tabs}")
    if sec_visible() != ["dashboard"]:
        fail("cluster-dash", f"only one section is visible at a time: {sec_visible()}")
    if pg.locator("#clusterPage .zx-pagetabs, #clusterPage [role=tablist]").count() != 1:
        fail("cluster-dash", "one level only: there must be exactly one tablist on the page")
    pg.wait_for_selector("#cdFleet", state="visible", timeout=6000)
    if "Fleet" not in text("#cdFleet") or not visible("#cdFleet [data-cd-act=open_fleet]") or not visible("#clSettingsLink"):
        fail("cluster-dash", "the page must link to Fleet in one card, and to the settings from the header")
    # the floating IP has its own page, one button away
    pg.click("#clOpenVipBtn")
    pg.wait_for_selector("#floatingipPage", state="visible", timeout=6000)
    open_page("dashboard")
    # on the Dashboard the switch is put away: the header link leads to the settings, and there the switch leads back
    if visible("#clSwitch"):
        fail("cluster-dash", "the Dashboard shows no section switch (board)")
    pg.click("#clSettingsLink")
    if sec_visible() != ["settings"] or not visible("#clSwitch") or not visible("#clRoleCard") or pg.evaluate("location.hash") != "#cluster/settings" or pg.evaluate("localStorage.getItem('dunree.cluster.section')") != "settings":
        fail("cluster-dash", f"a click must change the section, the address and the remembered choice: {sec_visible()} {pg.evaluate('location.hash')}")
    for h in ("Role of this node", "Cluster secret", "Health endpoint"):
        if h not in text("#clSecSettings"):
            fail("cluster-dash", f"Settings must keep the card {h!r}")
    pg.focus("#clTabSettings")
    pg.keyboard.press("ArrowLeft")
    if sec_visible() != ["dashboard"] or pg.evaluate("document.activeElement.id") != "clSettingsLink":
        fail("cluster-dash", "the arrow keys must move between the sections, and the focus must not be left on the hidden switch")
    pg.click("#clSettingsLink")
    pg.focus("#clTabSettings")
    pg.keyboard.press("Home")
    if sec_visible() != ["dashboard"]:
        fail("cluster-dash", "Home must go to the first section")
    pg.click("#clSettingsLink")
    pg.click("#clTabDashboard")
    if sec_visible() != ["dashboard"]:
        fail("cluster-dash", "the Dashboard tab must lead back")
    # the address wins over the remembered choice, and a new load keeps the choice
    pg.evaluate("location.hash = '#cluster/settings'")
    pg.wait_for_timeout(500)
    if sec_visible() != ["settings"]:
        fail("cluster-dash", f"opening #cluster/settings must show Settings: {sec_visible()}")
    pg.evaluate("ClusterPage.section('dashboard')")
    layout("switch")
    shots("switch", (("390", False, 390),))

    # ================= dashboard states =================
    current["page"] = "cluster-dash/standalone"
    cur["dash"] = dash("off", "Each server runs on its own. Set up a cluster or a floating IP.", "open_settings", "Set up a cluster", alt=("open_vip", "Set up a floating IP"))
    open_page("dashboard")
    lv, ti, re_ = verdict()
    if lv != "off" or ti != "Not set up" or "Each server runs on its own" not in re_:
        fail("cluster-dash", f"standalone: the verdict must say Not set up: {lv} {ti!r} {re_!r}")
    btns = pg.eval_on_selector_all("#cdVerdict .cd-verdict__btns button", "els => els.map(e => e.textContent.trim())")
    if btns != ["Set up a cluster", "Set up a floating IP"]:
        fail("cluster-dash", f"standalone: two ways in: {btns}")
    if pg.get_attribute("#cdVerdictLive", "aria-live") != "polite" or pg.get_attribute("#cdVerdictLive", "role") != "status":
        fail("cluster-dash", "the verdict must be an aria-live region")
    if "No events yet. Failovers and sync results show up here from now on." not in text("#cdEvents"):
        fail("cluster-dash", f"the empty event list must say what will appear: {text('#cdEvents')!r}")
    if "not copied yet" not in text("#cdSync") or "Not set up" not in text("#cdVip") or pg.get_attribute("#cdVip", "data-cd-act") != "open_vip" or pg.get_attribute("#cdVip", "role") != "button":
        fail("cluster-dash", f"standalone: nothing is copied, and the floating IP number leads to its page: {text('#cdSync')!r} / {text('#cdVip')!r}")
    shots("standalone")
    # the buttons lead to the right section
    # Show details stays open while the page polls and the relative times change
    pg.click("#cdDetails summary")
    cur["dash"]["now"] += 40
    dash_refresh()
    dash_refresh()
    if not pg.evaluate("document.getElementById('cdDetails').open"):
        fail("cluster-dash", "Show details folded by itself at a poll")
    pg.click("#cdDetails summary")   # leave it closed, like every other scenario expects
    dash_refresh()
    pg.click("#cdVerdict [data-cd-act=open_settings]")
    if sec_visible() != ["settings"]:
        fail("cluster-dash", "Set up a cluster must open Settings")
    pg.evaluate("ClusterPage.section('dashboard')")
    pg.click("#cdVerdict [data-cd-act=open_vip]")
    try:
        pg.wait_for_selector("#floatingipPage #vipIpForm", state="visible", timeout=6000)
    except Exception:
        fail("cluster-dash", "Set up a floating IP must open the Floating IP page with the form")
    pg.click("#vipCancelBtn")
    open_page("dashboard")

    # ---- the keyboard order of the dashboard: switch, verdict buttons, details, tile buttons ----
    pg.focus("#clOpenVipBtn")
    order = []
    for _ in range(6):
        pg.keyboard.press("Tab")
        order.append(pg.evaluate("document.activeElement.getAttribute('data-cd-act') || document.activeElement.id || document.activeElement.tagName.toLowerCase()"))
    if order[:2] != ["open_settings", "open_vip"]:
        fail("cluster-dash", f"the first Tab stops after the switch must be the verdict buttons: {order}")

    current["page"] = "cluster-dash/primary"
    nodes = [mk_node("proxy1", "primary", self=True, lastSeen=NOW, address="192.0.2.11"), mk_node("proxy2", "follower", ago=20, address="192.0.2.12", appliedVersion=5, upToDate=True),
             mk_node("proxy3", "follower", ago=35, address="192.0.2.13", appliedVersion=5, upToDate=True, version="1.0.0-beta.4")]
    ev = [{"at": NOW - 60, "kind": "node.joined", "sev": "info", "text": "proxy3 joined the cluster", "node": "proxy3"},
          {"at": NOW - 3600, "kind": "vip.took", "sev": "info", "text": "proxy1 took over the floating IP 192.0.2.50", "node": "proxy1", "count": 2},
          {"at": NOW - 7200, "kind": "sync.error", "sev": "warn", "text": "Sync failed: could not reach the primary"}]
    cur["dash"] = dash("ok", "All 2 followers are up to date. proxy1 answers on 192.0.2.50.", role="primary", nodes=nodes,
                       sync={"mode": "primary", "lastResult": "", "lastAt": 0, "interval": 60, "followersUpToDate": 2, "followersTotal": 2, "currentVersion": 5},
                       vip={"state": "both_done", "vip": "192.0.2.50", "holder": "proxy1", "holderSince": NOW - 3600, "holders": 1, "nodesInstalled": 2, "nodesTotal": 2, "enabled": True, "known": True}, events=ev)
    open_page("dashboard")
    lv, ti, re_ = verdict()
    if lv != "ok" or ti != "Everything is working" or visible("#cdVerdict .cd-verdict__btns"):
        fail("cluster-dash", f"primary: a green verdict with no button: {lv} {ti!r}")
    servers = pg.eval_on_selector_all("#clDash .cd-server", "els => els.map(e => e.innerText.replace(/\\s+/g, ' ').trim())")
    if len(servers) != 3 or "This server" not in servers[0] or "Main server" not in servers[0] or "Backup server" not in servers[1] or "Working" not in servers[1] or "Last seen 20 s ago" not in servers[1] or "192.0.2.12" not in servers[1]:
        fail("cluster-dash", f"primary: one card per server with role, health and last seen: {servers}")
    if pg.locator("#clDash table").count():
        fail("cluster-dash", "the servers are cards, not a table")
    rows = pg.eval_on_selector_all("#cdFollowers .cd-item", "els => els.map(e => e.innerText.replace(/\\s+/g, ' ').trim())")
    if len(rows) != 2 or not all("version 5" in r and "In sync" in r for r in rows):
        fail("cluster-dash", f"primary: one line per follower with what it has copied: {rows}")
    # on the main server Sync now copies nothing: it says who does, and calls nothing
    pg.click("#clHeadSync")
    try:
        pg.wait_for_function("document.body.innerText.indexOf('The backup server copies the latest settings') >= 0", timeout=6000)
    except Exception:
        fail("cluster-dash", "primary: Sync now must explain that the backup copies on its own")
    if any(p[0] == "syncNow" for p in posts):
        fail("cluster-dash", "primary: Sync now must not call syncNow")
    if "192.0.2.50" not in text("#cdVip") or "held by proxy1" not in text("#cdVip"):
        fail("cluster-dash", f"primary: the floating IP tile must say who holds it, since when: {text('#cdVip')!r}")
    evs = pg.eval_on_selector_all("#cdEvents .cd-event", "els => els.map(e => [e.getAttribute('data-sev'), e.innerText.replace(/\\s+/g, ' ').trim()])")
    if len(evs) != 3 or evs[0][0] != "info" or "proxy3 joined the cluster" not in evs[0][1] or "60 s ago" not in evs[0][1] or "x2" not in evs[1][1] or evs[2][0] != "warn":
        fail("cluster-dash", f"primary: events with a severity, the plain sentence, the time and the repeat count: {evs}")
    for e in pg.locator("#cdEvents .cd-event").all():
        if not e.locator(".cd-event__dot").count():
            fail("cluster-dash", "every event has a severity dot")
    pg.click("#cdDetails summary")
    if "Dunree version 1.0.0-beta.4" not in text("#cdDetails"):
        fail("cluster-dash", "Show details must hold the raw facts")
    pg.click("#cdDetails summary")
    shots("primary")

    current["page"] = "cluster-dash/silent"
    nodes2 = [nodes[0], mk_node("proxy2", "follower", health="down", ago=1500, address="192.0.2.12", appliedVersion=4, upToDate=False), nodes[2]]
    cur["dash"] = dash("attention", "proxy2 is not answering.", role="primary", nodes=nodes2,
                       sync={"mode": "primary", "lastResult": "", "lastAt": 0, "interval": 60, "followersUpToDate": 1, "followersTotal": 2, "currentVersion": 5})
    dash_refresh()
    lv, ti, re_ = verdict()
    if lv != "attention" or ti != "Working, but one thing needs you" or "proxy2 is not answering" not in re_:
        fail("cluster-dash", f"silent follower: amber verdict: {lv} {ti!r} {re_!r}")
    srv = pg.eval_on_selector_all("#clDash .cd-server", "els => els.map(e => [e.getAttribute('data-health'), e.innerText.replace(/\\s+/g, ' ').trim()])")
    if srv[1][0] != "down" or "Not answering" not in srv[1][1] or "Last seen 25 min ago" not in srv[1][1] or "Last copy" in srv[1][1]:
        fail("cluster-dash", f"silent follower: its card says Not answering and when it was last seen: {srv[1]}")
    if "Behind" not in text("#cdFollowers") or text("#cdFollowers").count("In sync") != 1 or "1 not answering" not in text("#clDash"):
        fail("cluster-dash", f"silent follower: the list says who is behind and the numbers who is silent: {text('#cdFollowers')!r}")
    shots("silent", (("light", False, 1280), ("390", False, 390)))

    current["page"] = "cluster-dash/follower-error"
    fnodes = [mk_node("proxy2", "follower", self=True, lastSeen=NOW), mk_node("Primary", "primary", health="down", ago=900, address="192.0.2.11")]
    fsync = {"mode": "follower", "lastResult": "error", "lastAt": NOW - 900, "lastAttempt": NOW - 20, "lastError": "cannot reach primary: dial tcp 192.0.2.11:8443: connection refused", "failText": "could not reach the primary",
             "fix": "Check that the primary is running and that its address under Settings is right.", "appliedVersion": 5, "interval": 60, "followersUpToDate": 0, "followersTotal": 0}
    cur["dash"] = dash("attention", "Sync failed: could not reach the primary. Check that the primary is running and that its address under Settings is right.", "open_settings", "Open Settings", role="follower", nodes=fnodes, sync=fsync,
                       details=["Role follower", "Last sync error: cannot reach primary: dial tcp 192.0.2.11:8443: connection refused"])
    dash_refresh()
    lv, ti, re_ = verdict()
    # retrying cannot fix an unreachable primary: the one fix is in the verdict and the button goes to Settings
    if lv != "attention" or text("#cdVerdict .cd-verdict__btns") != "Open Settings" or "address under Settings" not in text("#cdVerdict .cd-verdict__reason"):
        fail("cluster-dash", f"follower error: amber, the one fix in the verdict, and Open Settings (not Sync now): {lv} {text('#cdVerdict .cd-verdict__btns')!r} {text('#cdVerdict .cd-verdict__reason')!r}")
    if pg.get_attribute("#cdSync", "data-tone") != "warn" or "could not reach the primary" not in text("#cdVerdict .cd-verdict__reason") or "Check that the primary is running" not in text("#cdVerdict .cd-verdict__reason"):
        fail("cluster-dash", f"follower error: the last copy is marked, the verdict says the plain reason and the one fix: {text('#cdSync')!r}")
    if "dial tcp" in text("#clDash").split("Show details")[0]:
        fail("cluster-dash", "the raw error belongs under Show details")
    pg.click("#cdVerdict [data-cd-act=open_settings]")
    pg.wait_for_function("document.querySelector(\"#clusterPage .clSec[data-cl-sec='settings']\") && !document.querySelector(\"#clusterPage .clSec[data-cl-sec='settings']\").hidden", timeout=3000)
    pg.evaluate("ClusterPage.section('dashboard')")
    pg.wait_for_selector("#cdVerdict", timeout=3000)
    pg.click("#clHeadSync")
    toast("sync finished")
    if not any(p[0] == "syncNow" for p in posts):
        fail("cluster-dash", "Sync now must call /api/cluster/syncNow")
    # a hiccup (rate limit) is the one case where the big button is Sync now
    cur["dash"] = dash("attention", "Sync failed: the primary asked this server to slow down. Wait a minute, then press Sync now.", "sync_now", "Sync now", role="follower", nodes=fnodes, sync=fsync)
    dash_refresh()
    if text("#cdVerdict .cd-verdict__btns") != "Sync now":
        fail("cluster-dash", f"rate limit: Sync now stays the button: {text('#cdVerdict .cd-verdict__btns')!r}")
    cur["dash"] = dash("attention", "Sync failed: could not reach the primary. Check that the primary is running and that its address under Settings is right.", "open_settings", "Open Settings", role="follower", nodes=fnodes, sync=fsync,
                       details=["Role follower", "Last sync error: cannot reach primary: dial tcp 192.0.2.11:8443: connection refused"])
    dash_refresh()
    shots("follower-error")

    current["page"] = "cluster-dash/follower-ok"
    cur["dash"] = dash("ok", "Shared settings are up to date.", role="follower", nodes=[fnodes[0], mk_node("Primary", "primary", ago=30, address="192.0.2.11")],
                       sync={"mode": "follower", "lastResult": "unchanged", "lastAt": NOW - 40, "lastAttempt": NOW - 40, "appliedVersion": 5, "interval": 60, "followersUpToDate": 0, "followersTotal": 0})
    dash_refresh()
    if "40 s" not in text("#cdSync") or "every 60 seconds" not in text("#cdSync") or pg.get_attribute("#cdSync", "data-tone") != "":
        fail("cluster-dash", f"follower ok: the tile says Up to date and when: {text('#cdSync')!r}")
    cur["dash"]["sync"].update(lastResult="applied", lastAt=NOW - 720)
    dash_refresh()
    if "12 min" not in text("#cdSync"):
        fail("cluster-dash", f"follower applied: {text('#cdSync')!r}")

    current["page"] = "cluster-dash/vip-problems"
    vp = lambda holders, holder="", **kw: dict({"state": "both_done", "vip": "192.0.2.50", "holder": holder, "holders": holders, "nodesInstalled": 2, "nodesTotal": 2, "enabled": True, "known": True}, **kw)
    cur["dash"] = dash("problem", "Nobody holds the floating IP 192.0.2.50. Visitors who use it get no answer.", "open_vip", "Open Floating IP", vip=vp(0))
    dash_refresh()
    lv, ti, re_ = verdict()
    if lv != "problem" or ti != "Visitors may not be reaching your site" or "Nobody holds the floating IP 192.0.2.50" not in re_ or pg.get_attribute("#cdVip", "data-tone") != "danger":
        fail("cluster-dash", f"nobody holds it: a red verdict and a red tile: {lv} {ti!r} {re_!r}")
    shots("nobody", (("light", False, 1280), ("dark", True, 1280), ("390", False, 390)))
    cur["dash"] = dash("problem", "Both servers hold the floating IP 192.0.2.50 at the same time. Check that the servers can reach each other.", "open_vip", "Open Floating IP", vip=vp(2, "proxy2"))
    dash_refresh()
    if "more than one server holds it" not in text("#cdVip") or pg.get_attribute("#cdVerdict", "data-level") != "problem":
        fail("cluster-dash", "split: the tile and the verdict say that more than one server holds it")
    cur["dash"] = dash("attention", "proxy2 still needs the floating IP turned on.", "open_vip", "Continue setup", vip={"state": "this_done_other_pending", "vip": "192.0.2.50", "holders": 1, "holder": "proxy1", "nodesInstalled": 1, "nodesTotal": 2, "pending": "proxy2", "enabled": True, "known": True})
    dash_refresh()
    if "proxy2 still needs to be turned on" not in text("#cdVip") or "proxy2 still needs the floating IP turned on" not in text("#cdVerdict .cd-verdict__reason") or text("#cdVerdict .cd-verdict__btns") != "Continue setup":
        fail("cluster-dash", f"unfinished setup: the verdict says who is left and offers Continue setup: {text('#cdVerdict')!r}")
    pg.click("#cdVerdict [data-cd-act=open_vip]")
    try:
        pg.wait_for_selector("#floatingipPage", state="visible", timeout=6000)
    except Exception:
        fail("cluster-dash", "Continue setup must open the Floating IP page")
    open_page("dashboard")
    cur["dash"] = dash("ok", "proxy1 answers on 192.0.2.50.", vip=dict(vp(1, "proxy1"), holderSince=0))
    dash_refresh()
    if "held by proxy1" not in text("#cdVip") or "since" in text("#cdVip"):
        fail("cluster-dash", f"no 'since' known: no time is invented: {text('#cdVip')!r}")

    current["page"] = "cluster-dash/fleet"
    cur["dash"] = dash("off", "This server is managed by Fleet, which has its own page. Only the floating IP is set up here.", "open_fleet", "Open Fleet", title="Managed by Fleet", role="node",
                       nodes=[mk_node("proxy1", "node", self=True, lastSeen=NOW)], sync={"mode": "fleet", "managedBy": "hub.example.com", "interval": 20, "lastResult": "", "lastAt": 0, "followersUpToDate": 0, "followersTotal": 0},
                       fleet={"host": "hub.example.com", "lastOk": NOW - 12})
    dash_refresh()
    if "Managed by Fleet" not in text("#cdVerdict") or "Managed by Fleet hub" not in text("#cdSync") or "Last contact 12 seconds ago" not in text("#cdSync") or pg.locator("#clDash .cd-server").count():
        fail("cluster-dash", f"fleet node: the verdict says Managed by Fleet, the sync tile names the hub and shows no server cards: {text('#clDash')[:300]!r}")
    if text("#cdVerdict .cd-verdict__btns") != "Open Fleet" or not visible("#clOpenVipBtn"):
        fail("cluster-dash", "fleet node: Open Fleet and the way to the floating IP stay")
    shots("fleet", (("light", False, 1280), ("390", False, 390)))

    current["page"] = "cluster-dash/unknown"
    cur["dash"] = dash("unknown", "This server has not talked to the primary yet.", "sync_now", "Sync now", role="follower", nodes=[mk_node("proxy2", "follower", self=True, lastSeen=NOW)],
                       sync={"mode": "follower", "lastResult": "", "lastAt": 0, "interval": 60, "followersUpToDate": 0, "followersTotal": 0})
    dash_refresh()
    if pg.get_attribute("#cdVerdict", "data-level") != "unknown" or "Could not check just now" not in text("#cdVerdict") or "not copied yet" not in text("#cdSync"):
        fail("cluster-dash", "unknown: a grey verdict that says it cannot tell yet")

    current["page"] = "cluster-dash/events"
    cur["dash"] = dash("ok", "Everything is fine.", events=[{"at": NOW - i * 60, "kind": "k", "sev": "info", "text": f"Event number {i}"} for i in range(10)], more=True)
    all_events[:] = [{"at": NOW - i * 60, "kind": "k", "sev": "warn" if i % 7 == 0 else "info", "text": f"Event number {i}"} for i in range(60)]
    dash_refresh()
    if pg.locator("#cdEvents .cd-event").count() != 10 or not visible("#cdEvents [data-cd-act=events_all]"):
        fail("cluster-dash", "events: the latest 10 and a Show all button")
    pg.click("#cdEvents [data-cd-act=events_all]")
    pg.wait_for_function("document.querySelectorAll('#cdEvents .cd-event').length === 25", timeout=5000)
    pg.click("#cdEvents [data-cd-act=events_more]")
    if pg.locator("#cdEvents .cd-event").count() != 50:
        fail("cluster-dash", f"events: Show more adds 25: {pg.locator('#cdEvents .cd-event').count()}")
    layout("events-all")
    shots("events", (("light", False, 1280), ("390", False, 390)))
    pg.click("#cdEvents [data-cd-act=events_less]")

    current["page"] = "cluster-dash/stale"
    # this step aborts the dashboard request on purpose; the page's own poll may land in it, and the browser logs that
    allow.append(re.compile(r"cluster-dash/stale\] (requestfailed|console\.error): .*api/cluster/dashboard"))
    cur["fail"] = True
    pg.evaluate("ClusterDash.setFails(2)")
    if not visible("#cdStale") or "lost contact with Dunree on this server" not in text("#cdStale"):
        fail("cluster-dash", "a dashboard that cannot be read must say so (the same notice as the floating IP section)")
    cur["fail"] = False
    pg.evaluate("ClusterDash.setFails(0)")

    # ================= floating IP states =================
    def vip_page(states, tweak=None, **kw):
        set_vip(states, **kw)
        open_page("floating-ip")
        pg.wait_for_function("document.querySelector('#vipCard') && document.getElementById('vipCard').getAttribute('data-vip-state') !== 'loading'", timeout=6000)
        vip_poll()

    resets = lambda: [p for p in posts if p[0] == "reset"]
    more = lambda: pg.evaluate("document.getElementById('vipMore').open = true")   # the details element keeps its state between loads
    cards = lambda: pg.eval_on_selector_all("#vipNodes .vipNode", "els => els.map(e => [e.dataset.i, e.dataset.later || '', e.querySelector('.vipNode__title').innerText.replace(/\\s+/g, ' ').trim()])")

    current["page"] = "cluster-dash/vip-1-not-set-up"
    vip_page(("waiting", "waiting"), exists=False)
    if visible("#vipFlowBar") or not visible("#vipSetupBtn") or visible("#vipFlow"):
        fail("cluster-dash", "1 not set up: one card and one button, nothing else")
    shots("vip-1-not-set-up", (("light", False, 1280), ("390", False, 390)))

    current["page"] = "cluster-dash/vip-2-drafting"
    pg.click("#vipSetupBtn")
    pg.wait_for_selector("#vipIpForm", state="visible", timeout=4000)
    if text("#vipCancelBtn") != "Cancel setup" or visible("#vipStep3") or visible("#vipStep4") or visible("#vipStep5") or not visible("#vipStep1") or not visible("#vipStep2"):
        fail("cluster-dash", "2 drafting: only steps 1 and 2 and a Cancel setup button")
    shots("vip-2-drafting", (("light", False, 1280), ("390", False, 390)))
    pg.click("#vipCancelBtn")
    if visible(".zx-dialog") or visible("#vipIpForm") or resets():
        fail("cluster-dash", "2 drafting: Cancel setup on an untouched form leaves at once, with no question and nothing sent")
    pg.click("#vipSetupBtn")
    pg.wait_for_selector("#vipIpForm", state="visible", timeout=4000)
    pg.fill("#vipAddrIn", "192.0.2.50")
    pg.click("#vipCancelBtn")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    if "Discard what you entered?" not in pg.inner_text(".zx-dialog") or resets():
        fail("cluster-dash", "2 drafting: an edited form asks once: Discard what you entered?")
    pg.click(".zx-dialog [data-zx-cancel]")
    if not visible("#vipIpForm"):
        fail("cluster-dash", "Keep editing must keep the form")
    pg.click("#vipCancelBtn")
    pg.click(".zx-dialog [data-zx-ok]")
    if visible("#vipIpForm"):
        fail("cluster-dash", "Discard must close the form")

    current["page"] = "cluster-dash/vip-3-first-pending"
    ctl["reset_error"] = None
    vip_page(("waiting", "waiting"))
    if text("#vipStep3Title") != "Turn on floating IP on this server" or not visible("#floatingipPage [data-fp-act=cancelsetup]") or visible("#vipFlowHead"):
        fail("cluster-dash", f"3 first server pending: the headline of the step and Cancel setup (the bar is only the way out): {text('#vipFlowBar')!r}")
    c = cards()
    if len(c) != 2 or c[0][1] != "" or c[1][1] != "1" or not c[1][2].startswith("Do this after, on proxy2"):
        fail("cluster-dash", f"3: this server's card open, the other one folded: {c}")
    if "Waiting for the script. Paste it into a terminal on proxy1." not in text("#vipNodes .vipNode[data-i='0'] [data-vip-live]") or visible("#vipStep4") or visible("#vipStep5"):
        fail("cluster-dash", "3: live progress on this server's card, and no test or router step yet")
    if visible("#vipFlowBar [data-vip-act=startover]") and not visible("#vipMore"):
        fail("cluster-dash", "3: nothing is installed, so Cancel is the way out, not Start over")
    shots("vip-3-first-pending")
    # live progress: the script ran on this server
    set_vip(("standby", "waiting"))
    vip_poll(("#vipNodes .vipNode[data-i='0'] [data-vip-live]", "Running on proxy1. It stands by."))
    live0 = text("#vipNodes .vipNode[data-i='0'] [data-vip-live]")
    if "Running on proxy1. It stands by." not in live0:
        fail("cluster-dash", f"3: the card must follow the server by itself: {live0!r}")
    set_vip(("waiting", "waiting"))
    vip_poll()
    # Cancel setup: a short question, then the reset call
    pg.click("#floatingipPage [data-fp-act=cancelsetup]")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    if "Cancel the setup?" not in pg.inner_text(".zx-dialog") or "No server runs the floating IP yet" not in pg.inner_text(".zx-dialog") or "zx-dialog--danger" in pg.get_attribute(".zx-dialog", "class"):
        fail("cluster-dash", f"3: Cancel setup asks plainly, without a scary dialog: {pg.inner_text('.zx-dialog')!r}")
    pg.click(".zx-dialog [data-zx-cancel]")
    ctl["reset_error"] = {"error": "A server already runs the floating IP script, so this is not a plain cancel.", "fix": "Use Start over, or turn it off on that server first."}
    refused = re.compile(r"cluster-dash/vip-3-first-pending\] (http: 409|console\.error: .*409).*vip/reset")
    allow.append(refused)   # the browser logs a 409; the page must handle it
    pg.click("#floatingipPage [data-fp-act=cancelsetup]")
    pg.click(".zx-dialog [data-zx-ok]")
    toast("not a plain cancel")
    allow.remove(refused)
    if not visible("#floatingipPage [data-fp-act=cancelsetup]"):
        fail("cluster-dash", "a refused cancel (409) must change nothing and say why with the one fix")
    ctl["reset_error"] = None
    pg.click("#floatingipPage [data-fp-act=cancelsetup]")
    pg.click(".zx-dialog [data-zx-ok]")
    toast("setup cancelled")
    pg.wait_for_function("document.getElementById('vipCard').getAttribute('data-vip-state') === 'new'", timeout=6000)
    if not any(p[0] == "reset" and "mode=cancel" in p[1] for p in posts) or visible("#vipFlowBar") or visible("#floatingipPage [data-fp-act=cancelsetup]"):
        fail("cluster-dash", f"3: Cancel setup must send mode=cancel and fall back to 'not set up': {posts}")

    current["page"] = "cluster-dash/vip-4-other-done"
    vip_page(("waiting", "standby"))
    node = lambda i: text(f"#fpScripts .fp-node[data-i='{i}']")
    if text("#vipStep3Title") != "Turn on floating IP on this server" or "Script ran" not in node(1) or "Waiting for the script" not in node(0) or visible("#vipAgain"):
        fail("cluster-dash", f"4 other server done: the headline, and one card per server that says who is left: {text('#vipStep3Title')!r} / {text('#fpScripts')!r}")
    c = cards()
    if len(c) != 1 or c[0][0] != "0":
        fail("cluster-dash", f"4: only this server's card is left: {c}")
    if visible("#vipStep1") or visible("#vipStep2") or "192.0.2.50" not in text("#fpScripts ~ div") + text("#fpOverview") or "Main server" not in node(0) or "Backup server" not in node(1):
        fail("cluster-dash", f"4: steps 1 and 2 are put away, the cards say which server is which: {text('#fpOverview')!r}")
    if text("#vipStep3Title") != "Turn on floating IP on this server" or visible("#vipBefore") or visible("#vipStep4") or visible("#vipFlowBar [data-vip-act=cancelsetup]") or visible("#floatingipPage [data-fp-act=cancelsetup]"):
        fail("cluster-dash", "4: one card, no Before you start, no test yet, and no Cancel setup")
    pg.click("#fpOverview [data-fp-act=back]")
    if not visible("#vipStep1") or not visible("#vipIpForm"):
        fail("cluster-dash", "4: Back must lead to the settings again")
    pg.click("#vipCancelBtn")
    reveal()
    if not visible("#fpOverview [data-fp-act=settings]"):
        fail("cluster-dash", "4: the settings stay one button away")
    shots("vip-4-other-done")
    me["i"] = 1
    vip_page(("holding", "waiting"))
    if "Backup server - this server" not in node(1) or len(cards()) != 1 or cards()[0][0] != "1":
        fail("cluster-dash", f"4: the same seen from the second server: {text('#vipSetDone')!r} {cards()}")
    shots("vip-4-other-done-from-proxy2", (("light", False, 1280), ("390", False, 390)))
    me["i"] = 0

    current["page"] = "cluster-dash/vip-5-this-done"
    vip_page(("holding", "waiting"))
    if text("#vipStep3Title") != "Now turn it on on proxy2" or len(cards()) != 2:
        fail("cluster-dash", f"5 this server done: the headline names the other server: {text('#vipFlowHead')!r} / {text('#vipStep3Title')!r} / {cards()}")
    if "Waiting for the script to run on proxy2." not in text("#vipNodes .vipNode[data-i='1'] [data-vip-live]"):
        fail("cluster-dash", "5: the other server's progress is live")
    shots("vip-5-this-done")

    current["page"] = "cluster-dash/vip-6-both-done"
    vip_page(("holding", "standby"))
    if not visible("#fpOverview #fpHistory") or not visible("#vipStep4") or visible("#vipSetupSteps"):
        fail("cluster-dash", f"6 both done: the test is next: {text('#vipFlowBar')!r}")
    # step 5 with the trusted proxy note: only after the test passed
    pg.evaluate("localStorage.setItem('dunree.vip.tested.3f9a1c2e', '1')")
    vip_poll()
    pg.wait_for_selector("#vipTrust", state="visible", timeout=4000)
    tn = text("#vipTrust")
    if "Apps that only accept forwarded visitor addresses from Dunree: trust 192.0.2.11 and 192.0.2.12. You do not need to add the floating IP 192.0.2.50." not in tn:
        fail("cluster-dash", f"6: the trusted proxy note must name both servers and say the floating IP is not needed: {tn!r}")
    if visible("#vipFlowHead") or not visible("#fpOverview #fpHistory"):
        fail("cluster-dash", "6 both done: said once (the overview), not again in the bar")
    pg.click("#vipTrust summary")
    if "Dunree connects to your apps from its own server address" not in text("#vipTrust"):
        fail("cluster-dash", "6: the reason sits under Show details")
    pg.click("#vipTrust summary")
    pg.locator("#vipStep5").scroll_into_view_if_needed()
    shots("vip-6-both-done")
    shots("vip-6-trusted-proxy", (("light", False, 1280), ("390", False, 390)), sel="#vipStep5")
    pg.evaluate("localStorage.removeItem('dunree.vip.tested.3f9a1c2e')")

    current["page"] = "cluster-dash/vip-7-mismatch"
    vip_page(("holding", "outdated"))
    if "A server runs older settings" not in text("#vipFlowHead") or "proxy2 still runs the settings from before" not in text("#vipFlowSub") or visible("#vipStep4"):
        fail("cluster-dash", f"7 mismatch: {text('#vipFlowBar')!r}")
    # the settings and the passwords sit behind one line, so the card to act on comes first
    if visible("#vipStep1") or visible("#vipStep2") or visible("#vipPasswords") or "Runs older settings" not in node(1) or "Script ran" not in node(0):
        fail("cluster-dash", f"7 mismatch: the settings and the passwords are put away, the card of proxy2 says that it runs older settings: {text('#fpScripts')!r}")
    pg.click("#fpOverview [data-fp-act=back]")
    if not visible("#vipStep1") or not visible("#vipPasswords"):
        fail("cluster-dash", "7 mismatch: Back opens the settings and the passwords again")
    pg.click("#vipCancelBtn")
    reveal()
    shots("vip-7-mismatch", (("light", False, 1280), ("390", False, 390)))

    current["page"] = "cluster-dash/vip-8-elsewhere"
    vip_page(("standby", "unknown"), exists=False, marker_only=True)
    if not visible("#vipLinkBtn") or "zx-btn--primary" not in pg.get_attribute("#vipLinkBtn", "class") or visible("#vipSetupBtn") or visible("#vipFlowBtns [data-vip-act=link]"):
        fail("cluster-dash", f"8 elsewhere: Link is the one prominent button, at the top: {text('#vipCard')!r}")
    more()
    if not visible("#vipMoreList [data-vip-act=turnoff]") or not visible("#vipMoreList [data-vip-act=startover]") or not visible("#vipMoreList [data-vip-act=newsetup]"):
        fail("cluster-dash", "8 elsewhere: Turn off on this server, Start over and Start a new setup here are under More")
    if "other server" in text("#vipCard") or "nothing to" in text("#vipCard").lower():
        fail("cluster-dash", f"8 elsewhere: no second server is assumed: {text('#vipCard')!r}")
    shots("vip-8-elsewhere", (("light", False, 1280), ("390", False, 390)))

    current["page"] = "cluster-dash/vip-9-off"
    vip_page(("standby", "standby"), enabled=False)
    if not visible("#vipKept") or "Dunree is not watching. The floating IP keeps working on the servers." not in text("#vipKept") or not visible("#vipKept [data-vip-act=turnoff]") or "systemctl" in text("#vipKept"):
        fail("cluster-dash", f"9 off: Dunree is not watching, with the Turn off button instead of a typed command: {text('#vipKept')!r}")
    shots("vip-9-off", (("light", False, 1280), ("390", False, 390)))

    # ---- Turn off on this server ----
    current["page"] = "cluster-dash/turnoff"
    vip_page(("holding", "standby"))
    pg.click("#floatingipPage [data-fp-act=turnoff]")
    pg.wait_for_selector("#vipOffCard", state="visible", timeout=4000)
    pg.wait_for_selector("#vipOffScript", state="visible", timeout=4000)
    if "This server answers on the floating IP right now. If you turn it off, visitors switch to proxy2 within seconds." not in text("#vipOffWarnText"):
        fail("cluster-dash", f"turn off: the warning says who answers now: {text('#vipOffWarnText')!r}")
    choices = pg.eval_on_selector_all("#vipOffPick [role=radio]", "els => els.map(e => [e.textContent.trim(), e.getAttribute('aria-checked')])")
    if choices != [["Turn off", "true"], ["Turn off and remove", "false"]] or "keeps it from starting at boot" not in text("#vipOffSay") or "Every file stays" not in text("#vipOffSay"):
        fail("cluster-dash", f"turn off: two plain choices, the first one selected: {choices} {text('#vipOffSay')!r}")
    if scripts != ["off"]:
        fail("cluster-dash", f"turn off: the script of kind off was asked for: {scripts}")
    pg.click("#vipOffPick [data-value=remove]")
    pg.wait_for_function("document.getElementById('vipOffPre').textContent.indexOf(\"D_KIND='remove'\") >= 0", timeout=4000)
    if "removes only the files Dunree's script made" not in text("#vipOffSay") or scripts[-1] != "remove":
        fail("cluster-dash", "turn off: the remove choice makes the remove script and explains what it removes")
    pg.click("#vipOffPick [data-value=off]")
    pg.wait_for_function("document.getElementById('vipOffPre').textContent.indexOf(\"D_KIND='off'\") >= 0", timeout=4000)
    if copies:
        fail("cluster-dash", f"turn off: opening the panel and switching the choice must not log a copy: {copies}")
    pg.click("#vipOffCopy")
    pg.wait_for_function("document.getElementById('vipOffLive').textContent.indexOf('Copied') >= 0", timeout=4000)
    live = text("#vipOffLive")
    if "Copied. Waiting for the script to run on proxy1." not in live or pg.locator("#vipOffCopied").count() != 0:
        fail("cluster-dash", f"turn off: after copying there is ONE status line: {live!r}")
    pg.wait_for_timeout(300)
    if copies != ["off"]:
        fail("cluster-dash", f"turn off: copying tells the server once: {copies}")
    if text("#vipOffCard").count("Copied") != 1 or text("#vipOffCard").count("Waiting for the script") != 1:
        fail("cluster-dash", f"turn off: the same sentence twice in the panel: {text('#vipOffCard')!r}")
    try:
        clip = pg.evaluate("navigator.clipboard.readText()")
        if "D_KIND='off'" not in clip:
            fail("cluster-dash", "turn off: Copy script must put the stop script on the clipboard")
    except Exception as ex:
        print("  (clipboard not readable in this browser, the note was checked)", str(ex).split("\n")[0][:80])
    pg.locator("#vipOffCard details > summary").click()
    if "systemctl stop keepalived" not in text("#vipOffCmds"):
        fail("cluster-dash", "turn off: the commands are under Show details")
    shots("turnoff", (("light", False, 1280), ("dark", True, 1280), ("390", False, 390)), sel="#vipOffCard")
    # the page notices that the script ran
    set_vip(("unknown", "standby"))
    vstatus_ = L["vstatus"]
    vstatus_["status"].update(keepalivedRunning="no", held=False)
    vip_poll()
    pg.wait_for_function("document.getElementById('vipOffLive').getAttribute('data-kind') === 'ok'", timeout=6000)
    if "Turned off on this server." not in text("#vipOffLive"):
        fail("cluster-dash", f"turn off: the card flips to 'Turned off on this server' by itself: {text('#vipOffLive')!r}")
    ctl["off_error"] = {"error": "Dunree does not know a floating IP on this server, so there is nothing to turn off.", "fix": "If keepalived runs here anyway, stop it by hand."}
    refused = re.compile(r"cluster-dash/turnoff\] (http: 409|console\.error: .*409).*vip/script")
    allow.append(refused)   # the browser logs the 409; the page shows the error and its fix
    pg.click("#vipOffPick [data-value=remove]")
    pg.wait_for_selector("#vipOffErr", state="visible", timeout=4000)
    allow.remove(refused)
    if "nothing to turn off" not in text("#vipOffErr") or "stop it by hand" not in text("#vipOffErr"):
        fail("cluster-dash", "turn off: an error is one sentence and one fix")
    ctl["off_error"] = None
    pg.click("#vipOffClose")
    if visible("#vipOffCard"):
        fail("cluster-dash", "Close must close the card")

    # ---- Start over ----
    current["page"] = "cluster-dash/startover"
    vip_page(("holding", "standby"))
    del posts[:]
    pg.click("#floatingipPage [data-fp-act=startover]")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    dlg = " ".join(pg.inner_text(".zx-dialog").split())
    if "This deletes the saved floating IP settings." not in dlg or "Your servers keep running" not in dlg or "nothing changes for visitors" not in dlg:
        fail("cluster-dash", f"start over: the consequences in one plain sentence: {dlg!r}")
    if "Still running on: proxy1, proxy2" not in dlg:
        fail("cluster-dash", f"start over: the servers that still run it: {dlg!r}")
    if pg.inner_text(".zx-dialog [data-zx-ok]").strip() != "Turn off on this server first" or "zx-btn--primary" not in pg.get_attribute(".zx-dialog [data-zx-ok]", "class"):
        fail("cluster-dash", "start over: the safe action is the primary button")
    if pg.evaluate("document.activeElement.hasAttribute('data-zx-ok')") is not True:
        fail("cluster-dash", "start over: the focus starts on the safe action")
    if pg.inner_text(".zx-dialog [data-zx-extra]").strip() != "Delete settings only" or "zx-btn--danger-outline" not in pg.get_attribute(".zx-dialog [data-zx-extra]", "class"):
        fail("cluster-dash", "start over: 'Delete settings only' is the quieter red action")
    if pg.get_attribute(".zx-dialog details", "open") is not None or "Show details" not in dlg:
        fail("cluster-dash", "start over: the difference is under 'Show details', closed")
    def in_view(label):
        r = pg.evaluate("""() => { const d = document.querySelector('.zx-dialog').getBoundingClientRect(), w = innerWidth, h = innerHeight;
            const kids = [...document.querySelectorAll('.zx-dialog button, .zx-dialog p, .zx-dialog h2')].map(e => e.getBoundingClientRect());
            return {l: d.left, r: d.right, t: d.top, b: d.bottom, w, h, sx: document.querySelector('.zx-dialog').scrollWidth - document.querySelector('.zx-dialog').clientWidth,
                    kidsOut: kids.some(k => k.left < d.left - 0.5 || k.right > d.right + 0.5)}; }""")
        if r["l"] < 0 or r["r"] > r["w"] or r["t"] < 0 or r["b"] > r["h"] or r["sx"] > 0 or r["kidsOut"]:
            fail("cluster-dash", f"start over ({label}): the dialog must sit fully inside the screen and not clip: {r}")
    for variant, dark, w in (("light", False, 1280), ("dark", True, 1280), ("390", False, 390)):
        theme(dark)
        pg.set_viewport_size({"width": w, "height": 900})
        pg.wait_for_timeout(300)
        in_view(f"{variant} {w}")
        pg.screenshot(path=out(f"cluster-dash-startover-{variant}.png"))
        L["produced"].append(f"cluster-dash-startover-{variant}.png")
        L["want"].append(f"cluster-dash-startover-{variant}.png")
    theme(False)
    pg.set_viewport_size({"width": 390, "height": 900})
    pg.click(".zx-dialog summary")
    pg.wait_for_timeout(200)
    in_view("390 with details")
    pg.screenshot(path=out("cluster-dash-startover-390-details.png"))
    L["produced"].append("cluster-dash-startover-390-details.png")
    L["want"].append("cluster-dash-startover-390-details.png")
    pg.set_viewport_size({"width": 1366, "height": 900})
    in_view("1366")
    pg.keyboard.press("Escape")
    if posts:
        fail("cluster-dash", "start over: Escape must send nothing")
    pg.click("#floatingipPage [data-fp-act=startover]")
    pg.click(".zx-dialog [data-zx-ok]")
    pg.wait_for_selector("#vipOffCard", state="visible", timeout=4000)
    if posts:
        fail("cluster-dash", "start over: 'Turn off on this server first' sends nothing and opens the turn-off card")
    pg.click("#vipOffClose")
    pg.click("#floatingipPage [data-fp-act=startover]")
    pg.click(".zx-dialog [data-zx-extra]")
    toast("settings deleted")
    if not any(p[0] == "reset" and "mode=startover" in p[1] and "confirm=1" in p[1] for p in posts):
        fail("cluster-dash", f"start over: mode=startover and confirm=1 are sent: {posts}")
    pg.wait_for_function("document.getElementById('vipCard').getAttribute('data-vip-state') === 'new'", timeout=6000)
    # a follower cannot do it: the button is hidden, with where to do it
    vip_page(("holding", "standby"), editable=False)
    if visible("#floatingipPage [data-fp-act=startover]") or "Start over on the primary server." not in text("#fpOverview"):
        fail("cluster-dash", "a follower without local edits: no Start over button, and it says where to do it")
    set_vip(("waiting", "waiting"), exists=False)

    # ---- 390px: the three sections keep one column, the switch stays whole ----
    current["page"] = "cluster-dash/phone"
    pg.set_viewport_size({"width": 390, "height": 900})
    open_page("settings")
    sw = pg.evaluate("(() => { const r = document.getElementById('clSwitch').getBoundingClientRect(); return [Math.round(r.left), Math.round(r.right)]; })()")
    if sw[1] - sw[0] < 330:
        fail("cluster-dash", f"390px: the switch is a full-width control: {sw}")
    open_page("dashboard")
    layout("phone/dashboard")
    pg.set_viewport_size({"width": 1280, "height": 900})

    # ================= linking the two servers (autolink) =================
    import time as _time
    current["page"] = "cluster-dash/autolink-follower-settings"
    items = [
        {"id": "proxy", "label": "Proxy rules", "state": "synced", "count": 14, "differ": 0},
        {"id": "redirect", "label": "Redirects", "state": "synced", "count": 0, "differ": 0, "reason": "None on the main server."},
        {"id": "access", "label": "Access rules", "state": "different", "count": 6, "differ": 2, "reason": "Changed on this server. The next sync puts the main server's version back."},
        {"id": "certs", "label": "Certificates", "state": "notsent", "count": 0, "differ": 0, "reason": "The main server keeps its certificates to itself, so this server uses its own."},
        {"id": "settings", "label": "Settings and sign-in users", "state": "notsent", "count": 0, "differ": 0, "reason": "The main server does not share its settings and sign-in users, so this server keeps its own."},
        {"id": "ha", "label": "Floating IP settings", "state": "synced", "count": 1, "differ": 0},
    ]
    st_f = {"role": "follower", "secretSet": True, "secretFingerprint": "ab12cd34", "secretFromFlag": False, "restartRequired": False, "primaryUrl": "https://192.0.2.11:3000", "primaryFingerprint": "",
            "syncInterval": 60, "syncCerts": False, "syncSettings": False, "syncSettingsAvail": True, "keepLocalListener": False, "sharedSsoSessions": False, "sharedSsoActive": False,
            "sharedSsoRestart": False, "healthDisabled": False, "healthAllow": [], "healthPath": "/.dunree/health", "allowLocalEdits": False, "nodeId": "n1", "version": "1.0.0-beta.4",
            "readOnly": True, "legacyMode": True, "fleet": {}, "follower": {"appliedVersion": 5, "appliedAt": NOW - 120, "lastAttemptAt": NOW - 60, "lastSuccessAt": NOW - 60, "lastError": "", "lastResult": "unchanged", "settingsSynced": False},
            "items": items, "linkedByScript": True, "backup": {"exists": True, "at": NOW - 3600}}
    st_s = dict(st_f, role="standalone", primaryUrl="", readOnly=False, legacyMode=False, items=None, linkedByScript=False, follower=None, secretSet=False)
    cur_status = {"v": st_f}
    link_posts, probe_reply = [], {"ok": True, "kind": "primary", "text": "This is a main server."}
    pg.route("**/api/cluster/status", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(cur_status["v"])))
    pg.route("**/api/cluster/config", lambda r: (link_posts.append(("config", r.request.post_data or "")), r.fulfill(status=200, content_type="application/json", body='"ok"'))[1])
    pg.route("**/api/cluster/autolink/probe", lambda r: (link_posts.append(("probe", r.request.post_data or "")), r.fulfill(status=200, content_type="application/json", body=json.dumps(probe_reply)))[1])
    pg.route("**/api/cluster/autolink/leave", lambda r: (link_posts.append(("leave", r.request.post_data or "")), r.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True, "message": "This server runs on its own again."})))[1])
    pg.route("**/api/cluster/autolink/restore", lambda r: (link_posts.append(("restore", r.request.post_data or "")), r.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True})))[1])
    set_vip(("standby", "holding"), exists=False, marker_only=True)
    open_page("settings")
    pg.wait_for_selector("#clFollowerCard", state="visible", timeout=6000)
    ft = text("#clFollowerCard")
    for want_text in ("Nothing to set up on this server", "https://192.0.2.11:3000", "every 60 seconds", "By the floating IP script", "Its proxy rules, redirects and access rules are the main server's"):
        if want_text not in ft:
            fail("cluster-dash", f"follower settings: missing {want_text!r}: {ft!r}")
    if visible("#clRoleCard") or visible("#clSecretCard") or visible("#clSavedCard"):
        fail("cluster-dash", "follower settings: the role card and the secret card are behind Show setup options, and nothing is to restore while linked")
    if "From the main server" in text("#clFollowerFacts dt:has-text('Certificates') + dd"):
        fail("cluster-dash", "follower settings: the certificates are not shared, the page must not say they are")
    if "Could not check just now" in text("#clFacts"):
        fail("cluster-dash", f"the status card of a linked backup must not say that it cannot tell: {text('#clFacts')!r}")
    if visible("#clReadOnly"):
        fail("cluster-dash", "a server linked by the scripts has its plain card, not the technical read-only note")
    layout("autolink/follower-settings")
    shots("autolink-follower-settings", (("light", False, 1280), ("dark", True, 1280), ("390", False, 390)))
    pg.click("#clFollowerAdv")
    if not visible("#clRoleCard") or pg.get_attribute("#clFollowerAdv", "aria-expanded") != "true" or text("#clFollowerAdv") != "Hide setup options":
        fail("cluster-dash", "Show setup options must show the role card and say Hide setup options")
    pg.fill("#clPrimaryUrl", "https://192.0.2.11:8010")
    pg.dispatch_event("#clPrimaryUrl", "input")
    if not visible("#clPrimaryUrlWarn") or "Fleet port" not in text("#clPrimaryUrlWarn"):
        fail("cluster-dash", "an address with port 8010 must warn while typing")
    pg.fill("#clPrimaryUrl", "https://192.0.2.11:3000")
    pg.dispatch_event("#clPrimaryUrl", "input")
    if visible("#clPrimaryUrlWarn"):
        fail("cluster-dash", "the warning must go away with the right port")
    pg.fill("#clPrimaryUrl", "https://192.0.2.11:8010")
    probe_reply.update(ok=False, kind="fleet-port", text="This address uses the Fleet port, which only Fleet nodes use. A follower needs the address of the main server's Dunree page: the one you open in your browser, usually port 8000.", fix="Use the port of the main server's Dunree page instead.")
    pg.click("#clSaveBtn")
    toast("Fleet port")
    if not any(k == "probe" and "8010" in v for k, v in link_posts):
        fail("cluster-dash", f"saving a follower must ask the address: {link_posts}")
    if not visible("#clPrimaryUrlWarn") or "Fleet port" not in text("#clPrimaryUrlWarn"):
        fail("cluster-dash", "the answer of the check stays on the page, next to the address")
    probe_reply.update(ok=True, kind="primary", text="This is a main server.")
    pg.fill("#clPrimaryUrl", "https://192.0.2.11:3000")
    pg.click("#clSaveBtn")
    toast("main server answered")

    # turn off the link: a plain question, then the call
    open_page("settings")
    pg.wait_for_selector("#clFollowerCard", state="visible", timeout=6000)
    pg.click("#clFollowerOff")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    if "Turn off the link?" not in pg.inner_text(".zx-dialog") or "Your old settings from before the link stay saved" not in pg.inner_text(".zx-dialog"):
        fail("cluster-dash", f"turn off the link: the question must say the old settings stay saved: {pg.inner_text('.zx-dialog')!r}")
    pg.click(".zx-dialog [data-zx-cancel]")
    if any(k == "leave" for k, v in link_posts):
        fail("cluster-dash", "Cancel must send nothing")
    pg.click("#clFollowerOff")
    pg.click(".zx-dialog [data-zx-ok]")
    toast("runs on its own again")
    if not any(k == "leave" for k, v in link_posts):
        fail("cluster-dash", "turn off the link must call the server")

    # a server that is on its own again keeps the saved copy and offers to put it back
    cur_status["v"] = st_s
    open_page("settings")
    pg.wait_for_selector("#clSavedCard", state="visible", timeout=6000)
    if visible("#clFollowerCard") or not visible("#clRoleCard") or "Put my old settings back" not in text("#clSavedCard"):
        fail("cluster-dash", "standalone with a saved copy: the saved-settings card, the normal role card, no follower card")
    layout("autolink/saved")
    pg.click("#clSavedRestore")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    if "replaced by the ones it had before" not in pg.inner_text(".zx-dialog"):
        fail("cluster-dash", "the restore question must say what is replaced")
    pg.click(".zx-dialog [data-zx-ok]")
    toast("old settings are back")
    if not any(k == "restore" for k, v in link_posts):
        fail("cluster-dash", "restore must call the server")

    # ---- the follower's Dashboard: what is shared, what is not ----
    current["page"] = "cluster-dash/autolink-follower-dashboard"
    cur_status["v"] = st_f
    lk = {"primary": "192.0.2.11", "byScript": True, "interval": 60, "lastSync": NOW - 30, "items": items, "differ": 1, "hasBackup": True, "certsShared": False}
    elsewhere_ok = {"state": "elsewhere", "vip": "192.0.2.50", "holders": 0, "nodesInstalled": 0, "nodesTotal": 0, "enabled": False, "known": True, "fallbackLevel": "ok",
                    "fallback": "keepalived runs here and stands ready to take over 192.0.2.50. It follows the main server."}
    cur["dash"] = dash("ok", "Shared settings are up to date.", role="follower",
                       nodes=[mk_node("proxy2", "follower", self=True, lastSeen=NOW, address="192.0.2.12"), mk_node("Primary", "primary", address="192.0.2.11", ago=30)],
                       sync={"mode": "follower", "lastResult": "unchanged", "lastAt": NOW - 30, "interval": 60, "appliedVersion": 5, "followersUpToDate": 0, "followersTotal": 0, "items": items}, vip=elsewhere_ok)
    cur["dash"]["self"] = {"name": "proxy2"}
    cur["dash"]["link"] = lk
    open_page("dashboard")
    pg.wait_for_selector("#cdShared", timeout=6000)
    sh = text("#cdShared")
    for want_text in ("What is copied to the backup", "The backup follows", "Sites", "Access rules", "2 items differ from the main server.",
                      "put back to match the main server at the next copy", "Not shared", "In sync", "The main server keeps its certificates to itself", "Each server keeps its own listening ports"):
        if want_text.lower() not in sh.lower():   # the tile heading is upper case by style
            fail("cluster-dash", f"follower dashboard: the list of what is copied lacks {want_text!r}: {sh!r}")
    badge = lambda g: text(f"#cdShared .cd-item[data-group='{g}'] .pill")
    if (badge("proxy"), badge("access"), badge("certs")) != ("In sync", "Changed here", "Not shared"):
        fail("cluster-dash", f"follower dashboard: the badges: {badge('proxy')} {badge('access')} {badge('certs')}")
    if "Last copy" not in text("#cdSync") or "30 s" not in text("#cdSync"):
        fail("cluster-dash", f"follower dashboard: the last copy is shown: {text('#cdSync')!r}")
    if "Could not check just now" in text("#clDash"):
        fail("cluster-dash", "the backup server must not say Cannot tell yet when keepalived runs and the link works")
    if "stands ready to take over" not in text("#cdVip") or pg.get_attribute("#cdVerdict", "data-level") != "ok":
        fail("cluster-dash", f"the floating IP tile of the linked backup says what it knows: {text('#cdVip')!r}")
    layout("autolink/follower-dashboard")
    shots("autolink-follower-dashboard", (("light", False, 1280), ("dark", True, 1280), ("390", False, 390)))
    # a stopped keepalived: attention with the reason, still not 'cannot tell'
    cur["dash"]["vip"].update(fallbackLevel="attention", fallback="keepalived is stopped on this server, so it cannot take over 192.0.2.50 if the other server fails.")
    cur["dash"]["verdict"].update(level="attention", title="Working, but one thing needs you", reason="keepalived is stopped on this server, so it cannot take over 192.0.2.50 if the other server fails.", fixAction="open_vip", fixLabel="Open Floating IP")
    dash_refresh()
    if "keepalived is stopped" not in text("#cdVip") or "Needs a look" not in text("#cdVip"):
        fail("cluster-dash", f"stopped keepalived: {text('#cdVip')!r}")
    # no fallback at all (an older answer): the old wording stays
    cur["dash"]["vip"].pop("fallbackLevel"); cur["dash"]["vip"].pop("fallback")
    dash_refresh()
    if "could not read this server's floating IP just now" not in text("#cdVip"):
        fail("cluster-dash", "without a fallback the tile keeps its old words")

    # ---- the scripts: the link, its warning, and the overwrite question ----
    current["page"] = "cluster-dash/autolink-scripts"
    me["i"] = 0
    exp = int(_time.time()) + 900
    ctl["link"] = {0: {"mode": "primary"}, 1: {"mode": "none", "reason": "Paste the main server's script on the main server first. It becomes the main server, then come back and copy this script."}}
    ctl["urls"] = []
    vip_page(("waiting", "waiting"))
    pg.evaluate("document.querySelectorAll('#vipNodes [data-act=later], #vipNodes [data-vip-act^=later]').forEach(e => e.click())")
    pg.wait_for_selector("#vipNodes .vipNode[data-i='0'] [data-vip-act^=copy]", timeout=6000)
    if "also makes proxy1 the main server" not in text("#vipNodes .vipNode[data-i='0']"):
        fail("cluster-dash", f"the main script says it makes the server the main server: {text('#vipNodes .vipNode[data-i=0]')!r}")
    if not any("link=1" in u for u in ctl["urls"]):
        fail("cluster-dash", f"the page asks for the linked script: {ctl['urls']}")
    ctl["link"] = {0: {"mode": "primary"}, 1: {"mode": "follower", "expiresAt": exp, "mainUrl": "https://192.0.2.11:3000"}}
    set_vip(("standby", "waiting"))
    open_page("floating-ip")
    vip_poll()
    pg.wait_for_selector("#vipNodes .vipNode[data-i='1'] [data-vip-link=follower]", timeout=8000)
    wt = text("#vipNodes .vipNode[data-i='1'] [data-vip-link=follower]")
    for want_text in ("proxy2 will use the main server's settings", "replaced by the main server's", "A copy of what it has now is saved first", "works once, only from this server"):
        if want_text not in wt:
            fail("cluster-dash", f"the backup script's warning lacks {want_text!r}: {wt!r}")
    layout("autolink/scripts")
    shots("autolink-scripts", (("light", False, 1280), ("dark", True, 1280), ("390", False, 390)), sel="#vipNodes")
    pg.click("#vipNodes .vipNode[data-i='1'] [data-vip-act^=copy]")
    pg.wait_for_selector(".zx-dialog", timeout=3000)
    dt = pg.inner_text(".zx-dialog")
    if "Use the main server's settings?" not in dt or "replace its own" not in dt or "A copy of what it has now is saved first" not in dt:
        fail("cluster-dash", f"the overwrite question: {dt!r}")
    pg.click(".zx-dialog [data-zx-cancel]")
    if visible("#vipNodes .vipNode[data-i='1'] [data-vip-copied]"):
        fail("cluster-dash", "Cancel must not copy the script")
    pg.click("#vipNodes .vipNode[data-i='1'] [data-vip-act^=copy]")
    pg.click(".zx-dialog [data-zx-ok]")
    pg.wait_for_selector("#vipNodes .vipNode[data-i='1'] [data-vip-copied]:not([hidden])", timeout=4000)
    for pat in ("**/api/cluster/status", "**/api/cluster/config", "**/api/cluster/autolink/probe", "**/api/cluster/autolink/leave", "**/api/cluster/autolink/restore"):
        pg.unroute(pat)
    ctl.pop("link", None)
    set_vip(("waiting", "waiting"), exists=False)
    produced = L["produced"]
