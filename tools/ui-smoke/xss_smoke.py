"""Stored XSS check: no server or visitor controlled string may become markup or script in the admin UI.

Every page is opened while the answers of /api/ are rewritten: each string gets an HTML payload appended (free-form map keys too:
host names, user agents, paths). Lists that are empty on a test instance are answered with fixtures. A sink shows up as an element
with data-xk (markup was built from the string, its value names the API field) or as window.__xss (a script ran). Only GET
requests reach the server; everything else is answered here, so the sweep changes nothing and can run against any throw-away
instance. Loaded by smoke.py (--xss-only, and part of the full run)."""
import json
import re
import urllib.parse

ENUM = re.compile(r"^(ok|warn|error|danger|info|block|off|on|log|true|false|none|default|allow|deny|detection_only|inherit|custom|profile|host|root|"
                  r"subd|vdir|success|fail|tcp|udp|[0-9.:/-]+|[a-z]{2}|[0-9a-f-]{36})$", re.I)
KEYED = ("unique_ips", "top_user_agents", "top_paths", "hit_per_site", "hosts", "paths")
QUOTE = "');window.__xss=1;('"  # breaks out of a string in an inline handler such as onclick="remove('...')"


def payload(key):
    return "\"'><img src=x data-xk=\"%s\" onerror=\"window.__xss=1\">" % key.replace('"', "")


def mutate(v, key, path, keep_enums):
    if isinstance(v, str):
        if len(v) > 3000 or (keep_enums and ENUM.match(v)):
            return v
        return v + payload(path + "|" + key)
    if isinstance(v, list):
        return [mutate(x, key, path, keep_enums) for x in v]
    if isinstance(v, dict):
        return {(k + payload(path + "|" + key + ":key") if (key in KEYED or re.search(r"[./ :*]", k)) else k): mutate(x, k, path, keep_enums)
                for k, x in v.items()}
    return v


PLUGIN = {"IconPath": "/favicon.png", "PluginIntroSpect": {
    "id": "demo", "name": "Demo", "author": "a", "author_contact": "a@example.lan", "description": "d", "url": "https://example.lan", "type": 1,
    "version_major": 1, "version_minor": 0, "version_patch": 0, "subscriptions_events": ["e"],
    "permitted_api_endpoints": [{"method": "GET", "endpoint": "/x", "reason": "r"}]}, "DownloadURLs": {"linux_amd64": "https://example.lan/x"}}


def net(name, ip, ports=()):
    return {"Id": name, "Names": ["/" + name], "State": "running", "Ports": list(ports),
            "NetworkSettings": {"Networks": {name: {"IPAddress": ip}}}, "HostConfig": {"NetworkMode": name}}


FIXTURES = {
    "/api/docker/available": True,
    "/api/docker/containers": {"networks": [], "containers": [
        net("bridge", "192.0.2.2", [{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}]), net("host", "h.lan"),
        net("other", "q.lan", [{"IP": "q.lan", "PrivatePort": 1}])]},
    "/api/plugins/store/list": [PLUGIN],
    "/api/fs/list": [{"filename": "a.txt", "filepath": "/a.txt", "isDir": False, "size": 3}, {"filename": "dir", "filepath": "/dir", "isDir": True, "size": 0}],
    "/api/mdns/list": [{"HostName": "host.local", "Port": 80, "IPv4": ["192.0.2.1"], "MacAddr": ["aa:bb"], "Model": "m", "Vendor": "v"}],
    "/api/scan/ip": [{"IP": "192.0.2.1", "Ping": 1, "Hostname": "h.lan", "HttpPortDetected": True}],
    "/api/log/summary": {"total_requests": 1, "total_errors": 0, "total_valid": 1, "unique_ips": {"192.0.2.9": 1}, "top_user_agents": {"agent one": 1},
                         "top_paths": {"/p": 1}, "hit_per_site": {"app.example.lan": [1]}, "request_methods": {"GET": 1}},
    "/api/log/errors": [["2026/01/01", "GET", "/p", "500"]],
    "/api/trustedproxy/list": [{"IP": "192.0.2.10", "Desc": "lab proxy"}],
}


def lists(query):
    kind = urllib.parse.parse_qs(query).get("type", ["ip"])[0]
    return ["de"] if kind == "country" else [{"IP": "192.0.2.20", "Comment": "lab host"}]


SNIPPETS = ["accessRuleEditor", "acme", "acmeprofiles", "aliasEditor", "basicAuthEditor", "captchaExceptionEditor", "certtools", "customHeaders",
            "dockerContainersList", "hostAccessEditor", "logsearch", "logview", "notifications", "pluginstore", "ssoExceptionEditor",
            "tagEditor", "upstreams", "zorxAuthExceptionEditor", "zorxauthCustomization", "zorxauthUserEditor"]
TOOLS = ["fs", "ipscan", "mdns"]


def run(browser, url, fail):
    state = {"mutate": True, "keep": False, "fixtures": dict(FIXTURES)}

    def route(rt):
        req, u = rt.request, urllib.parse.urlsplit(rt.request.url)
        path = u.path
        try:
            if req.method not in ("GET", "HEAD"):
                return rt.fulfill(status=200, content_type="application/json", body='"OK"')
            if path in state["fixtures"]:
                data = state["fixtures"][path]
            elif path in ("/api/blacklist/list", "/api/whitelist/list"):
                data = lists(u.query)
            else:
                real = rt.fetch()
                try:
                    data = real.json()
                except Exception:
                    return rt.fulfill(response=real)
            if state["mutate"]:
                data = mutate(data, "", path, state["keep"])
            rt.fulfill(status=200, content_type="application/json", body=json.dumps(data))
        except Exception:
            try:
                rt.abort()
            except Exception:
                pass  # the page navigated away while the answer was on its way

    ctx = browser.new_context(viewport={"width": 1500, "height": 1000}, service_workers="block")
    ctx.route(re.compile(r".*/api/.*"), route)
    pg = ctx.new_page()
    pg.on("dialog", lambda d: d.dismiss())
    reported = set()

    def check(where):
        for frame in pg.frames:
            try:
                hits, ran = frame.evaluate("() => [Array.from(document.querySelectorAll('[data-xk]')).map(e => e.dataset.xk), !!window.__xss]")
            except Exception:
                continue  # frame gone
            for key in (hits or (["(script ran)"] if ran else [])):
                if key not in reported:
                    reported.add(key)
                    fail("xss", "%s: a value became markup or script: %s" % (where, key))

    def click_all(selector, where):
        items = pg.locator(selector + ":visible")
        for i in range(min(items.count(), 8)):
            try:
                items.nth(i).click(timeout=600)
                pg.wait_for_timeout(200)
                check(where)
            except Exception:
                pass  # covered by a dialog the click before it opened

    pg.goto(url + "/")
    pg.wait_for_selector("#mainmenu .item", state="attached")
    tabs = pg.eval_on_selector_all(".functiontab", "els => els.map(e => e.id)")
    if len(tabs) < 40:
        fail("xss", "expected every page of the admin UI, found %d" % len(tabs))
    for keep in (False, True):  # all strings first, then enum-like ones untouched so that the branches they select are drawn too
        state["keep"] = keep
        pg.goto(url + "/")  # one load per pass: every page stays in the DOM once it was opened
        pg.wait_for_function("typeof openTabById === 'function'")
        pg.wait_for_timeout(600)
        for tab in tabs:
            pg.evaluate("t => openTabById(t)", tab)
            pg.wait_for_timeout(900)
            check(tab)
            click_all("#%s .item[data-tab], #%s [role=tab], #%s [data-zx-view-btn]" % (tab, tab, tab), tab)
        pg.wait_for_timeout(1000)  # late answers
        check("end of the sweep")
    state["keep"] = False
    target = "#" + urllib.parse.quote(json.dumps({"ept": "host", "ep": "app.example.lan"}))
    for folder, name in [("snippet", n) for n in SNIPPETS] + [("tools", n) for n in TOOLS]:
        pg.goto("%s/%s/%s.html?ep=app.example.lan%s" % (url, folder, name, target))
        pg.wait_for_timeout(1500)
        check(name)
        if name == "logview":
            pg.evaluate("loadLogSummary('x')")
            pg.wait_for_timeout(1200)
            if not pg.locator("#analyzer td").count():
                fail("xss", "the log analyzer drew no table, its check did not run")
            check("log analyzer")
        click_all(".item[data-tab], [role=tab]", name)

    # ---- WAF > Policy: the warning about rules without a CAPTCHA provider names their hosts ----
    state["mutate"] = False
    state["fixtures"]["/api/waf/coverage"] = [{"Endpoint": "host.example.lan" + payload("waf-band-host"), "Mode": "block", "Source": "inherit",
                                               "ChallengeReady": False}]
    pg.goto(url + "/")
    pg.wait_for_function("typeof openTabById === 'function'")
    pg.evaluate("openTabById('waf')")
    pg.wait_for_selector("#wafpChallenge", state="attached")
    pg.wait_for_timeout(1500)
    pg.evaluate("() => { $('#wafpThreshold').val(5); $('#wafpChallenge').val(3).trigger('input'); }")
    pg.wait_for_timeout(300)
    check("WAF policy band")
    band = pg.evaluate("document.getElementById('wafpBandWarn').textContent")
    if "host.example.lan\"'><img" not in band:
        fail("xss", "the WAF policy warning does not show the hostile host name as plain text: %r" % band[:200])
    del state["fixtures"]["/api/waf/coverage"]

    # ---- inline handlers: an entry with a quote must stay one argument ----
    state["fixtures"]["/api/blacklist/list"] = [QUOTE]
    state["fixtures"]["/api/whitelist/list"] = [{"IP": QUOTE, "Comment": QUOTE}]
    pg.goto(url + "/")
    pg.wait_for_function("typeof openTabById === 'function'")
    pg.evaluate("openTabById('access')")
    pg.wait_for_selector("#blacklistIpTable .accessRm", state="attached")
    pg.wait_for_selector("#whitelistIpTable .accessRm", state="attached")
    pg.evaluate("document.querySelectorAll('#blacklistIpTable .accessRm, #whitelistIpTable .accessRm').forEach(b => b.click())")
    pg.wait_for_timeout(600)
    check("Access Rules remove buttons")

    # a rule id from a restored or hand-edited config is pasted next to the buttons of its row: it must stay one argument there too
    state["fixtures"]["/api/streamprox/config/list"] = [{"UUID": QUOTE, "Name": "quoted id", "ListeningAddress": ":1", "ProxyTargetAddr": "192.0.2.1:1",
                                                         "UseTCP": True, "UseUDP": False, "Running": False, "Timeout": 10}]
    pg.goto(url + "/")
    pg.wait_for_function("typeof openTabById === 'function'")
    pg.evaluate("openTabById('streamproxy')")
    row = "#proxyTable .streamproxConfig .zx-actions button"
    pg.wait_for_selector(row, state="attached")
    if pg.evaluate("s => { const b = document.querySelectorAll(s); b.forEach(x => x.click()); return b.length; }", row) < 4:
        fail("xss", "the stream rule row drew too few buttons, its check did not run")
    pg.wait_for_timeout(600)
    check("stream rule buttons")
    ctx.close()
