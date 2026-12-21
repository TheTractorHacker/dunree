"""Smoke scenario of the HTTP Proxy list export (src/web/script/proxyexport.js): the toolbar menu, the bulk bar button and the dialog.
exec()'d by smoke.py (namespace: fail, current, settle, check_horizontal, args, os); run alone with --export-only.

The list is served from fixtures (the /api/proxy/list answer is replaced for the scenario), so the numbers are exact and the data
holds what a real list can: disabled and enabled rules, aliases (also one alias twice, in another letter case), a wildcard host,
host names that start with = + - @ (formula injection), a tag with a comma, and secrets (basic auth hash, header value, captcha secret,
a password inside an upstream address) that must never reach a file.

Checks: counts on every menu item and in the dialog, a choice without hosts cannot be picked, every scope x format downloaded
and compared with the expected content (file name with the date, host names deduped and sorted, aliases on and off, formula
cells with an apostrophe, quoting), full details without any secret, Copy to the clipboard, keyboard (menu, segmented controls, Tab trap,
Esc, focus back), ARIA, no nested scroll bar, no sideways scroll at 390 px, light and dark screenshots."""

import csv as _ex_csv
import datetime as _ex_dt
import io as _ex_io
import json as _ex_json
import re as _ex_re
import tempfile as _ex_tmp

EX_SECRETS = ["SECRETHASH-1", "HEADERSECRET-2", "CAPTCHASECRET-3", "UPSTREAMPASS-4", "TOKENSECRET-5", "APIKEYSECRET-6"]


def _ex_rule(host, disabled=False, aliases=(), tags=(), ups="10.0.0.7:8080", **extra):
    r = {"ProxyType": 1, "RootOrMatchingDomain": host, "MatchingDomainAlias": list(aliases),
         "ActiveOrigins": [{"OriginIpOrDomain": ups, "RequireTLS": False, "Weight": 1}] if ups else [],
         "InactiveOrigins": [], "Disabled": disabled, "Tags": list(tags), "VirtualDirectories": [], "ListeningPorts": [],
         "AccessFilterUUID": "default", "AuthenticationProvider": {"AuthMethod": 0}}
    r.update(extra)
    return r


EX_FIXTURE = [
    _ex_rule("app.example.com", aliases=["www.app.example.com", "=alias-formula.example.com"], tags=["web", "a,b"],
             ups="user:UPSTREAMPASS-4@10.0.0.5:8080", RequireCaptcha=True, RequireRateLimit=True, RateLimit=50,
             AuthenticationProvider={"AuthMethod": 1, "BasicAuthCredentials": [{"Username": "admin", "PasswordHash": "SECRETHASH-1"}]},
             CaptchaConfig={"Provider": 1, "SiteKey": "pub", "SecretKey": "CAPTCHASECRET-3"},
             HeaderRewriteRules={"UserDefinedHeaders": [{"Key": "Authorization", "Value": "Bearer HEADERSECRET-2", "IsRemove": False}]},
             WAFSource="block", Token="TOKENSECRET-5", ApiKey="APIKEYSECRET-6",
             VirtualDirectories=[{"MatchingPath": "/api", "Domain": "10.0.0.9:9000", "Disabled": False}], ListeningPorts=[":8443"]),
    _ex_rule("old.example.com", disabled=True, aliases=["old-alias.example.com", "WWW.app.example.com"]),
    _ex_rule("*.wild.example.com"),
    _ex_rule("=cmd.formula.example.com"),
    _ex_rule("+plus.example.com", disabled=True),
    _ex_rule("@at.example.com"),
    _ex_rule("-dash.example.com", disabled=True),
]

EX_ALL = ["*.wild.example.com", "+plus.example.com", "-dash.example.com", "=alias-formula.example.com", "=cmd.formula.example.com",
          "@at.example.com", "app.example.com", "old-alias.example.com", "old.example.com", "www.app.example.com"]
EX_EXPECT = {
    "all": EX_ALL,
    "enabled": ["*.wild.example.com", "=alias-formula.example.com", "=cmd.formula.example.com", "@at.example.com", "app.example.com", "www.app.example.com"],
    "disabled": ["+plus.example.com", "-dash.example.com", "old-alias.example.com", "old.example.com", "www.app.example.com"],
    "filter": ["old-alias.example.com", "old.example.com", "www.app.example.com"],
    "selected": ["*.wild.example.com", "=alias-formula.example.com", "app.example.com", "www.app.example.com"],
}
EX_RULES = {"all": 7, "enabled": 4, "disabled": 3, "filter": 1, "selected": 2}
EX_SLUG = {"all": "all", "enabled": "enabled", "disabled": "disabled", "filter": "filtered", "selected": "selected"}
EX_LABEL = {"all": "All hosts", "enabled": "Enabled hosts only", "disabled": "Disabled hosts only",
            "filter": "Hosts in the current filter or search", "selected": "Selected hosts"}


def export_ui(pg, ctx):
    today = _ex_dt.date.today().isoformat()

    def js(expr, arg=None):
        return pg.evaluate(expr, arg) if arg is not None else pg.evaluate(expr)

    def shot(name):
        pg.wait_for_timeout(450)   # the panel slides in, a picture taken earlier shows it half transparent
        pg.screenshot(path=os.path.join(args.out, name), full_page=False)

    def theme(dark):
        if js("document.body.classList.contains('darkTheme')") != dark:
            js("toggleTheme()")
            pg.wait_for_timeout(300)

    def ok(cond, msg):
        if not cond:
            fail("export", msg)
        return cond

    # ---------------------------------------------------------------- the list comes from fixtures
    current["page"] = "export"
    try:
        ctx.grant_permissions(["clipboard-read", "clipboard-write"])
    except Exception:
        pass
    pg.set_viewport_size({"width": 1366, "height": 900})
    theme(False)
    body = _ex_json.dumps(EX_FIXTURE)
    pg.route("**/api/proxy/list**", lambda route: route.fulfill(status=200, content_type="application/json", body=body))
    js("openTabById('httprp')")
    settle(pg, 500)
    js("new Promise(res => listProxyEndpoints(false).then(res, res))")
    pg.wait_for_selector("#httpProxyList tr.ptRow", timeout=8000)
    ok(js("ProxyTable.state.list.length") == len(EX_FIXTURE), "the fixture list is not what the table shows")
    pg.set_viewport_size({"width": 1366, "height": 900})

    def menu_items():
        return js("""Array.from(document.querySelectorAll('.zxs-menu .zxs-menu__item')).map(b => ({
            text: b.textContent.replace(/\\s+/g, ' ').trim(), disabled: b.disabled, label: (b.querySelector('.zxs-menu__label') || b).childNodes[0].textContent.trim(),
            count: (b.querySelector('.zxs-menu__count') || {}).textContent }))""")

    def counts_ok(items, want):
        for k, lab in EX_LABEL.items():
            it = [i for i in items if i["label"] == lab]
            if not ok(len(it) == 1, f"menu item '{lab}' missing: {items}"):
                continue
            ok(it[0]["count"] == str(want[k]), f"'{lab}' shows {it[0]['count']}, expected {want[k]}")
            ok(it[0]["disabled"] == (k in ("filter", "selected") and want[k] == 0), f"'{lab}' disabled={it[0]['disabled']} with {want[k]} hosts")

    # ---------------------------------------------------------------- toolbar menu: counts, disabled choices, keyboard
    current["page"] = "export-menu"
    ok(js("document.getElementById('ptExport').getAttribute('aria-haspopup')") == "menu", "Export button has no aria-haspopup")
    pg.focus("#ptExport")
    pg.wait_for_timeout(400)   # the scroll that focusing causes must be over: a scroll closes an open menu
    pg.keyboard.press("Enter")
    pg.wait_for_selector(".zxs-menu .zxs-menu__item")   # the items are added a moment after the menu opens
    ok(js("document.getElementById('ptExport').getAttribute('aria-expanded')") == "true", "Export button does not say it is expanded")
    counts_ok(menu_items(), {"all": 7, "enabled": 4, "disabled": 3, "filter": 0, "selected": 0})
    ok(js("document.querySelector('.zxs-menu').getAttribute('role')") == "menu", "menu has no role")
    ok(js("document.activeElement.textContent.includes('All hosts')"), "the first item does not get the focus")
    pg.keyboard.press("ArrowDown")
    pg.keyboard.press("ArrowDown")
    ok(js("document.activeElement.textContent.includes('Disabled hosts only')"), "arrow keys do not move through the items")
    pg.keyboard.press("ArrowDown")
    ok(js("document.activeElement.textContent.includes('All hosts')"), "arrow keys must skip the choices that cannot be picked")
    shot("export-menu.png")
    pg.keyboard.press("Escape")
    ok(js("document.activeElement.id") == "ptExport", "Esc does not give the focus back to Export")
    ok(js("!document.querySelector('.zxs-menu')"), "Esc does not close the menu")

    # ---------------------------------------------------------------- the dialog, from the menu; each scope x format downloaded
    def open_dialog(scope):
        """open through the toolbar menu (a mouse path; the selected hosts through the selection bar, which replaces the toolbar) and wait for the dialog"""
        if scope == "selected":
            pg.click("#bulkBar [data-act=export]")
            pg.wait_for_selector("#exScope")
            return
        pg.click("#ptExport")
        pg.wait_for_selector(".zxs-menu .zxs-menu__item")   # the items are added a moment after the menu opens
        pg.click(f".zxs-menu__item[data-act='export-{scope}']")
        pg.wait_for_selector(".zx-drawer")
        pg.wait_for_selector("#exScope")

    def choose(fmt=None, include=None, aliases=None):
        if include:
            pg.click(f"#exInclude [data-value={include}]")
        if fmt:
            pg.click(f"#exFormat [data-value={fmt}]")
        if aliases is not None and js("document.getElementById('exAliases').checked") != aliases:
            pg.click("#exAliases")

    def download():
        with pg.expect_download() as d:
            pg.click("#exDownload")
        dl = d.value
        path = os.path.join(_ex_tmp.mkdtemp(prefix="exsmoke-"), dl.suggested_filename)
        dl.save_as(path)
        with open(path, "rb") as f:
            data = f.read()
        os.remove(path)
        os.rmdir(os.path.dirname(path))
        return dl.suggested_filename, data.decode("utf-8")

    def close_dialog():
        pg.click(".zx-drawer__close")
        pg.wait_for_selector(".zx-drawer", state="detached")

    def prepare(scope):
        js("ProxyTable.clearSelection()")
        pg.fill("#searchInput", "")
        if scope == "filter":
            pg.fill("#searchInput", "old")
            pg.wait_for_timeout(400)
        elif scope == "selected":
            pg.fill("#searchInput", "")
            pg.wait_for_timeout(300)
            for h in ("app.example.com", "*.wild.example.com"):
                pg.check(f".bulkSel[data-ep='{h}']")

    def cleanup():
        js("ProxyTable.clearSelection()")
        pg.fill("#searchInput", "")
        pg.wait_for_timeout(300)

    def parse_csv(text):
        return list(_ex_csv.reader(_ex_io.StringIO(text, newline="")))

    def unprefix(c):
        return c[1:] if c[:1] == "'" else c

    for scope in ("all", "enabled", "disabled", "filter", "selected"):
        current["page"] = f"export-{scope}"
        prepare(scope)
        open_dialog(scope)
        ok(js("document.getElementById('exScope').value") == scope, f"{scope}: the dialog opened with another choice")
        want = EX_EXPECT[scope]
        txt = js("document.getElementById('exSummary').textContent")
        ok(f"{len(want)} host names" in txt and f"{EX_RULES[scope]} host" in txt, f"{scope}: summary says '{txt}', expected {len(want)} host names from {EX_RULES[scope]} hosts")
        # the option text carries the count of hosts
        otext = js("document.querySelector('#exScope option[value=%s]').textContent" % scope)
        ok(otext.endswith(f"({EX_RULES[scope]})"), f"{scope}: select option '{otext}' lacks the count {EX_RULES[scope]}")
        slug = EX_SLUG[scope]
        # plain text
        choose(fmt="text", include="hostnames", aliases=True)
        name, data = download()
        ok(name == f"dunree-proxy-hosts-{slug}-{today}.txt", f"{scope}: file name {name}")
        ok(data.split("\n")[:-1] == want and data.endswith("\n"), f"{scope}: text list is {data.splitlines()}, expected {want}")
        ok(len(set(data.splitlines())) == len(data.splitlines()), f"{scope}: text list holds duplicates")
        # CSV
        choose(fmt="csv")
        name, data = download()
        ok(name == f"dunree-proxy-hosts-{slug}-{today}.csv", f"{scope}: file name {name}")
        rows = parse_csv(data)
        ok(rows[0] == ["hostname", "kind", "main_hostname", "status"], f"{scope}: csv header {rows[0]}")
        ok([unprefix(r[0]) for r in rows[1:]] == want, f"{scope}: csv host names {[r[0] for r in rows[1:]]}")
        for r in rows:
            for c in r:
                ok(not _ex_re.match(r"^[=+\-@\t\r]", c), f"{scope}: csv cell '{c}' can run as a formula")
        for r in rows[1:]:
            ok(_ex_re.match(r"^'?[=+\-@]", r[0]) is None or r[0].startswith("'"), f"{scope}: formula cell without apostrophe {r[0]}")
        if scope == "all":
            ok("'=cmd.formula.example.com,main,'=cmd.formula.example.com,enabled" in data, "all: formula host not prefixed in the raw csv")
            ok("www.app.example.com,alias,app.example.com,enabled" in data, "all: the alias that two rules have must belong to the enabled one")
            ok("old.example.com,main,old.example.com,disabled" in data, "all: disabled state missing in csv")
        # JSON
        choose(fmt="json")
        name, data = download()
        ok(name == f"dunree-proxy-hosts-{slug}-{today}.json", f"{scope}: file name {name}")
        doc = _ex_json.loads(data)
        ok([h["hostname"] for h in doc["hosts"]] == want and doc["count"] == len(want), f"{scope}: json hosts {[h['hostname'] for h in doc['hosts']]}")
        ok(doc["scope"] == scope, f"{scope}: json scope {doc.get('scope')}")
        # preview shows the first lines of the chosen format, with a note when there is more
        prev = js("document.getElementById('exPreview').textContent")
        ok(prev.startswith("{"), f"{scope}: json preview {prev[:40]!r}")
        if scope == "all":
            shot("export-dialog-light.png")
        close_dialog()
        back = "export" if scope == "selected" else "ptExport"
        ok(js("document.activeElement.id || document.activeElement.getAttribute('data-act')") == back, f"{scope}: the focus did not return to the Export button (it is on {js('document.activeElement.id || document.activeElement.tagName')})")
        cleanup()

    # ---------------------------------------------------------------- aliases off, full details, wildcard note
    current["page"] = "export-options"
    cleanup()
    open_dialog("all")
    choose(fmt="text", include="hostnames", aliases=False)
    name, data = download()
    want = ["*.wild.example.com", "+plus.example.com", "-dash.example.com", "=cmd.formula.example.com", "@at.example.com", "app.example.com", "old.example.com"]
    ok(data.splitlines() == want, f"aliases off: {data.splitlines()}")
    txt = js("document.getElementById('exSummary').textContent")
    ok("7 host names" in txt and "alias" not in txt, f"aliases off: summary '{txt}'")
    choose(aliases=True)
    txt = js("document.getElementById('exSummary').textContent")
    ok("wildcard" in txt and "(3 aliases)" in txt, f"summary lacks the wildcard note or the alias count: '{txt}'")

    # full details
    choose(include="details", fmt="json", aliases=True)
    name, data = download()
    ok(name == f"dunree-proxy-hosts-all-details-{today}.json", f"details: file name {name}")
    doc = _ex_json.loads(data)
    ok(doc["count"] == 7 and len(doc["rules"]) == 7, f"details: {doc['count']} rules")
    app = [r for r in doc["rules"] if r["hostname"] == "app.example.com"][0]
    ok(app["upstreams"] == ["http://10.0.0.5:8080"], f"details: upstream {app['upstreams']} (a password in the address must be dropped)")
    ok(app["login"] == "basic" and app["captcha"] is True and app["rateLimitPerSecond"] == 50 and app["waf"] == "block", f"details: {app}")
    ok(app["aliases"] == ["=alias-formula.example.com", "www.app.example.com"], f"details: aliases {app['aliases']}")
    ok(app["tags"] == ["web", "a,b"] and app["extraPorts"] == [":8443"] and app["pathRoutes"][0]["path"] == "/api", f"details: {app}")
    ok([r["hostname"] for r in doc["rules"]] == sorted(r["hostname"] for r in doc["rules"]), "details: rules are not sorted")
    choose(include="details", fmt="csv")
    name, data = download()
    rows = parse_csv(data)
    ok(name == f"dunree-proxy-hosts-all-details-{today}.csv", f"details csv: file name {name}")
    ok(rows[0][:3] == ["hostname", "status", "aliases"], f"details csv header {rows[0]}")
    ok(len(rows) == 8, f"details csv: {len(rows)} rows")
    appr = [r for r in rows if r[0] == "app.example.com"][0]
    ok("web; a,b" in appr, f"details csv: the tag cell {appr} (a comma must stay inside one quoted cell)")
    ok('"web; a,b"' in data, "details csv: tags with a comma are not quoted")
    for r in rows:
        for c in r:
            ok(not _ex_re.match(r"^[=+\-@\t\r]", c), f"details csv: cell '{c}' can run as a formula")
    choose(include="details", fmt="text")
    name, data = download()
    ok(name in js("document.getElementById('exDone').textContent"), "Download does not say what was saved")
    ok(name == f"dunree-proxy-hosts-all-details-{today}.txt" and "hostname: app.example.com" in data and "login: basic" in data, f"details text: {data[:200]!r}")
    # aliases off in details
    choose(include="details", fmt="json", aliases=False)
    name, data = download()
    ok("aliases" not in _ex_json.loads(data)["rules"][0] and "www.app.example.com" not in data, "details with aliases off still lists aliases")
    ok(js("document.getElementById('exIncludeNote').textContent").find("never included") > -1, "details: the dialog does not say that secrets are left out")
    close_dialog()

    # ---------------------------------------------------------------- no secret in any file: the whole matrix, built in the page
    current["page"] = "export-secrets"
    res = js("""() => {
        const out = [];
        for (const scope of ProxyExport.scopes) {
            for (const include of ['hostnames', 'details']) for (const format of ['text', 'csv', 'json']) for (const aliases of [true, false]) {
                const r = ProxyExport.build(ProxyTable.state.list, {include, format, aliases, scope});
                out.push({scope, include, format, aliases, text: r.text, count: r.count, lines: r.lines.length});
            }
        }
        return out; }""")
    ok(len(res) == 60, f"matrix has {len(res)} combinations")
    for r in res:
        tag = f"{r['include']}/{r['format']}/aliases={r['aliases']}"
        for s in EX_SECRETS:
            ok(s not in r["text"], f"{tag}: the secret {s} is in the export")
        for k in ("PasswordHash", "BasicAuthCredentials", "SecretKey", "Authorization", "Bearer", "Token", "ApiKey"):
            ok(k not in r["text"], f"{tag}: the field {k} is in the export")
        if r["format"] == "json":
            _ex_json.loads(r["text"])
        ok(r["count"] > 0, f"{tag}: nothing exported")

    # ---------------------------------------------------------------- credentials in odd upstream strings, alias dedupe
    current["page"] = "export-creds"
    odd = js("""() => {
        const mk = (host, ups, extra) => Object.assign({ProxyType: 1, RootOrMatchingDomain: host, MatchingDomainAlias: [], InactiveOrigins: [],
            ActiveOrigins: ups.map(u => ({OriginIpOrDomain: u, RequireTLS: false, Weight: 1})), Tags: [], VirtualDirectories: [], ListeningPorts: [],
            AuthenticationProvider: {AuthMethod: 0}}, extra || {});
        const rules = [
            mk('a.x.com', ['user:pa/ss@10.0.0.1:80', 'http://u:p/w@h.example:81', 'https://h.com/p?token=SECRETQ', 'h2.com/p#frag-SECRETF', 'a:b@c@d.example:82/x'],
               {MatchingDomainAlias: [' A.X.com. ', 'b.x.com'], InactiveOrigins: [{OriginIpOrDomain: 'u:pa/ss@in.example:1?k=SECRETI', RequireTLS: true}],
                VirtualDirectories: [{MatchingPath: '/v', Domain: 'u:pa/ss@h:1', Disabled: false}, {MatchingPath: '/w', Domain: 'https://h.example/p?token=SECRETV', Disabled: false}]})];
        const r = ProxyExport.build(rules, {include: 'details', format: 'json', aliases: true, scope: 'all'});
        const t = ProxyExport.build(rules, {include: 'details', format: 'text', aliases: true, scope: 'all'}).text;
        const c = ProxyExport.build(rules, {include: 'details', format: 'csv', aliases: true, scope: 'all'}).text;
        return {json: JSON.parse(r.text), all: r.text + t + c}; }""")
    for bad in ("pa/ss", "u:p", "SECRETQ", "SECRETF", "SECRETI", "SECRETV", "token=", "a:b", "ss@", "w@h"):
        ok(bad not in odd["all"], f"credentials: '{bad}' reached the export")
    r0 = odd["json"]["rules"][0]
    ok(r0["upstreams"] == ["http://10.0.0.1:80", "http://h.example:81", "https://h.com/p", "http://h2.com/p", "http://d.example:82/x"], f"credentials: upstreams {r0['upstreams']}")
    ok(r0["inactiveUpstreams"] == ["https://in.example:1"], f"credentials: inactive {r0['inactiveUpstreams']}")
    ok([v["target"] for v in r0["pathRoutes"]] == ["h:1", "https://h.example/p"], f"credentials: path routes {r0['pathRoutes']}")
    ok(r0["aliases"] == ["b.x.com"], f"aliases: an alias equal to the host name is listed: {r0['aliases']}")

    # ---------------------------------------------------------------- Copy to clipboard
    current["page"] = "export-copy"
    open_dialog("enabled")
    choose(fmt="text", include="hostnames", aliases=True)
    pg.click("#exCopy")
    pg.wait_for_timeout(400)
    ok("Copied 4 entries" in js("document.getElementById('exDone').textContent") or "Copied 6 entries" in js("document.getElementById('exDone').textContent"), "Copy does not say that it copied")
    try:
        clip = js("navigator.clipboard.readText()")
        ok(clip.splitlines() == EX_EXPECT["enabled"], f"clipboard holds {clip.splitlines()}")
    except Exception as e:
        print("  (clipboard read not permitted here: " + str(e)[:80] + ")")

    # ---------------------------------------------------------------- keyboard and ARIA inside the dialog
    current["page"] = "export-a11y"
    dlg = js("(() => { const d = document.querySelector('.zx-drawer'); return {role: d.getAttribute('role'), modal: d.getAttribute('aria-modal'), name: document.getElementById(d.getAttribute('aria-labelledby')).textContent}; })()")
    ok(dlg["role"] == "dialog" and dlg["modal"] == "true" and dlg["name"] == "Export hosts", f"dialog semantics {dlg}")
    ok(js("document.querySelector('label[for=exScope]') !== null"), "the 'Which hosts' select has no label")
    for sid in ("exInclude", "exFormat"):
        ok(js(f"document.getElementById('{sid}').getAttribute('role') === 'radiogroup' && !!document.getElementById('{sid}').getAttribute('aria-label')"), f"{sid} is not a labelled radiogroup")
    ok(js("document.getElementById('exSummary').getAttribute('aria-live')") == "polite", "the summary is not a live region")
    ok("DNS provider" in js("document.getElementById('exHelp').textContent"), "the plain help line is missing")
    # arrow keys inside a segmented control, then Tab order and trap
    pg.focus("#exFormat [aria-checked=true]")
    pg.keyboard.press("ArrowRight")
    ok(js("document.querySelector('#exFormat [aria-checked=true]').dataset.value") == "csv", "ArrowRight does not move to the next format")
    ok(js("document.getElementById('exPreview').textContent.startsWith('hostname,kind')"), "the preview does not follow the format")
    pg.focus("#exDownload")
    pg.keyboard.press("Tab")
    ok(js("document.querySelector('.zx-drawer').contains(document.activeElement)"), "Tab leaves the dialog")
    for _ in range(14):
        pg.keyboard.press("Tab")
    ok(js("document.querySelector('.zx-drawer').contains(document.activeElement)"), "Tab leaves the dialog after a few steps")
    pg.keyboard.press("Escape")
    pg.wait_for_selector(".zx-drawer", state="detached")
    ok(js("document.activeElement.id") == "ptExport", "Esc: the focus did not return to Export")

    # ---------------------------------------------------------------- empty choice cannot be downloaded
    current["page"] = "export-empty"
    pg.click("#ptExport")
    pg.click(".zxs-menu__item[data-act='export-all']")
    pg.wait_for_selector("#exScope")
    ok(js("document.querySelector('#exScope option[value=selected]').disabled && document.querySelector('#exScope option[value=filter]').disabled"), "empty scopes can be picked in the select")
    close_dialog()

    # ---------------------------------------------------------------- bulk bar: Export selected, screenshots in light, dark and at 390 px
    current["page"] = "export-bulk"
    def no_nested_scroll(label):
        bad = js("""() => Array.from(document.querySelectorAll('.zx-drawer *')).filter(e => {
            const cs = getComputedStyle(e); return (cs.overflowY === 'auto' || cs.overflowY === 'scroll') && e.scrollHeight > e.clientHeight + 1 && !e.classList.contains('zx-drawer__body');
        }).map(e => e.tagName + '.' + e.className)""")
        ok(not bad, f"{label}: nested scroll area(s) {bad}")
        wide = js("""() => Array.from(document.querySelectorAll('.zx-drawer *')).filter(e => e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).overflowX !== 'visible' && !e.classList.contains('zx-segmented')).map(e => e.tagName + '.' + e.className)""")
        ok(not wide, f"{label}: sideways scroll in {wide}")

    for dark in (False, True):
        theme(dark)
        for width, tag in ((1366, "desktop"), (390, "mobile")):
            pg.set_viewport_size({"width": width, "height": 900 if width > 500 else 844})
            pg.wait_for_timeout(250)
            cleanup()
            for h in ("app.example.com", "*.wild.example.com"):
                pg.check(f".bulkSel[data-ep='{h}']")
            pg.wait_for_selector("#bulkBar:not([hidden])")
            btn = pg.locator("#bulkBar [data-act=export]")
            ok(btn.count() == 1, "the bulk bar has no Export selected button")
            ok("Export selected" in (js("document.querySelector('#bulkBar [data-act=export]').textContent") + js("document.querySelector('#bulkBar [data-act=export]').title")), "bulk export button has no 'Export selected' name")
            check_horizontal(pg, f"export bulk bar {tag}")
            shot(f"export-bulkbar-{tag}-{'dark' if dark else 'light'}.png")
            btn.click()
            pg.wait_for_selector("#exScope")
            ok(js("document.getElementById('exScope').value") == "selected", "Export selected opens with the selected hosts")
            ok("4 host names from 2 hosts" in js("document.getElementById('exSummary').textContent"), "bulk bar export summary")
            pg.wait_for_timeout(450)   # the panel is sliding in
            check_horizontal(pg, f"export dialog {tag}")
            no_nested_scroll(f"export dialog {tag} {'dark' if dark else 'light'}")
            # the buttons stay on screen
            ok(js("(() => { const r = document.getElementById('exDownload').getBoundingClientRect(); return r.bottom <= innerHeight && r.top >= 0 && r.right <= innerWidth; })()"), f"Download is off screen ({tag})")
            # the note of the segmented choice comes right after it, the alias box after the note
            ok(js("(() => { const n = document.getElementById('exIncludeNote'), a = document.getElementById('exAliases'), g = document.getElementById('exInclude'); return !!(g.compareDocumentPosition(n) & 4) && !!(n.compareDocumentPosition(a) & 4); })()"), f"the include note is not directly under the choice ({tag})")
            # the answer of Copy / Download is in the footer and on screen, with the buttons
            pg.click("#exCopy")
            pg.wait_for_function("document.getElementById('exDone').textContent.length > 0")
            ok(js("(() => { const d = document.getElementById('exDone'), r = d.getBoundingClientRect(); return !!d.closest('.zx-drawer__foot') && r.height > 0 && r.top >= 0 && r.bottom <= innerHeight; })()"), f"the result message is not on screen ({tag})")
            if width < 500:
                body_h = js("(() => { const b = document.querySelector('.zx-drawer__body'); return [b.scrollHeight, b.clientHeight]; })()")
                print(f"  export dialog {tag} body {body_h[0]}/{body_h[1]}")
                ok(body_h[0] <= body_h[1] + 1, f"the export dialog scrolls on a phone ({body_h[0]}/{body_h[1]})")
                ok(not js("document.getElementById('exPrevBox').open"), "the preview is not folded on a phone")
                js("document.getElementById('exPrevBox').open = true")
                ok(js("document.getElementById('exPreview').getBoundingClientRect().height") > 0, "the preview does not open")
                js("document.getElementById('exPrevBox').open = false")
            shot(f"export-dialog-{tag}-{'dark' if dark else 'light'}.png")
            close_dialog()
            cleanup()
    theme(False)
    pg.set_viewport_size({"width": 390, "height": 844})
    check_horizontal(pg, "export toolbar mobile")
    shot("export-toolbar-mobile.png")
    pg.set_viewport_size({"width": 1366, "height": 900})

    # ---------------------------------------------------------------- the real list: the numbers are the ones of the server
    current["page"] = "export-real"
    pg.unroute("**/api/proxy/list**")
    js("new Promise(res => listProxyEndpoints(false).then(res, res))")
    pg.wait_for_timeout(500)
    real = js("fetch('/api/proxy/list?type=host').then(r => r.json()).then(l => ({all: l.length, enabled: l.filter(x => !x.Disabled).length, disabled: l.filter(x => x.Disabled).length}))")
    cnt = js("ProxyExport.counts()")
    ok(cnt["all"] == real["all"] and cnt["enabled"] == real["enabled"] and cnt["disabled"] == real["disabled"], f"counts {cnt} differ from the server's list {real}")
    print(f"export: all scopes and formats checked ({len(res)} combinations built, secrets absent)")
