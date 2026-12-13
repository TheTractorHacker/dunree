/*
    proxyexport.js

    Export of the host names (or the rules) of the HTTP proxy list (components/httprp.html), made for one job: finding the DNS records of
    old hosts at the DNS provider (Cloudflare has a limit on records) and deleting them there. Everything happens in the browser, from the
    list that is already loaded: no server call, no DNS provider API, no secret.

    Safety by construction: the "full rule details" are built from a short list of fields that are named here (an allow list). A rule has
    many more fields (passwords, tokens, API keys, captcha secrets, header values); none of them is read, so a field added to the rule
    later cannot leak into a file.

    Used by script/proxytable.js (toolbar menu "Export", bulk bar "Export selected"):
      ProxyExport.counts()             the number of hosts of every scope (all, enabled, disabled, filter, selected)
      ProxyExport.open(scope, btn)     the dialog; the focus returns to btn
      ProxyExport.build(rules, opts)   pure function: {text, count, hosts, aliases, wildcards, lines} (tested by tools/ui-smoke/export_smoke.py)
*/
(function () {
    "use strict";

    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]; }); }
    function N_(s) { return s; }   // marks a string for tools/i18n/extract.py; plural() translates it
    function plural(n, one, many) { return n === 1 ? t(one) : t(many).replace("{0}", n); }

    var SCOPES = ["all", "enabled", "disabled", "filter", "selected"];
    var SLUG = { all: "all", enabled: "enabled", disabled: "disabled", filter: "filtered", selected: "selected" };
    var FORMATS = {
        text: { ext: "txt", mime: "text/plain;charset=utf-8" },
        csv: { ext: "csv", mime: "text/csv;charset=utf-8" },
        json: { ext: "json", mime: "application/json;charset=utf-8" }
    };
    var LOGIN = { 1: "basic", 2: "forward", 3: "oauth2", 4: "dunree-auth" };
    function previewLines() { return (window.matchMedia && window.matchMedia("(max-width: 600px)").matches) ? 4 : 10; }

    /* ------------------------------------------------------------------ data */
    function state() { return (window.ProxyTable && window.ProxyTable.state) || { list: [], view: [], sel: {}, q: "", tags: [], status: "all" }; }

    function isFiltered() {
        var s = state();
        return !!((s.q || "").trim() || (s.tags && s.tags.length) || (s.status && s.status !== "all"));
    }

    function scopeRules(scope) {
        var s = state(), list = s.list || [];
        switch (scope) {
            case "enabled": return list.filter(function (r) { return !r.Disabled; });
            case "disabled": return list.filter(function (r) { return !!r.Disabled; });
            case "filter": return isFiltered() ? (s.view || []).slice() : [];
            case "selected": return list.filter(function (r) { return s.sel && s.sel[r.RootOrMatchingDomain]; });
        }
        return list.slice();
    }

    function counts() {
        var out = {};
        SCOPES.forEach(function (k) { out[k] = scopeRules(k).length; });
        return out;
    }

    function host(h) { return String(h == null ? "" : h).trim().toLowerCase().replace(/\.$/, ""); }
    function byText(a, b) { return a < b ? -1 : (a > b ? 1 : 0); }

    // "user:pass@host:port/path" must never reach a file
    function noCredentials(u) {
        u = String(u == null ? "" : u);
        // a query or a fragment can carry a token: it never leaves
        var cut = u.search(/[?#]/);
        if (cut > -1) { u = u.slice(0, cut); }
        // the password may hold a "/": everything up to the last "@" is the user info
        var at = u.lastIndexOf("@");
        if (at > -1) {
            var m = /^[a-z][a-z0-9+.-]*:\/\//i.exec(u);
            u = (m ? m[0] : "") + u.slice(at + 1);
        }
        return u;
    }
    function upstream(o) {
        var u = noCredentials(o && o.OriginIpOrDomain);
        if (!u) { return ""; }
        return /^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : ((o.RequireTLS ? "https://" : "http://") + u);
    }

    /* ------------------------------------------------------------------ host names */
    // one entry per host name, a main name wins over an alias and an enabled rule over a disabled one, sorted by name
    function hostEntries(rules, withAliases) {
        var map = {};
        function put(name, kind, main, enabled) {
            if (!name) { return; }
            var rank = (kind === "main" ? 2 : 0) + (enabled ? 1 : 0), cur = map[name];
            if (!cur || rank > cur.rank) { map[name] = { hostname: name, kind: kind, main: main, enabled: enabled, rank: rank }; }
        }
        rules.slice().sort(function (a, b) { return byText(host(a.RootOrMatchingDomain), host(b.RootOrMatchingDomain)); }).forEach(function (r) {
            var main = host(r.RootOrMatchingDomain), on = !r.Disabled;
            put(main, "main", main, on);
            if (withAliases) { (r.MatchingDomainAlias || []).forEach(function (a) { put(host(a), "alias", main, on); }); }
        });
        return Object.keys(map).sort(byText).map(function (k) { return map[k]; });
    }

    /* ------------------------------------------------------------------ full rule details (allow list) */
    function details(r, withAliases) {
        var p = r.AuthenticationProvider;
        var d = {
            hostname: host(r.RootOrMatchingDomain),
            enabled: !r.Disabled
        };
        if (withAliases) { d.aliases = Array.from(new Set((r.MatchingDomainAlias || []).map(host).filter(Boolean))).filter(function (a) { return a !== d.hostname; }).sort(byText); }
        d.upstreams = (r.ActiveOrigins || []).map(upstream).filter(Boolean);
        d.inactiveUpstreams = (r.InactiveOrigins || []).map(upstream).filter(Boolean);
        d.tags = (r.Tags || []).map(String);
        d.login = (p && LOGIN[p.AuthMethod]) || "none";
        d.waf = r.WAFSource || (r.WAF ? "custom" : "");
        d.rateLimitPerSecond = r.RequireRateLimit ? (Number(r.RateLimit) || 0) : 0;
        // Rate limit exemptions: only what is safe to share. Never the secret header value and never the visitors' addresses (a count only).
        var ex = r.RateLimitExempt;
        d.rateLimitExemptPaths = ex && ex.Paths ? ex.Paths.map(String) : [];
        d.rateLimitExemptStreams = !!(ex && ex.SkipStreams);
        d.rateLimitExemptVisitors = ex && ex.Entries ? ex.Entries.length : 0;
        d.captcha = !!r.RequireCaptcha;
        d.accessRule = r.AccessFilterUUID ? String(r.AccessFilterUUID) : "";
        d.extraPorts = (r.ListeningPorts || []).map(String);
        d.pathRoutes = (r.VirtualDirectories || []).map(function (v) {
            return { path: String(v.MatchingPath || ""), target: noCredentials(v.Domain), enabled: !v.Disabled };
        });
        return d;
    }

    /* ------------------------------------------------------------------ formats */
    // A spreadsheet runs a cell that starts with = + - @ (or tab / carriage return) as a formula: those get a leading apostrophe.
    function csvCell(v) {
        var s = v == null ? "" : String(v);
        if (/^[=+\-@\t\r]/.test(s)) { s = "'" + s; }
        return /[",\r\n]|^\s|\s$/.test(s) ? "\"" + s.replace(/"/g, "\"\"") + "\"" : s;
    }
    function csv(rows) { return rows.map(function (r) { return r.map(csvCell).join(","); }).join("\r\n") + "\r\n"; }
    function yn(b) { return b ? "yes" : "no"; }

    function flatDetails(d) {
        return {
            hostname: d.hostname, status: d.enabled ? "enabled" : "disabled",
            aliases: (d.aliases || []).join("; "),
            upstreams: d.upstreams.join("; "), inactive_upstreams: d.inactiveUpstreams.join("; "),
            tags: d.tags.join("; "), login: d.login, waf: d.waf,
            rate_limit_per_second: d.rateLimitPerSecond ? String(d.rateLimitPerSecond) : "",
            rate_limit_exempt_paths: d.rateLimitExemptPaths.join("; "), rate_limit_exempt_streams: yn(d.rateLimitExemptStreams),
            rate_limit_exempt_visitors: d.rateLimitExemptVisitors ? String(d.rateLimitExemptVisitors) : "",
            captcha: yn(d.captcha), access_rule: d.accessRule, extra_ports: d.extraPorts.join("; "),
            path_routes: d.pathRoutes.map(function (v) { return v.path + " -> " + v.target + (v.enabled ? "" : " (off)"); }).join("; ")
        };
    }

    /*
        build(rules, {include: "hostnames" | "details", format: "text" | "csv" | "json", aliases: bool, scope, now})
        -> {text, lines, count, hosts, aliases, wildcards}
        count: the number of entries in the file (host names, or rules in details mode)
    */
    function build(rules, o) {
        o = o || {};
        var include = o.include === "details" ? "details" : "hostnames", format = FORMATS[o.format] ? o.format : "text";
        var withAliases = o.aliases !== false, now = o.now || new Date();
        var entries = hostEntries(rules, withAliases);
        var res = { hosts: rules.length, aliases: entries.filter(function (e) { return e.kind === "alias"; }).length, wildcards: entries.filter(function (e) { return e.hostname.indexOf("*") > -1; }).length };
        var text;
        if (include === "hostnames") {
            res.count = entries.length;
            if (format === "text") { text = entries.length ? entries.map(function (e) { return e.hostname; }).join("\n") + "\n" : ""; }
            else if (format === "csv") {
                text = csv([["hostname", "kind", "main_hostname", "status"]].concat(entries.map(function (e) { return [e.hostname, e.kind, e.main, e.enabled ? "enabled" : "disabled"]; })));
            } else {
                text = JSON.stringify({
                    generator: "Dunree", exportedAt: now.toISOString(), scope: o.scope || "", includesAliases: withAliases, count: entries.length,
                    hosts: entries.map(function (e) { return { hostname: e.hostname, kind: e.kind, mainHostname: e.main, enabled: e.enabled }; })
                }, null, 2) + "\n";
            }
        } else {
            var ds = rules.map(function (r) { return details(r, withAliases); }).filter(function (d) { return d.hostname; })
                .sort(function (a, b) { return byText(a.hostname, b.hostname); });
            res.count = ds.length;
            if (format === "json") {
                text = JSON.stringify({ generator: "Dunree", exportedAt: now.toISOString(), scope: o.scope || "", includesAliases: withAliases, count: ds.length, rules: ds }, null, 2) + "\n";
            } else if (format === "csv") {
                var keys = ["hostname", "status"].concat(withAliases ? ["aliases"] : [], ["upstreams", "inactive_upstreams", "tags", "login", "waf", "rate_limit_per_second", "rate_limit_exempt_paths", "rate_limit_exempt_streams", "rate_limit_exempt_visitors", "captcha", "access_rule", "extra_ports", "path_routes"]);
                text = csv([keys].concat(ds.map(function (d) { var f = flatDetails(d); return keys.map(function (k) { return f[k]; }); })));
            } else {
                text = ds.map(function (d) {
                    var f = flatDetails(d);
                    return Object.keys(f).filter(function (k) { return f[k] !== "" && (k !== "captcha" || d.captcha); })
                        .map(function (k) { return k.replace(/_/g, " ") + ": " + f[k]; }).join("\n");
                }).join("\n\n") + (ds.length ? "\n" : "");
            }
        }
        res.text = text;
        res.lines = text ? text.replace(/\r?\n$/, "").split(/\r?\n/) : [];
        return res;
    }

    function pad(n) { return (n < 10 ? "0" : "") + n; }
    function fileName(scope, o, now) {
        var d = now.getFullYear() + "-" + pad(now.getMonth() + 1) + "-" + pad(now.getDate());
        return "dunree-proxy-hosts-" + SLUG[scope] + (o.include === "details" ? "-details" : "") + "-" + d + "." + FORMATS[o.format].ext;
    }

    /* ------------------------------------------------------------------ actions */
    function copyText(text) {
        return new Promise(function (resolve, reject) {
            function fallback() {
                var ta = document.createElement("textarea");
                ta.value = text; ta.setAttribute("readonly", ""); ta.style.cssText = "position:fixed;top:0;left:0;opacity:0;";
                document.body.appendChild(ta); ta.select();
                var ok = false;
                try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
                ta.remove();
                ok ? resolve() : reject(new Error("copy"));
            }
            if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(resolve, fallback); } else { fallback(); }
        });
    }
    function download(name, text, mime) {
        var url = URL.createObjectURL(new Blob([text], { type: mime }));
        var a = document.createElement("a");
        a.href = url; a.download = name; a.style.display = "none";
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
    }

    /* ------------------------------------------------------------------ dialog */
    var KEY = "httprp_export";
    function loadPrefs() {
        var p = { include: "hostnames", format: "text", aliases: true };
        try {
            var s = JSON.parse((window.zxStore && zxStore.get(KEY)) || "{}");
            if (s.include === "details") { p.include = "details"; }
            if (FORMATS[s.format]) { p.format = s.format; }
            if (s.aliases === false) { p.aliases = false; }
        } catch (e) { /* storage blocked: the defaults are fine */ }
        return p;
    }
    function savePrefs(p) { try { if (window.zxStore) { zxStore.set(KEY, JSON.stringify(p)); } } catch (e) { } }

    function scopeLabel(k) {
        return { all: t("All hosts"), enabled: t("Enabled hosts only"), disabled: t("Disabled hosts only"), filter: t("Hosts in the current filter or search"), selected: t("Selected hosts") }[k];
    }

    function seg(id, label, items, value) {
        return '<div class="zx-segmented zxs-export__seg" id="' + id + '" aria-label="' + esc(label) + '">' + items.map(function (it) {
            return '<button type="button" class="zx-segmented__item" data-value="' + it[0] + '" aria-checked="' + (it[0] === value) + '">' + esc(it[1]) + '</button>';
        }).join("") + '</div>';
    }

    function open(scope, returnEl) {
        if (!window.ZxUI || !ZxUI.drawer) { return; }
        var prefs = loadPrefs(), c = counts();
        if (SCOPES.indexOf(scope) < 0 || (scope !== "all" && !c[scope])) { scope = c.selected ? "selected" : "all"; }
        var dlg = ZxUI.drawer({ title: t("Export hosts"), returnFocus: returnEl });
        var body = dlg.body;
        body.classList.add("zxs-export");
        body.innerHTML =
            '<p class="zx-help zxs-export__lead" id="exHelp">' + esc(t("Use the hostname list to find and delete the matching DNS records at your DNS provider.")) + '</p>' +
            '<div class="zx-field"><label class="zx-field__label" for="exScope">' + esc(t("Which hosts")) + '</label>' +
            '<select id="exScope" class="zx-select">' + SCOPES.map(function (k) {
                var off = k !== "all" && !c[k];
                return '<option value="' + k + '"' + (off ? " disabled" : "") + '>' + esc(scopeLabel(k) + " (" + c[k] + ")") + '</option>';
            }).join("") + '</select>' +
            '<p class="zx-help" id="exScopeNote"></p></div>' +
            '<div class="zx-field"><span class="zx-field__label" id="exIncludeL">' + esc(t("What to include")) + '</span>' +
            seg("exInclude", t("What to include"), [["hostnames", t("Host names only")], ["details", t("Full rule details")]], prefs.include) +
            '<p class="zx-help" id="exIncludeNote"></p>' +
            '<label class="zx-check zxs-export__alias"><input type="checkbox" id="exAliases"' + (prefs.aliases ? " checked" : "") + '><span>' + esc(t("Include alias host names")) + '</span></label>' +
            '<p class="zx-help zxs-export__aliashelp">' + esc(t("Aliases are extra names that point to the same host.")) + '</p></div>' +
            '<div class="zx-field"><span class="zx-field__label">' + esc(t("Format")) + '</span>' +
            seg("exFormat", t("Format"), [["text", t("Plain text")], ["csv", "CSV"], ["json", "JSON"]], prefs.format) +
            '<p class="zx-help" id="exFormatNote"></p></div>' +
            '<div class="zxs-export__sum" id="exSummary" role="status" aria-live="polite"></div>' +
            // open on a wide screen; a phone gets it folded, so the choices, the buttons and the answer fit in one screen
            '<details class="zx-field zxs-export__prev" id="exPrevBox"' + (previewLines() > 4 ? " open" : "") + '><summary class="zx-field__label" id="exPrevL">' + esc(t("Preview")) + '</summary>' +
            '<div class="zx-codeblock" role="group" aria-labelledby="exPrevL"><pre id="exPreview"></pre></div></details>';
        // the result is said in the footer, next to the buttons that were tapped: it is always on screen
        dlg.foot.innerHTML =
            '<p class="zx-help zxs-export__done" id="exDone" role="status" aria-live="polite"></p>' +
            '<button type="button" class="zx-btn zx-btn--primary" id="exDownload"><i class="download icon" aria-hidden="true"></i> ' + esc(t("Download file")) + '</button>' +
            '<button type="button" class="zx-btn zx-btn--secondary" id="exCopy"><i class="copy outline icon" aria-hidden="true"></i> ' + esc(t("Copy to clipboard")) + '</button>';

        var $ = function (id) { return body.querySelector("#" + id) || dlg.foot.querySelector("#" + id); };
        ZxUI.segmented($("exInclude"), { onChange: function (v) { prefs.include = v; refresh(); } });
        ZxUI.segmented($("exFormat"), { onChange: function (v) { prefs.format = v; refresh(); } });
        $("exScope").value = scope;
        var current = null;
                function done(msg, bad) { var el = $("exDone"); el.textContent = msg; el.classList.toggle("is-bad", !!bad); }

        function refresh() {
            var scopeNow = $("exScope").value;
            var rules = scopeRules(scopeNow);
            prefs.aliases = $("exAliases").checked;
            savePrefs(prefs);
            var o = { include: prefs.include, format: prefs.format, aliases: prefs.aliases, scope: scopeNow };
            var res = build(rules, o);
            current = { res: res, o: o, scope: scopeNow };
            $("exDone").textContent = "";
            var details_ = prefs.include === "details";
                $("exIncludeNote").textContent = details_
                ? t("One entry for every host with its upstreams, tags, login, WAF and rate limit. Passwords, tokens, API keys and header values are never included.")
                : t("Only the names. This is what you need to find the DNS records.");
            $("exFormatNote").textContent = { text: details_ ? t("Easy to read, one block for every host.") : t("One host name on every line. Paste it into a search or a script."),
                csv: t("Opens in Excel, Numbers and Google Sheets."), json: t("For scripts and other tools.") }[prefs.format];
            $("exScopeNote").textContent = scopeNow === "filter" ? t("Everything that matches the search, the state buttons and the tags now, not only this page.") : "";
            // the summary says what ends up in the file
            var sum;
            if (details_) { sum = plural(res.count, N_("1 host"), N_("{0} hosts")); }
            else {
                sum = t("{0} from {1}").replace("{0}", plural(res.count, N_("1 host name"), N_("{0} host names"))).replace("{1}", plural(res.hosts, N_("1 host"), N_("{0} hosts")));
                if (prefs.aliases && res.aliases) { sum += " (" + plural(res.aliases, N_("1 alias"), N_("{0} aliases")) + ")"; }
            }
            var wild = res.wildcards ? " " + plural(res.wildcards, N_("1 name starts with * (a wildcard). At the DNS provider it is one record named like this."), N_("{0} names start with * (wildcards). At the DNS provider each is one record named like this.")) : "";
            $("exSummary").textContent = res.count ? sum + "." + wild : t("Nothing to export for this choice.");
            var PREVIEW_LINES = previewLines(), pre = $("exPreview"), shown = res.lines.slice(0, PREVIEW_LINES).join("\n");
            if (res.lines.length > PREVIEW_LINES) { shown += "\n" + t("... and {0} more lines in the file").replace("{0}", res.lines.length - PREVIEW_LINES); }
            pre.textContent = shown || t("(empty)");
            $("exCopy").disabled = $("exDownload").disabled = !res.count;
        }
        $("exScope").addEventListener("change", refresh);
        $("exAliases").addEventListener("change", refresh);
        $("exCopy").addEventListener("click", function () {
            if (!current || !current.res.count) { return; }
            var n = current.res.count;
            copyText(current.res.text).then(function () { done(plural(n, N_("Copied 1 entry to the clipboard"), N_("Copied {0} entries to the clipboard")), false); },
                function () { done(t("Could not copy. Use Download file instead."), true); });
        });
        $("exDownload").addEventListener("click", function () {
            if (!current || !current.res.count) { return; }
            var name = fileName(current.scope, current.o, new Date());
            download(name, current.res.text, FORMATS[current.o.format].mime);
            done(t("Saved {0}").replace("{0}", name), false);
        });
        refresh();
        var first = $("exScope");
        if (first) { first.focus(); }
        return dlg;
    }

    window.ProxyExport = { counts: counts, open: open, build: build, csvCell: csvCell, scopeLabel: scopeLabel, isFiltered: isFiltered, scopes: SCOPES };
})();
