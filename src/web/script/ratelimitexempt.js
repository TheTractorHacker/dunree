/*
    Dunree admin UI - "Never rate limit these visitors" (window.ZxExempt)

    Two pieces, both talking to GET/POST /api/proxy/ratelimit/exempt (see ratelimit_exempt_api.go):

        ZxExempt.mountRefused(el, host)   the visitors that were refused in the last 24 hours, each with
                                          "Exempt this visitor", "Exempt for 24 hours" and "Exempt their network"
        ZxExempt.mountEditor(el, host)    the whole list for one site: visitors, paths, long lived streams, the secret header

    Every change is an explicit button press with a plain question first. Nothing is ever added by itself. A change
    is saved at once (it has its own button), so the list can never be overwritten by a stale editor.
    After a change the "zx-exempt-changed" event is fired on document so the other pieces on the page redraw.
*/
(function () {
    "use strict";
    if (window.ZxExempt) { return; }
    var NETBIRD_PATHS = ["/management.ManagementService/", "/signalexchange.SignalExchange/", "/relay", "/ws-proxy/"];

    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function tf(s) {
        var a = Array.prototype.slice.call(arguments, 1), x = t(s);
        return x.replace(/\{(\d+)\}/g, function (m, n) { return a[+n] !== undefined ? a[+n] : m; });
    }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) { e.className = cls; } if (text !== undefined) { e.textContent = text; } return e; }
    function num(n) { return Number(n || 0).toLocaleString(); }
    function say(msg, ok) { if (typeof window.msgbox === "function") { window.msgbox(msg, ok); } }
    function ask(question, cb) {
        if (typeof window.confirmBox === "function") { window.confirmBox(question, function (yes) { if (yes === true) { cb(); } }); }
        else if (window.confirm(question)) { cb(); }
    }
    function ago(sec) {
        var d = Math.max(0, Math.round(Date.now() / 1000) - sec);
        if (d < 90) { return t("just now"); }
        if (d < 5400) { return tf("{0} minutes ago", Math.round(d / 60)); }
        if (d < 129600) { return tf("{0} hours ago", Math.round(d / 3600)); }
        return tf("{0} days ago", Math.round(d / 86400));
    }
    function until(sec) { return new Date(sec * 1000).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" }); }
    function csrf() { var m = document.getElementsByTagName("meta")["zoraxy.csrf.Token"]; return m ? m.getAttribute("content") : ""; }

    // A piece may load before its caller has attached it to the page: that is fine. It is only dead once it was on the page and left it.
    function gone(container, flag) {
        if (container.isConnected) { flag.seen = true; return false; }
        return flag.seen === true;
    }

    function get(host) {
        return fetch("/api/proxy/ratelimit/exempt?host=" + encodeURIComponent(host), { credentials: "same-origin", cache: "no-store" })
            .then(function (r) { return r.json(); });
    }
    function post(host, fields) {
        var body = new URLSearchParams(); body.set("host", host);
        Object.keys(fields).forEach(function (k) { body.set(k, String(fields[k])); });
        return fetch("/api/proxy/ratelimit/exempt", {
            method: "POST", credentials: "same-origin", cache: "no-store",
            headers: { "Content-Type": "application/x-www-form-urlencoded", "X-CSRF-Token": csrf() }, body: body.toString()
        }).then(function (r) { return r.json(); }).then(function (d) {
            if (d && d.error) { throw new Error(d.error); }
            document.dispatchEvent(new CustomEvent("zx-exempt-changed", { detail: { host: host } }));
            return d;
        });
    }
    function fail(e) { say(e && e.message ? e.message : t("The change could not be saved."), false); }

    function watch(host, reload, container) {
        function on(ev) { if (!ev.detail || ev.detail.host === host) { if (!container.isConnected) { document.removeEventListener("zx-exempt-changed", on); return; } reload(); } }
        document.addEventListener("zx-exempt-changed", on);
    }

    // ---- visitors refused recently ------------------------------------------------------------------------
    function mountRefused(container, host) {
        container.textContent = "";
        var root = el("section", "zx-ex zx-ex--refused");
        root.setAttribute("aria-label", t("Visitors that were refused recently"));
        container.appendChild(root);
        var data = null, err = "", timer = null, life = {};

        function load() {
            if (gone(container, life)) { if (timer) { clearTimeout(timer); } return; }
            get(host).then(function (d) { if (d.error) { err = d.error; data = null; } else { err = ""; data = d; } draw(); })
                .catch(function () { err = t("The list could not be loaded."); draw(); });
        }
        function exempt(ip, hours, net) {
            var what = net ? net : ip;
            var note = net ? t("Added from the refused visitors list (network)") : t("Added from the refused visitors list");
            post(host, { action: "add", network: what, hours: hours, note: note })
                .then(function () { say(hours ? tf("{0} will not be rate limited for the next {1} hours.", what, hours) : tf("{0} will never be rate limited on this site.", what), true); })
                .catch(fail);
        }
        function row(v) {
            var li = el("li", "zx-ex__row"), who = el("div", "zx-ex__who");
            who.appendChild(el("strong", "zx-ex__ip", v.ip));
            who.appendChild(el("span", "zx-ex__meta", (v.dryRun ? tf("would have been refused {0} times", num(v.count)) : tf("refused {0} times", num(v.count))) + " - " + tf("last seen {0}", ago(v.last))));
            li.appendChild(who);
            var acts = el("div", "zx-ex__acts");
            function btn(label, fn, cls) {
                var b = el("button", "zx-btn " + (cls || ""), label); b.type = "button";
                b.setAttribute("aria-label", label + ": " + v.ip);
                b.addEventListener("click", fn); acts.appendChild(b);
            }
            btn(t("Exempt this visitor"), function () {
                ask(tf("Never rate limit {0} on {1}? That visitor will be able to send as many requests as it likes. You can take it off the list again under Rate limit.", v.ip, host), function () { exempt(v.ip, 0, ""); });
            });
            btn(t("Exempt for 24 hours"), function () {
                ask(tf("Do not rate limit {0} on {1} for the next 24 hours? Use this for a phone whose address changes. After 24 hours the limit applies again by itself.", v.ip, host), function () { exempt(v.ip, 24, ""); });
            });
            if (v.network) {
                btn(t("Exempt their network"), function () {
                    ask(tf("Their network is {0}. Everyone on that network, not just this visitor, would skip the rate limit. Do you want to see the next step?", v.network), function () {
                        ask(tf("Last check: do not rate limit ANYONE in {0} on {1} for 24 hours? Other people on the same mobile or office network get the same freedom. Only do this if you trust this network.", v.network, host), function () { exempt(v.ip, 24, v.network); });
                    });
                }, "zx-btn--subtle");
            }
            li.appendChild(acts);
            return li;
        }
        function draw() {
            root.textContent = "";
            var head = el("div", "zx-ex__head"), h = el("h4", "zx-ex__title", t("Visitors that were refused recently"));
            if (window.ZxHelp) { h.appendChild(window.ZxHelp.button("rate-limiting#exempt", t("What does exempt mean?"))); }
            head.appendChild(h); root.appendChild(head);
            if (!data) { root.appendChild(el("p", "zx-ex__empty", err || t("Loading..."))); return; }
            root.appendChild(el("p", "zx-ex__sub", t("Pick the one that is yours, for example your phone. It will skip the rate limit; every other visitor is still limited.")));
            if (!data.refused.length) { root.appendChild(el("p", "zx-ex__empty", t("No visitor was refused in the last 24 hours."))); return; }
            var ul = el("ul", "zx-ex__list");
            data.refused.forEach(function (v) { ul.appendChild(row(v)); });
            root.appendChild(ul);
            root.appendChild(el("p", "zx-ex__sub", t("This list is kept in memory: it starts again when the proxy restarts.")));
        }
        draw(); load();
        watch(host, load, container);
        (function tick() { timer = setTimeout(function () { if (!gone(container, life)) { load(); tick(); } }, 30000); })();
        return { refresh: load };
    }

    // ---- the list of one site -------------------------------------------------------------------------------
    function mountEditor(container, host) {
        container.textContent = "";
        var root = el("section", "zx-ex zx-ex--editor");
        root.setAttribute("aria-label", t("Never rate limit these visitors"));
        container.appendChild(root);
        var data = null, err = "", shownSecret = "", life = {};

        function load() {
            if (gone(container, life)) { return; }
            get(host).then(function (d) { if (d.error) { err = d.error; data = null; } else { err = ""; data = d; } draw(); })
                .catch(function () { err = t("The list could not be loaded."); draw(); });
        }
        function btn(parent, label, fn, cls) { var b = el("button", "zx-btn " + (cls || ""), label); b.type = "button"; b.addEventListener("click", fn); parent.appendChild(b); return b; }

        function visitors() {
            var box = el("div", "zx-ex__block");
            box.appendChild(el("h5", "zx-ex__h5", t("Visitors that skip the limit")));
            if (!data.exempt.entries.length) { box.appendChild(el("p", "zx-ex__empty", t("Nobody. Every visitor is limited."))); }
            else {
                var ul = el("ul", "zx-ex__list");
                data.exempt.entries.forEach(function (en) {
                    var li = el("li", "zx-ex__row"), who = el("div", "zx-ex__who");
                    who.appendChild(el("strong", "zx-ex__ip", en.Network));
                    var meta = en.Expires ? tf("until {0}", until(en.Expires)) : t("always");
                    if (en.Note) { meta += " - " + en.Note; }
                    who.appendChild(el("span", "zx-ex__meta", meta));
                    li.appendChild(who);
                    var acts = el("div", "zx-ex__acts");
                    var rb = btn(acts, t("Remove"), function () {
                        ask(tf("Rate limit {0} again?", en.Network), function () {
                            post(host, { action: "remove", network: en.Network }).then(function () { say(tf("{0} is limited again.", en.Network), true); }).catch(fail);
                        });
                    }, "zx-btn--subtle");
                    rb.setAttribute("aria-label", tf("Remove {0}", en.Network));
                    li.appendChild(acts); ul.appendChild(li);
                });
                box.appendChild(ul);
            }
            var form = el("div", "zx-ex__form");
            var f1 = el("label", "zx-ex__field"); f1.appendChild(el("span", "", t("Address or range")));
            var ip = el("input"); ip.type = "text"; ip.placeholder = "203.0.113.7  or  203.0.113.0/24"; ip.autocomplete = "off"; ip.setAttribute("autocapitalize", "off"); ip.spellcheck = false; f1.appendChild(ip);
            var f2 = el("label", "zx-ex__field"); f2.appendChild(el("span", "", t("Note (optional)")));
            var note = el("input"); note.type = "text"; note.maxLength = 80; note.placeholder = t("for example: my phone"); f2.appendChild(note);
            var f3 = el("label", "zx-ex__field"); f3.appendChild(el("span", "", t("For how long")));
            var dur = el("select"); [["0", t("Always")], ["24", t("24 hours")], ["168", t("7 days")]].forEach(function (o) { var op = el("option", "", o[1]); op.value = o[0]; dur.appendChild(op); }); f3.appendChild(dur);
            form.appendChild(f1); form.appendChild(f2); form.appendChild(f3);
            var add = btn(form, t("Add"), function () {
                var v = ip.value.trim();
                if (!v) { say(t("Type an IP address or a range first."), false); ip.focus(); return; }
                var hrs = parseInt(dur.value, 10);
                ask(tf("Never rate limit {0} on {1}{2}? It will be able to send as many requests as it likes.", v, host, hrs ? tf(" for {0} hours", hrs) : ""), function () {
                    post(host, { action: "add", network: v, note: note.value.trim(), hours: hrs }).then(function () { say(tf("{0} added.", v), true); }).catch(fail);
                });
            }, "zx-btn--primary");
            add.classList.add("zx-ex__add");
            box.appendChild(form);
            box.appendChild(el("p", "zx-ex__sub", t("A phone on mobile data changes address often. Use \"For how long: 24 hours\" now and then, or add the whole range of your mobile provider only if you trust it.")));
            return box;
        }

        function paths() {
            var box = el("div", "zx-ex__block");
            var h = el("h5", "zx-ex__h5", t("Paths that skip the limit"));
            if (window.ZxHelp) { h.appendChild(window.ZxHelp.button("netbird-and-streaming-apps#paths", t("Help with VPN and streaming apps"))); }
            box.appendChild(h);
            box.appendChild(el("p", "zx-ex__sub", t("One path per line. Anything that starts with it is not limited, for everyone. This lowers the protection on those paths, so keep them as narrow as you can.")));
            var ta = el("textarea"); ta.rows = 4; ta.value = data.exempt.paths.join("\n"); ta.placeholder = "/management.ManagementService/"; ta.spellcheck = false; ta.setAttribute("aria-label", t("Paths that skip the limit"));
            box.appendChild(ta);
            var lab = el("label", "zx-ex__check"), cb = el("input"); cb.type = "checkbox"; cb.checked = !!data.exempt.skipStreams;
            lab.appendChild(cb);
            var sp = el("span"); sp.appendChild(el("strong", "", t("Also skip long-lived streams (websocket and gRPC)")));
            sp.appendChild(el("small", "", t("Apps like NetBird keep one connection open for hours. Anyone can send a request that looks like a stream, so leave this off unless the site needs it.")));
            lab.appendChild(sp); box.appendChild(lab);
            var acts = el("div", "zx-ex__acts zx-ex__acts--left");
            btn(acts, t("Fill in the NetBird settings"), function () {
                ta.value = NETBIRD_PATHS.join("\n"); cb.checked = true;
                say(t("Filled in. Press Save these paths to keep it."), true);
            }, "zx-btn--subtle");
            btn(acts, t("Save these paths"), function () {
                ask(tf("Save the paths that skip the rate limit on {0}? Visitors that use them can send as many requests as they like.", host), function () {
                    post(host, { action: "paths", paths: ta.value, skipstreams: cb.checked ? "true" : "false" }).then(function () { say(t("Saved."), true); }).catch(fail);
                });
            }, "zx-btn--primary");
            box.appendChild(acts);
            return box;
        }

        function secret() {
            var det = el("details", "zx-ex__block"), sm = el("summary", "", t("Advanced: a secret header for an app that can send one"));
            det.appendChild(sm);
            det.appendChild(el("p", "zx-ex__sub", tf("A request that carries the header {0} with the secret skips the limit. Only use it for a program you control and can configure. The secret is shown once, and is never exported.", data.exempt.header)));
            var acts = el("div", "zx-ex__acts zx-ex__acts--left");
            if (shownSecret) {
                var out = el("input", "zx-ex__secret"); out.type = "text"; out.readOnly = true; out.value = shownSecret; out.setAttribute("aria-label", t("The secret. Copy it now."));
                out.addEventListener("focus", function () { out.select(); });
                det.appendChild(out);
                det.appendChild(el("p", "zx-ex__sub", t("Copy it now. It will not be shown again.")));
                det.open = true;
            }
            btn(acts, data.exempt.hasSecret ? t("Make a new secret") : t("Make a secret"), function () {
                ask(data.exempt.hasSecret ? t("Make a new secret? The old one stops working at once.") : t("Make a secret header for this site?"), function () {
                    post(host, { action: "secret", mode: "generate" }).then(function (d) { shownSecret = d.secret; }).catch(fail);
                });
            }, "zx-btn--subtle");
            if (data.exempt.hasSecret) {
                btn(acts, t("Remove the secret"), function () {
                    ask(t("Remove the secret? Programs that use it will be rate limited again."), function () {
                        shownSecret = ""; post(host, { action: "secret", mode: "clear" }).then(function () { say(t("The secret was removed."), true); }).catch(fail);
                    });
                }, "zx-btn--subtle");
            }
            det.appendChild(acts);
            return det;
        }

        function draw() {
            var openSecret = root.querySelector("details[open]") !== null;
            root.textContent = "";
            var head = el("div", "zx-ex__head"), h = el("h4", "zx-ex__title", t("Never rate limit these visitors"));
            if (window.ZxHelp) { h.appendChild(window.ZxHelp.button("rate-limiting#exempt", t("What does exempt mean?"))); }
            head.appendChild(h); root.appendChild(head);
            if (!data) { root.appendChild(el("p", "zx-ex__empty", err || t("Loading..."))); return; }
            root.appendChild(el("p", "zx-ex__sub", t("Use this when a visitor you trust, such as your own phone, or an app that holds a connection open, is refused by the rate limit. Everyone else stays limited.")));
            var warn = el("div", "zx-ex__warn"); warn.setAttribute("role", "note");
            warn.textContent = t("Exempt visitors and paths can send any number of requests. Add only what you need.");
            root.appendChild(warn);
            root.appendChild(el("p", "zx-ex__count", tf("{0} requests skipped the limit since the proxy started.", num(data.exemptRequests))));
            root.appendChild(visitors());
            root.appendChild(paths());
            var sec = secret(); if (openSecret) { sec.open = true; } root.appendChild(sec);
        }
        draw(); load();
        watch(host, load, container);
        return { refresh: load };
    }

    window.ZxExempt = { mountRefused: mountRefused, mountEditor: mountEditor, netbirdPaths: NETBIRD_PATHS };
})();
