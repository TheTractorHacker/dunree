/*
    siteoverview.js

    The Overview tab of the site editor and the "Review changes" screen (markup: components/httprp.html,
    styles: ui/siteeditor.css). Used by script/siteeditor.js.

    Every number on the tab is measured: the backend is tried now (/api/proxy/testupstream), the certificate comes
    from the certificate store, the traffic from /api/stats/site24. What can not be measured says so.
*/
(function () {
    "use strict";
    if (window.HrpOverview) { return; }
    var $ = window.jQuery;

    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function tf(s) {
        var a = Array.prototype.slice.call(arguments, 1);
        return typeof window.tf === "function" ? window.tf.apply(window, [s].concat(a)) :
            s.replace(/\{(\d+)\}/g, function (m, n) { return a[+n] !== undefined ? a[+n] : m; });
    }
    var st = { subd: null, seq: 0, cert: null, check: null };

    function origins(s) { return (s && s.ActiveOrigins) || []; }
    function originURL(o) {
        var a = String(o.OriginIpOrDomain || "");
        if (/^unix:/i.test(a)) { return a; }
        return (o.RequireTLS ? "https://" : "http://") + a;
    }
    function tagText(s) { return (s.Tags || []).join(", "); }

    function card(id, value, sub, tone) {
        var $c = $("#" + id);
        $c.find(".hrp-stat__value").text(value).attr("data-tone", tone || "");
        $c.find(".hrp-stat__sub").text(sub || "");
    }

    /* ------------------------------------------------------------------ the form fields */
    function fill(subd) {
        var o = origins(subd);
        $("#hrpOvName").val(subd.RootOrMatchingDomain);
        var one = o.length === 1;
        $("#hrpOvBackend").val(o.length ? originURL(o[0]) : "").prop("readonly", !one).attr("data-zx-ignore", one ? null : "");
        $("#hrpOvBackendHelp").text(one ? "" : o.length ? tf("{0} backends share the load. Change them under Upstreams.", o.length) : t("No backend yet. Add one under Upstreams."));
        $("#hrpOvGroup").val(tagText(subd));
    }

    /* ------------------------------------------------------------------ backend */
    // try(url) -> {ok, ms, status, selfsign, error, denied}
    function tryBackend(url) {
        var d = $.Deferred();
        $.get("/api/proxy/testupstream", { url: url }).done(function (r) {
            if (!r || (r.error && r.ok === undefined)) { d.resolve({ denied: true, error: r && r.error }); return; }
            d.resolve({ ok: !!r.ok, ms: r.latencyMs, status: r.status, selfsign: !!r.selfsign, error: r.error });
        }).fail(function () { d.resolve({ denied: true }); });
        return d.promise();
    }

    function refused(o, r) { return r.ok && r.selfsign && o.RequireTLS && !o.SkipCertValidations; }

    function checkBackend(subd, seq) {
        var list = origins(subd);
        card("hrpStatBackend", t("Checking..."), "");
        if (!list.length) { card("hrpStatBackend", t("None"), t("This site has no backend."), "bad"); st.check = null; return $.Deferred().resolve().promise(); }
        var results = list.map(function (o) { return tryBackend(originURL(o)); });
        return $.when.apply($, results).then(function () {
            if (seq !== st.seq) { return; }
            var rs = Array.prototype.slice.call(arguments);
            st.check = rs;
            if (rs.some(function (r) { return r.denied; })) { card("hrpStatBackend", t("Not checked"), t("The check could not be run with this account.")); return; }
            var up = rs.filter(function (r, i) { return r.ok && !refused(list[i], r); }).length;
            if (rs.length === 1) {
                var r = rs[0];
                if (refused(list[0], r)) { card("hrpStatBackend", t("Refused"), t("Its certificate is not trusted."), "bad"); }
                else if (!r.ok) { card("hrpStatBackend", t("Unreachable"), r.error || "", "bad"); }
                else if (r.status >= 500) { card("hrpStatBackend", t("Error"), tf("Answered {0} in {1} ms", r.status, r.ms), "warn"); }
                else { card("hrpStatBackend", t("Reachable"), tf("Answered in {0} ms", r.ms), "ok"); }
                return;
            }
            card("hrpStatBackend", tf("{0} of {1}", up, rs.length), t("backends reachable"), up === rs.length ? "ok" : up ? "warn" : "bad");
        });
    }

    /* ------------------------------------------------------------------ certificate (the editor reads it, we show it) */
    function certificate(info) {
        st.cert = info;
        if (!info) { card("hrpStatCert", t("Checking..."), ""); return; }
        if (info.kind === "failed") { card("hrpStatCert", t("Unknown"), t("The certificate status could not be loaded.")); }
        else if (info.kind === "fallback") { card("hrpStatCert", t("Fallback"), t("No certificate matches this name."), "warn"); }
        else if (info.kind === "days") {
            var d = info.days;
            card("hrpStatCert", d < 0 ? t("Expired") : d < 14 ? t("Expires soon") : t("Valid"), d < 0 ? info.name : tf("{0} days left", d), d < 0 ? "bad" : d < 14 ? "warn" : "");
        } else { card("hrpStatCert", t("In use"), info.name || ""); }
    }

    /* ------------------------------------------------------------------ traffic */
    function num(n) { return Number(n || 0).toLocaleString(); }
    function traffic(subd, seq) {
        card("hrpStatReq", "...", "");
        card("hrpStatErr", "...", "");
        $.getJSON("/api/stats/site24", { host: subd.RootOrMatchingDomain }).done(function (r) {
            if (seq !== st.seq) { return; }
            if (!r || r.error) { this.failed(); return; }
            if (r.statisticsOff) {
                card("hrpStatReq", t("Not counted"), t("Statistics are off for this site."));
                card("hrpStatErr", t("Not counted"), t("Statistics are off for this site."));
                return;
            }
            var since = r.partial ? " " + t("(since the last update)") : "";
            card("hrpStatReq", num(r.requests), r.refusedNotCounted ? t("Refused requests are not counted.") : tf("{0} refused", num(r.refused)) + since);
            var pct = r.requests ? (100 * r.serverErrors / r.requests) : 0;
            var shown = !r.requests ? t("No traffic") : (pct > 0 && pct < 0.1 ? "<0.1%" : (Math.round(pct * 10) / 10) + "%");
            card("hrpStatErr", shown, (r.serverErrors === 1 ? t("1 server error") : tf("{0} server errors", num(r.serverErrors))) + since, pct >= 5 ? "bad" : "");
        }).fail(function () {
            if (seq !== st.seq) { return; }
            card("hrpStatReq", t("Unknown"), t("The numbers could not be loaded."));
            card("hrpStatErr", t("Unknown"), "");
        });
    }

    /* ------------------------------------------------------------------ protection table */
    function protection(subd) {
        var $b = $("#hrpProtRows");
        if (!$b.length || !window.ProxyTable) { return; }
        var by = {};
        ProxyTable.protInfo(subd).items.forEach(function (i) { by[i.key] = i; });
        var here = t("This site"), all = t("All sites"), look = t("Needs a look");
        var rows = [];
        function row(name, state, tone, by_, sec, cardName) { rows.push({ name: name, state: state, tone: tone, by: by_, sec: sec, card: cardName }); }

        if (by.tls.on) { row("HTTPS", t("On"), "ok", all, "advanced", "plainhttp"); }
        else if (subd.BypassGlobalTLS) { row("HTTPS", t("Plain HTTP also allowed"), "warn", here, "advanced", "plainhttp"); }
        else { row("HTTPS", t("Off"), "warn", all, "advanced", "plainhttp"); }

        var src = subd.WAFSource || (subd.WAF ? "custom" : "inherit");
        row(t("Firewall"), by.waf.on ? t("On") : by.waf.detect ? t("Detect only") : t("Off"), by.waf.on ? "ok" : "warn",
            src === "inherit" ? all : here, "security", "waf");

        var method = (subd.AuthenticationProvider || {}).AuthMethod;
        if (method) {
            var names = { 1: t("Basic login"), 2: t("Forward auth"), 3: t("OAuth 2.0"), 4: t("Dunree login") };
            row(t("Sign-in"), names[method] || t("On"), "ok", here, "security", "auth");
        } else if (subd.AppHasOwnSignIn) { row(t("Sign-in"), t("App has its own"), "", t("You told us"), "security", "auth"); }
        else { row(t("Sign-in"), t("None"), "warn", look, "security", "auth"); }

        if (subd.RequireRateLimit) {
            var how = subd.RateLimitDryRun ? t("test only") : subd.RateLimitMode === "slow" ? t("slow down") : t("refuse");
            row(t("Rate limit"), tf("{0} per second, {1}", subd.RateLimit, how), subd.RateLimitDryRun ? "warn" : "ok", here, "limits", "ratelimit");
        } else { row(t("Rate limit"), t("Off"), "warn", look, "limits", "ratelimit"); }

        if (by.hdr.on) { row(t("Security headers"), t("On"), "ok", here, "security", "hardenedheaders"); }
        else { row(t("Security headers"), t("Not set"), "warn", look, "security", "hardenedheaders"); }

        $b.empty();
        rows.forEach(function (r) {
            var $tr = $("<tr>");
            $("<th scope=\"row\">").text(r.name).appendTo($tr);
            $("<td>").text(r.state).attr("data-tone", r.tone).appendTo($tr);
            $("<td class=\"hrp-prot__by\">").text(r.by).appendTo($tr);
            $("<td>").append($("<button type=\"button\" class=\"hrp-prot__change\">").text(t("Change")).attr({ "data-sec": r.sec, "data-card": r.card, "aria-label": tf("Change {0}", r.name) })).appendTo($tr);
            $b.append($tr);
        });
    }

    function show(subd) {
        st.subd = subd;
        var seq = ++st.seq;
        protection(subd);
        traffic(subd, seq);
        return checkBackend(subd, seq);
    }

    /* "Test this site": run the live checks again and say what came out */
    function test() {
        if (!st.subd) { return; }
        var subd = st.subd, host = subd.RootOrMatchingDomain;
        show(subd).then(function () {
            if (st.subd !== subd) { return; }
            var v = $("#hrpStatBackend .hrp-stat__value").text(), s = $("#hrpStatBackend .hrp-stat__sub").text();
            var opts = { type: $("#hrpStatBackend .hrp-stat__value").attr("data-tone") === "ok" ? "success" : "info" };
            if (host.indexOf("*") < 0) { opts.action = { label: t("Open the site"), run: function () { window.open("//" + host, "_blank", "noopener"); } }; }
            ZxUI.toast(tf("Backend: {0}. {1}", v, s), opts);
        });
    }

    /* ------------------------------------------------------------------ review before applying */
    function valueText(el, v) {
        var type = (el.type || "").toLowerCase(), $e = $(el);
        if (type === "password" || $e.hasClass("CaptchaSecretKey")) { return v ? t("(hidden)") : t("(empty)"); }
        if (type === "checkbox") { return v ? t("On") : t("Off"); }
        if (type === "radio") {
            var $r = $("#httprpEditModal input[type=radio][name='" + el.name + "'][value='" + v + "']");
            var lbl = $.trim($r.closest(".radio, label").find("label").addBack("label").first().text());
            return lbl || String(v);
        }
        var $sel = $e.is("select") ? $e : $e.closest(".ui.dropdown").find("select").first();
        if ($sel.length) {
            var vals = $.isArray(v) ? v : [v];
            return vals.map(function (x) { var o = $sel.find("option").filter(function () { return this.value === String(x); }); return o.length ? $.trim(o.first().text()) : String(x); }).join(", ") || t("(empty)");
        }
        v = String(v === undefined || v === null ? "" : v);
        return v === "" ? t("(empty)") : v;
    }

    function certCovers(name) {
        var d = $.Deferred();
        $.get("/api/cert/resolve", { domain: name }).done(function (r) {
            var n = r && r.domain_key_pair ? r.domain_key_pair[r.domain] : "";
            d.resolve(!!n && !/fallback/i.test(n));
        }).fail(function () { d.resolve(null); });
        return d.promise();
    }

    // what can be tried before anything is changed
    function runChecks(changes, $list) {
        function line(tone) { return $("<li>").attr("data-tone", tone || "").appendTo($list); }
        var backend = changes.filter(function (c) { return c.el.id === "hrpOvBackend"; })[0];
        var name = changes.filter(function (c) { return c.el.id === "hrpOvName"; })[0];
        var host = name ? $.trim(name.to) : st.subd.RootOrMatchingDomain;

        var $b = line().text(backend ? t("Trying the new backend...") : t("Trying the backend..."));
        var first = origins(st.subd)[0];
        var url = backend ? $.trim(backend.to) : first ? originURL(first) : "";
        if (url && !/^(https?:\/\/|unix:)/i.test(url)) { url = "http://" + url; }
        if (!url) { $b.attr("data-tone", "warn").text(t("This site has no backend.")); }
        else {
            tryBackend(url).then(function (r) {
                if (r.denied) { $b.attr("data-tone", "warn").text(t("The backend could not be checked.")); }
                else if (!r.ok) { $b.attr("data-tone", "bad").text(tf(backend ? "The new backend does not answer: {0}" : "The backend does not answer: {0}", r.error || "")); }
                else { $b.attr("data-tone", r.status >= 500 ? "warn" : "ok").text(tf(backend ? "The new backend answers ({0} ms)" : "The backend answers ({0} ms)", r.ms)); }
            });
        }
        var $c = line().text(t("Checking the certificate..."));
        certCovers(host).then(function (ok) {
            if (ok === null) { $c.attr("data-tone", "warn").text(t("The certificate could not be checked.")); }
            else if (ok) { $c.attr("data-tone", "ok").text(name ? t("A certificate matches the new site name") : t("The certificate still matches the site name")); }
            else { $c.attr("data-tone", "warn").text(t("No certificate matches this site name, visitors get the fallback certificate.")); }
        });
    }

    /* review(changes) -> Promise<boolean>: true = apply */
    function review(changes) {
        return new Promise(function (resolve) {
            var $m = $("#httprpEditModal"), back = document.activeElement;
            var $r = $("<div class=\"hrp-review\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"hrpReviewTitle\"><div class=\"hrp-review__col\"></div></div>");
            var $col = $r.children();
            $("<h3 id=\"hrpReviewTitle\" class=\"hrp-review__title\" tabindex=\"-1\">").text(t("Review changes")).appendTo($col);
            $("<p class=\"hrp-review__lead\">").text(tf("{0}. Nothing changes until you apply.", st.subd.RootOrMatchingDomain)).appendTo($col);
            changes.forEach(function (c) {
                var $c = $("<section class=\"hrp-review__card\">").appendTo($col);
                var label = c.label || t("Setting");
                $("<h4>").text(label.charAt(0).toUpperCase() + label.slice(1)).appendTo($c);
                $("<div class=\"hrp-review__before\">").text(tf("Before: {0}", valueText(c.el, c.from))).appendTo($c);
                $("<div class=\"hrp-review__after\">").text(tf("After: {0}", valueText(c.el, c.to))).appendTo($c);
            });
            var $checks = $("<section class=\"hrp-review__card\">").appendTo($col);
            $("<h4>").text(t("Checks")).appendTo($checks);
            runChecks(changes, $("<ul class=\"hrp-review__checks\" aria-live=\"polite\">").appendTo($checks));
            var $f = $("<div class=\"hrp-review__actions\">").appendTo($col);
            var $keep = $("<button type=\"button\" class=\"zx-btn zx-btn--secondary\">").text(t("Keep editing")).appendTo($f);
            var $apply = $("<button type=\"button\" class=\"zx-btn zx-btn--primary\" data-hrp-apply>").text(changes.length === 1 ? t("Apply 1 change") : tf("Apply {0} changes", changes.length)).appendTo($f);
            function done(ok) {
                $r.remove();
                $m.children().not(".hrp-review").removeAttr("inert");
                if (back && back.focus) { back.focus({ preventScroll: true }); }
                resolve(ok);
            }
            $keep.on("click", function () { done(false); });
            $apply.on("click", function () { done(true); });
            $r.on("keydown", function (e) { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); done(false); } });
            $m.children().attr("inert", "");
            $m.append($r);
            $col.find("#hrpReviewTitle")[0].focus({ preventScroll: true });
        });
    }

    window.HrpOverview = { fill: fill, show: show, test: test, certificate: certificate, review: review, originURL: originURL };
})();
