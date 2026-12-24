/*
    Side menu "Live status" (window.ZxNavStatus): attention badges, the server block and the flyouts of the collapsed menu.
    The menu itself stays the one of script/nav.js; this file only adds to it. Styles: ui/navstatus.css.

    Data (all of it existing endpoints, nothing is made up: a value that is missing, refused or unknown is not drawn):
      zx:status event of script/topbar.js   /api/stats/glance (sites down, certificates, requests per minute),
                                            /api/proxy/status (running, port), the update state. Every 45 s, not while hidden.
      GET /api/info/x                       the running version, once
      GET /api/stats/system                 host name, CPU, RAM, disk. Every 15 s while the column is on screen.
      GET /api/security/overview            failing and warning checks. Every 5 min; never asked for a viewer account.
*/
(function () {
    "use strict";
    if (window.ZxNavStatus) { return; }
    function N_(s) { return s; }
    function tr(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function trf(s) { var a = Array.prototype.slice.call(arguments, 1); return tr(s).replace(/\{(\d+)\}/g, function (m, n) { return a[+n] !== undefined ? a[+n] : m; }); }
    function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); }

    var SYS_MS = 15000, SEC_MS = 300000;
    var S = { status: null, sys: null, version: "", sec: null, secAt: 0, role: null };
    var menu = null, bar = null, box = null;

    var TIMEOUT_MS = 10000;   // a request that never answers must not stop the polling
    function getJSON(url) {
        var ctl = window.AbortController ? new AbortController() : null;
        var to = ctl ? setTimeout(function () { ctl.abort(); }, TIMEOUT_MS) : 0;
        return fetch(url, { credentials: "same-origin", cache: "no-store", signal: ctl ? ctl.signal : undefined }).then(function (r) {
            if (!r.ok) { throw new Error("http " + r.status); }
            return r.json();
        }).finally(function () { clearTimeout(to); }).then(function (d) { if (d && d.error !== undefined) { throw new Error("refused"); } return d; });
    }
    function isPhone() { return !!(window.zxIsPhone && window.zxIsPhone()); }
    function isRail() { return document.body.classList.contains("zx-rail") && !isPhone(); }

    /* ---------------------------------------------------------------- badges */
    function setBadge(el, state, text, label) {
        if (!el) { return; }
        var b = el.querySelector(":scope > .zx-navbadge");
        if (!text) { if (b) { b.remove(); } return; }
        if (!b) {
            b = document.createElement("span");
            b.setAttribute("role", "img");
            b.setAttribute("data-i18n-skip", "");
            el.insertBefore(b, el.querySelector(":scope > .menugroup-chevron"));
        }
        var cls = "zx-navbadge zx-navbadge--" + state;
        if (b.className !== cls) { b.className = cls; }
        if (b.getAttribute("data-n") !== text) { b.setAttribute("data-n", text); }
        if (b.title !== label) { b.title = label; b.setAttribute("aria-label", label); }
    }
    function header(g) { return menu.querySelector(".menugroup-header[data-group='" + g + "']"); }
    function item(tag) { return menu.querySelector("#navTree a.item[tag='" + tag + "']"); }
    function mark(group, tags, state, text, label) {
        setBadge(header(group), state, text, label);
        tags.forEach(function (t) { setBadge(item(t), state, text, label); });
    }

    function renderBadges() {
        var st = S.status || {}, g = st.glance, u = st.update;
        var down = g ? (g.DownCount || (g.UpstreamsDown || []).length) : 0;
        mark("sites", ["httprp", "utm"], "danger", down > 0 ? String(down) : "", down === 1 ? tr(N_("1 site down")) : trf(N_("{0} sites down"), down));

        var exp = (g && g.CertsExpiring) || [];
        // the server lists five at most: a full list may stand for more
        var n = exp.length >= 5 ? "5+" : String(exp.length);
        var soon = exp.length > 0 && exp[0].DaysLeft <= 7;
        mark("certs", ["cert"], soon ? "danger" : "warn", exp.length ? n : "", exp.length === 1 ? tr(N_("1 certificate expiring")) : trf(N_("{0} certificates expiring"), n));

        var w = S.sec, count = 0, open = false;
        if (w && w.items) {
            w.items.forEach(function (i) { if (i.status === "fail" || i.status === "warn") { count++; } });
            var last = w.items[w.items.length - 1];
            open = w.more > 0 && !!last && (last.status === "fail" || last.status === "warn");   // the list was cut inside the failing and warning ones
        }
        var cn = count + (open ? "+" : "");
        mark("security", ["secoverview"], "warn", count ? cn : "", count === 1 ? tr(N_("1 security recommendation")) : trf(N_("{0} security recommendations"), cn));

        var up = !!(u && u.available);
        var upLabel = up ? trf(N_("An update is available: {0}"), u.latest || "") : "";
        setBadge(header("settings"), "info", up ? "1" : "", upLabel);
        setBadge(item("updater"), "info", up ? tr(N_("New")) : "", upLabel);
    }

    /* ---------------------------------------------------------------- server block */
    function pct(v) { return Math.max(0, Math.min(100, Math.round(v))); }
    function meter(name, v) {
        return "<div class=\"zx-srv__meter\"><span>" + esc(name) + "</span><span class=\"zx-srv__track\"><b style=\"width:" + pct(v) + "%\"></b></span><span class=\"zx-srv__val\" data-i18n-skip>" + pct(v) + "%</span></div>";
    }
    function renderBlock() {
        if (!box) { return; }
        var st = S.status || {}, p = st.proxy, sys = S.sys, g = st.glance;
        var name = (sys && sys.HostName) || "";
        var meters = "";
        if (sys && sys.Ready) {
            if (typeof sys.CPUUsage === "number") { meters += meter("CPU", sys.CPUUsage); }
            if (sys.RAMUsage > 0) { meters += meter("RAM", sys.RAMUsage); }
        }
        if (sys && sys.DiskTotal > 0) { meters += meter(tr(N_("Disk")), sys.DiskUsage); }

        var line = "", dot = "";
        if (p) {
            if (p.Running === false) { line = tr(N_("Proxy stopped")); dot = " is-bad"; }
            else { line = p.Port ? trf(N_("Online on :{0}"), p.Port) : tr(N_("Online")); dot = " is-ok"; }
        }
        var ver = S.version ? "v" + S.version : "";
        var sub = [line, ver].filter(Boolean).join(", ");

        var graph = "";
        var r = g && g.Rates;
        if (r && r.Series && r.Series.length > 1 && typeof r.RequestsPerMin === "number") {
            var s = r.Series.slice(0, -1);   // the running minute is not complete yet
            var max = Math.max.apply(null, s.concat(1));
            var rpm = r.RequestsPerMin > 0 && r.RequestsPerMin < 1 ? "<1" : Math.round(r.RequestsPerMin).toLocaleString();
            graph = "<div class=\"zx-srv__graph\"><div class=\"zx-srv__spark\" aria-hidden=\"true\">" +
                s.map(function (v) { return "<b style=\"height:" + Math.round(v / max * 100) + "%\"></b>"; }).join("") +
                "</div><div class=\"zx-srv__rate\" title=\"" + esc(tr(N_("Average of the last 5 minutes. The bars show the last half hour."))) + "\"><span>" + esc(tr(N_("Requests per minute"))) + "</span><b data-i18n-skip>" + esc(rpm) + "</b></div></div>";
        }

        var any = !!(name || meters || sub);
        var btn = document.getElementById("zxRailBtn"), held = document.activeElement;
        if (btn && btn.parentNode !== bar) { bar.appendChild(btn); }   // keep it while the block is rebuilt
        if (!any) { box.hidden = true; box.textContent = ""; fit(); refocus(held); return; }
        box.hidden = false;
        var cpu = sys && sys.Ready && typeof sys.CPUUsage === "number" ? "<span>CPU</span><b data-i18n-skip>" + pct(sys.CPUUsage) + "%</b>" : "";
        var mini = [name, sub].filter(Boolean).join(": ");
        box.innerHTML = "<div class=\"zx-srv__head\"><span class=\"zx-srv__dot" + dot + "\"></span><span class=\"zx-srv__name\"" + (name ? " data-i18n-skip" : "") + ">" + esc(name || tr(N_("This server"))) + "</span></div>" +
            (sub ? "<div class=\"zx-srv__sub\" data-i18n-skip>" + esc(sub) + "</div>" : "") +
            (meters ? "<div class=\"zx-srv__meters\">" + meters + "</div>" : "") + graph +
            "<div class=\"zx-srv__mini\" role=\"img\" title=\"" + esc(mini) + "\" aria-label=\"" + esc(mini) + "\"><span class=\"zx-srv__dot" + dot + "\"></span>" + cpu + "</div>";
        fit();
        refocus(held);
    }
    // moving or hiding the focused entry of the column drops the focus: give it back
    function refocus(el) {
        if (el && el !== document.activeElement && bar.contains(el) && el.getClientRects().length) { el.focus({ preventScroll: true }); }
    }

    // Plugins beyond what the column can hold sit behind "All plugins" (the search, listing every one)
    var morePlugins = null;
    function pluginLinks() { return Array.prototype.slice.call(menu.querySelectorAll("#pluginMenu a.item[pluginid]")); }
    function capPlugins(over) {
        var links = pluginLinks();
        links.forEach(function (a) { a.classList.remove("nav-over"); });
        if (morePlugins) { morePlugins.hidden = true; }
        if (!links.length || isPhone() || !over()) { return; }
        var host = document.getElementById("pluginMenu");
        if (!morePlugins) {
            morePlugins = document.createElement("div");
            morePlugins.className = "nav-all nav-all--plugins";
            morePlugins.setAttribute("role", "button");
            morePlugins.setAttribute("tabindex", "0");
            morePlugins.setAttribute("aria-haspopup", "dialog");
            morePlugins.innerHTML = "<span></span>";
            var open = function (e) {
                e.preventDefault();
                if (window.ZxPalette) { ZxPalette.open({ group: "plugins" }); }
            };
            morePlugins.addEventListener("click", open);
            morePlugins.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { open(e); } });
        }
        if (morePlugins.parentNode !== host) { host.appendChild(morePlugins); }
        morePlugins.firstChild.textContent = tr(N_("All plugins"));
        morePlugins.setAttribute("data-n", links.length);
        morePlugins.title = tr(N_("All plugins")) + " (" + links.length + ")";
        morePlugins.hidden = false;
        var cut = 0;
        for (var i = links.length - 1; i >= 0 && over(); i--) {
            if (links[i].classList.contains("active")) { continue; }
            links[i].classList.add("nav-over");
            cut++;
        }
        morePlugins.setAttribute("data-more", "+" + cut);
    }

    // Nothing in the column scrolls: the block gives up the graph, then the meters, then itself. The collapse button sits in the
    // block's head while there is one to sit in, else at the foot of the column.
    function fit() {
        if (!box || !bar) { return; }
        var btn = document.getElementById("zxRailBtn"), head = box.querySelector(".zx-srv__head");
        var held = document.activeElement;
        function place(inHead) {
            if (!btn) { return; }
            var want = inHead ? head : bar;
            if (btn.parentNode !== want) { want.appendChild(btn); }
        }
        function over() { return bar.scrollHeight > bar.clientHeight + 1; }
        box.classList.remove("no-graph", "no-meters");
        if (head) { box.hidden = false; }
        place(!!head && !box.hidden && !isRail() && !isPhone());
        capPlugins(function () { return false; });   // measure with every plugin listed
        if (!isPhone()) {
            if (head) {
                if (over()) { box.classList.add("no-graph"); }
                if (over()) { box.classList.add("no-meters"); }
                if (over()) { place(false); box.hidden = true; }
            }
            capPlugins(over);
        }
        refocus(held);
    }
    var fitT = 0;
    function fitSoon() { clearTimeout(fitT); fitT = setTimeout(fit, 60); }

    /* ---------------------------------------------------------------- polling */
    var sysBusy = false;
    function onScreen() { return !document.hidden && (!isPhone() || document.body.classList.contains("zx-more-open")); }
    function pollSys() {
        if (sysBusy || !onScreen()) { return; }
        sysBusy = true;
        getJSON("./api/stats/system").catch(function () { return null; }).then(function (d) { sysBusy = false; S.sys = d; renderBlock(); });
    }
    var secBusy = false;
    function pollSec(minAge) {
        if (secBusy || document.hidden || S.role === null || S.role === "viewer" || Date.now() - S.secAt < minAge) { return; }
        secBusy = true;
        getJSON("./api/security/overview").then(function (d) { return d && d.warnings && d.warnings.available ? d.warnings : null; }).catch(function () { return null; })
            .then(function (w) { secBusy = false; S.secAt = Date.now(); S.sec = w; renderBadges(); });
    }

    /* ---------------------------------------------------------------- flyouts of the collapsed menu */
    var fly = null, pinned = false, leaveT = 0, quiet = false;
    function closeFly() {
        clearTimeout(leaveT);
        if (!fly) { return; }
        fly.classList.remove("is-fly");
        fly = null; pinned = false;
        if (window.ZxNav) { ZxNav.syncAria(); }
    }
    function openFly(c) {
        clearTimeout(leaveT);
        if (fly === c) { return; }
        closeFly();
        fly = c;
        var head = c.querySelector(".menugroup-header"), items = c.querySelector(".menugroup-items");
        c.classList.add("is-fly");
        var top = head.getBoundingClientRect().top - 6;
        items.style.setProperty("--zx-fly-top", Math.max(56, Math.min(top, window.innerHeight - items.offsetHeight - 8)) + "px");
        if (window.ZxNav) { ZxNav.syncAria(); }
    }
    function container(e) { return e.target.closest && e.target.closest(".menugroup-container"); }
    function firstLink(c) { return Array.prototype.filter.call(c.querySelectorAll(".menugroup-items a.item, .menugroup-items .nav-all"), function (n) { return n.offsetParent !== null || n.getClientRects().length; })[0]; }
    function initFly() {
        var tree = document.getElementById("navTree");
        tree.addEventListener("pointerover", function (e) {
            var c = container(e);
            if (e.pointerType !== "mouse" || !isRail() || !c) { return; }
            clearTimeout(leaveT);
            openFly(c);
        });
        tree.addEventListener("pointerout", function (e) {
            var c = container(e);
            if (e.pointerType !== "mouse" || !fly || c !== fly || (e.relatedTarget && c.contains(e.relatedTarget))) { return; }
            clearTimeout(leaveT);
            leaveT = setTimeout(function () { if (fly && !(document.activeElement && fly.contains(document.activeElement) && document.activeElement.matches(":focus-visible"))) { closeFly(); } }, 180);
        });
        tree.addEventListener("focusin", function (e) {
            var c = container(e);
            if (!isRail() || quiet || !c) { return; }
            if (e.target.matches(":focus-visible")) { openFly(c); }
        });
        tree.addEventListener("focusout", function (e) {
            if (fly && e.relatedTarget && !fly.contains(e.relatedTarget)) { closeFly(); }
        });
        // capture: in the collapsed menu a group tile opens its flyout and leaves the saved open / closed state alone
        tree.addEventListener("click", function (e) {
            if (!isRail()) { return; }
            var h = e.target.closest && e.target.closest(".menugroup-header");
            if (!h) { return; }
            e.stopPropagation();
            var c = h.parentElement;
            if (fly === c && pinned) { closeFly(); return; }
            openFly(c);
            pinned = true;
        }, true);
        tree.addEventListener("keydown", function (e) {
            if (!isRail()) { return; }
            var h = e.target.closest && e.target.closest(".menugroup-header");
            var c = container(e);
            if (h && (e.key === "Enter" || e.key === " " || e.key === "ArrowRight")) {
                e.preventDefault(); e.stopPropagation();
                openFly(c); pinned = true;
                var f = firstLink(c); if (f) { f.focus(); }
            } else if (c && e.key === "ArrowLeft") {
                e.preventDefault(); e.stopPropagation();
                var head = c.querySelector(".menugroup-header");
                quiet = true; closeFly(); head.focus(); quiet = false;
            }
        }, true);
        document.addEventListener("keydown", function (e) {
            if (e.key !== "Escape" || !fly) { return; }
            e.preventDefault(); e.stopPropagation();
            var head = fly.querySelector(".menugroup-header"), inside = fly.contains(document.activeElement);
            quiet = true; closeFly(); if (inside) { head.focus(); } quiet = false;
        }, true);
        document.addEventListener("click", function (e) {
            if (!fly) { return; }
            if (!fly.contains(e.target) || (e.target.closest && e.target.closest("a.item, .nav-all"))) { closeFly(); }
        });
        document.addEventListener("zx:tabopen", closeFly);
        window.addEventListener("resize", closeFly);
    }

    /* ---------------------------------------------------------------- start */
    function start() {
        menu = document.getElementById("mainmenu");
        bar = document.querySelector(".toolbar");
        if (!menu || !bar) { return; }
        box = document.createElement("section");
        box.className = "zx-srv";
        box.setAttribute("aria-label", tr(N_("This server")));
        box.hidden = true;
        bar.appendChild(box);
        initFly();

        document.addEventListener("zx:status", function (e) { S.status = e.detail; renderBadges(); renderBlock(); });
        if (window.ZxTopbar && ZxTopbar.status) { S.status = ZxTopbar.status(); renderBadges(); }

        getJSON("./api/info/x").then(function (i) { S.version = (i && i.ProductVersion) || ""; renderBlock(); }).catch(function () { });
        getJSON("./api/auth/role").catch(function () { return null; }).then(function (role) { S.role = typeof role === "string" ? role : null; pollSec(0); });
        pollSys();
        setInterval(pollSys, SYS_MS);
        setInterval(function () { pollSec(SEC_MS); }, 60000);
        document.addEventListener("visibilitychange", function () { if (!document.hidden) { pollSys(); pollSec(SEC_MS); } });
        // leaving a page where something may have been fixed reads the checks again (at most twice a minute)
        document.addEventListener("zx:tabopen", function () { pollSec(30000); fitSoon(); });

        var wasRail = isRail(), wasSheet = false;
        new MutationObserver(function () {
            var rail = isRail(), sheet = document.body.classList.contains("zx-more-open");
            if (rail !== wasRail) { wasRail = rail; closeFly(); fit(); fitSoon(); }
            if (sheet !== wasSheet) { wasSheet = sheet; if (sheet) { pollSys(); fitSoon(); if (window.ZxNav) { ZxNav.syncAria(); } } }
        }).observe(document.body, { attributes: true, attributeFilter: ["class"] });
        if (window.ResizeObserver) { var ro = new ResizeObserver(fitSoon); ro.observe(menu); ro.observe(bar); }
    }

    window.ZxNavStatus = { refresh: function () { pollSys(); pollSec(0); }, closeFlyout: closeFly };
    if (window.jQuery) { jQuery(start); } else { document.addEventListener("DOMContentLoaded", start); }
})();
