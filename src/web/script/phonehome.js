/*
    Home (window.ZxPhoneHome): the page for a phone, and a dashboard on a computer. Markup: components/phonehome.html. Styles: ui/phonehome.css.

    What it does, in order on the screen: how things are (sites up / down, blocked today, certificates), an update banner,
    the sites with an on/off switch and a quick rate limit, the last blocked visitors with Block / Allow, and the install card.

    The layout follows the WINDOW SIZE, never the browser name (S.mode, data-mode on the page, switched live by matchMedia):
      phone    zxIsPhone() (748px and narrower, or a phone held sideways): one column of cards, bottom sheets. Unchanged.
      tablet   749 to 1100px: two columns (sites | blocked), the same cards, side panels, a popover for the rate limit.
      desktop  1101px and wider: a health strip across the top (adds an update tile and the cluster / floating IP verdict),
               the sites as a table with a popover rate-limit editor, blocked visitors, a small traffic summary and quick links.
    Changing the window size re-draws from the data in memory: nothing reloads, the search text and filters stay.
    Everything uses endpoints that already exist; nothing is stored on the phone. Data is kept in memory only (when the
    connection drops the last data stays on screen, greyed, with "Can't reach Dunree. Check your VPN.").

      GET  /api/stats/glance, /api/proxy/list?type=host|root, /api/blocked/list, /api/blocked/summary (labels),
           /api/updater/badge, /api/updater/info, /api/auth/role, /api/info/myaddress
      POST /api/proxy/toggle {ep, enable}, /api/proxy/edit {rootname, rate, ratenum, rateburst, ratedry} (a partial update),
           /api/blocked/fix + /api/blocked/undo, /api/blacklist/ip/add + remove, /api/updater/start
      desktop window only (asked quietly: no toast and no tile when it is not allowed or not set up):
           GET /api/cluster/dashboard (the verdict of Cluster / HA), /api/stats/summary?fast=true (today's counters)

    Refresh every 30 s while the page is visible (paused when hidden). Viewer (read-only) accounts see the same page with
    every control switched off and the text "Your account is read-only."
*/
(function () {
    "use strict";
    if (window.ZxPhoneHome) { return; }
    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function tf(s) { var a = Array.prototype.slice.call(arguments, 1); return t(s).replace(/\{(\d+)\}/g, function (m, n) { return a[+n] !== undefined ? a[+n] : m; }); }
    function N_(s) { return s; }
    var $ = window.jQuery;
    var POLL_MS = 30000;
    var MQ_DESKTOP = "(min-width: 1101px)";
    var MAX_RATE = 1000000;

    var S = {
        root: null, sites: [], rootSite: null, glance: null, blocked: [], reasons: {}, role: "admin", me: { ip: "", direct: "" },
        mode: "phone", cluster: null, today: null, day24: null, foldOpen: false, sitesAll: false, proxyDown: false, pop: null,
        update: null, updateInfo: null, posture: null, crowdsec: null, needsAll: false, loaded: false, offline: false, filter: "", problemsOnly: false, busyToggle: {}, explain: {}, timer: null, loading: false, wake: null
    };

    /* ---------------------------------------------------------------- small helpers */
    function el(tag, cls, text) { var n = document.createElement(tag); if (cls) { n.className = cls; } if (text !== undefined) { n.textContent = text; } return n; }
    function btn(label, cls, onClick) { var b = el("button", cls || "zx-btn zx-btn--secondary", label); b.type = "button"; if (onClick) { b.addEventListener("click", onClick); } return b; }
    function isViewer() { return S.role === "viewer"; }
    // The layout is chosen by window size. "phone" is the same question the bottom bar asks (nav.js zxIsPhone).
    function currentMode() {
        var phone = typeof window.zxIsPhone === "function" ? window.zxIsPhone() : window.innerWidth < 749;
        if (phone) { return "phone"; }
        try { return window.matchMedia(MQ_DESKTOP).matches ? "desktop" : "tablet"; } catch (e) { return window.innerWidth >= 1101 ? "desktop" : "tablet"; }
    }
    function isPhoneMode() { return S.mode === "phone"; }
    function finePointer() { try { return window.matchMedia("(pointer: fine)").matches; } catch (e) { return false; } }
    function toast(msg, type, opts) { if (window.ZxUI && ZxUI.toast) { return ZxUI.toast(msg, $.extend({ type: type || "info" }, opts || {})); } return null; }
    function errText(xhr) {
        var j = xhr && xhr.responseJSON;
        if (j && j.error) { return j.error; }
        if (xhr && xhr.status === 403) { return t("Your account is read-only."); }
        return tf("Request failed (HTTP {0})", xhr && xhr.status ? xhr.status : 0);
    }
    function ago(sec) {
        var d = Math.max(0, Math.floor(Date.now() / 1000) - sec);
        if (d < 60) { return t("just now"); }
        if (d < 3600) { return tf("{0} min ago", Math.floor(d / 60)); }
        if (d < 86400) { return tf("{0} h ago", Math.floor(d / 3600)); }
        return tf("{0} d ago", Math.floor(d / 86400));
    }
    // The site editor (proxytable.js editEndpoint -> String.hexDecode in rules.html) reads 4 hex digits per UTF-16 character, not 2 per byte.
    function hexOf(s) { var r = ""; for (var i = 0; i < s.length; i++) { r += ("000" + s.charCodeAt(i).toString(16)).slice(-4); } return r; }
    // Opens the site editor of a host (on the Sites page). Tells the person when it cannot, instead of doing nothing.
    function openSiteEditor(host) {
        openTabById("httprp");
        var t0 = Date.now(), tries = 0;
        (function p() {
            if (typeof window.editEndpoint === "function") {
                try { window.editEndpoint(hexOf(host)); } catch (e) { /* the check below tells the person */ }
                if ($("#httprpEditModalWrapper .hrp-main:visible").length) { return; }
                if (++tries < 12 && Date.now() - t0 < 8000) { setTimeout(p, 350); return; }
            } else if (Date.now() - t0 < 8000) { setTimeout(p, 200); return; }
            toast(tf("Could not open the settings of {0}. Open it from the Sites page.", host), "error");
        })();
    }
    function isPrivateIP(ip) {
        if (!ip) { return false; }
        if (ip.indexOf(":") >= 0) { var l = ip.toLowerCase(); return l === "::1" || l.indexOf("fc") === 0 || l.indexOf("fd") === 0 || l.indexOf("fe80") === 0; }
        var p = ip.split(".").map(Number);
        if (p.length !== 4) { return false; }
        return p[0] === 10 || p[0] === 127 || (p[0] === 192 && p[1] === 168) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || (p[0] === 169 && p[1] === 254);
    }
    var root, refs = {};

    /* ---------------------------------------------------------------- sheets (the kit drawer is a bottom sheet on a phone) */
    function sheet(title, build) {
        var drw = ZxUI.drawer({ title: title });
        drw.el.classList.add("ph-sheet");
        build(drw);
        return drw;
    }
    // A question in a bottom sheet. Resolves true only for the confirm button.
    function confirmSheet(o) {
        // a window wide enough for a side panel asks in a centred dialog instead (the kit dialog: Esc, focus loop, safe default)
        if (!isPhoneMode() && ZxUI.confirm) {
            return ZxUI.confirm({ title: o.title, message: o.message, body: o.extra, confirmLabel: o.confirmLabel, cancelLabel: o.cancelLabel, danger: !!o.danger }).then(function (r) { return !!r; });
        }
        return new Promise(function (resolve) {
            var done = false;
            var drw = ZxUI.drawer({ title: o.title, onClose: function () { if (!done) { done = true; resolve(false); } } });
            drw.el.classList.add("ph-sheet", "ph-sheet--confirm");
            drw.body.appendChild(el("p", "ph-sheet__text", o.message));
            if (o.extra) { drw.body.appendChild(o.extra); }
            var cancel = btn(o.cancelLabel || t("Cancel"), "zx-btn zx-btn--secondary ph-big", function () { done = true; drw.close(); resolve(false); });
            var ok = btn(o.confirmLabel, "zx-btn " + (o.danger ? "zx-btn--danger" : "zx-btn--primary") + " ph-big", function () { done = true; drw.close(); resolve(true); });
            drw.foot.appendChild(cancel); drw.foot.appendChild(ok);
            (o.danger ? cancel : ok).focus();
        });
    }

    /* ---------------------------------------------------------------- data */
    function getJSON(url) { return $.ajax({ url: url, dataType: "json", cache: false, timeout: 15000 }); }
    function matchUp(name, host) { return name === host || name.indexOf(host + " (upstream") === 0; }
    function siteState(s) {
        if (s.Disabled) { return "off"; }
        var ups = (S.glance && S.glance.Upstreams) || [];
        var mine = ups.filter(function (u) { return matchUp(u.Name || "", s.RootOrMatchingDomain); });
        if (mine.length && mine.every(function (u) { return !u.Online; })) { return "down"; }
        if (mine.length && mine.some(function (u) { return !u.Online; })) { return "partial"; }
        return mine.length ? "up" : "on";
    }
    var STATE_TEXT = { up: N_("Up"), down: N_("Down"), off: N_("Off"), on: N_("On"), partial: N_("Partly down") };

    function loadAll() {
        if (S.loading) { return; }
        S.loading = true;
        var calls = {
            glance: getJSON("/api/stats/glance"),
            sites: getJSON("/api/proxy/list?type=host"),
            blocked: getJSON("/api/blocked/list?since=24&limit=" + (S.mode === "desktop" ? 8 : 5))
        };
        var rootCall = getJSON("/api/proxy/list?type=root").then(function (r) { return r; }, function () { return null; });
        $.when(calls.glance, calls.sites, calls.blocked).done(function (g, s, b) {
            S.glance = g[0]; S.sites = Array.isArray(s[0]) ? s[0] : []; S.blocked = (b[0] && b[0].items) || [];
            S.offline = false; S.loaded = true;
            rootCall.then(function (r) { S.rootSite = r && r.RootOrMatchingDomain !== undefined ? r : null; render(); });
            render();
            loadReasons();
            resolveAllowOffers();
            loadProxyStatus();
        }).fail(function () {
            S.offline = true; render();
        }).always(function () { S.loading = false; });
        loadUpdate();
        loadExtras();
        loadNeeds();
    }
    function loadProxyStatus() {
        getJSON("/api/proxy/status").done(function (p) { var d = !!(p && p.Running === false); if (d !== S.proxyDown) { S.proxyDown = d; renderHealth(); renderNeeds(); } });
    }
    // Only a desktop window shows these, so a phone never asks. A failure (not allowed, not set up) just leaves them out.
    function quiet(url) { return $.ajax({ url: url, dataType: "json", cache: false, timeout: 8000, global: false }); }
    function loadExtras(minAgeMs) {
        if (minAgeMs && Date.now() - (S.extrasAt || 0) < minAgeMs) { return; }   // a window dragged back and forth does not ask again each time
        S.extrasAt = Date.now();
        quiet("/api/stats/summary?fast=true").done(function (d) { S.today = d && !d.error ? d : null; renderHealth(); renderTraffic(); }).fail(function () { S.today = null; renderHealth(); renderTraffic(); });
        if (S.mode !== "desktop") { return; }
        quiet("/api/cluster/dashboard").done(function (d) {
            S.cluster = d && !d.error && d.verdict ? { level: d.verdict.level, title: d.verdict.title || "", reason: d.verdict.reason || "" } : null;
            renderNeeds();
        }).fail(function () { S.cluster = null; renderNeeds(); });
        quiet("/api/stats/day24").done(function (d) { S.day24 = d && d.hours ? d : null; renderTraffic(); }).fail(function () { S.day24 = null; renderTraffic(); });
    }
    function loadReasons() {
        if (Object.keys(S.reasons).length) { return; }
        getJSON("/api/blocked/summary?since=24").done(function (s) {
            ((s && s.reasonInfo) || []).forEach(function (r) { S.reasons[r.key] = r.label; });
            renderBlocked();
        });
    }
    var UPDATE_KEY = "dunree.topbar.update";
    function verParts(v) { return String(v || "").replace(/^v/i, "").split(/[-+ ]/)[0].split(".").map(function (x) { return parseInt(x, 10) || 0; }); }
    // true when version a is newer than b (dotted numbers; anything unreadable counts as "different")
    function isNewer(a, b) {
        var x = verParts(a), y = verParts(b);
        for (var i = 0; i < Math.max(x.length, y.length); i++) { var d = (x[i] || 0) - (y[i] || 0); if (d !== 0) { return d > 0; } }
        return false;
    }
    function forgetStoredUpdate() { try { zxStore.remove(UPDATE_KEY); } catch (e) { /* storage blocked */ } if (window.ZxTopbar && ZxTopbar.clearUpdate) { ZxTopbar.clearUpdate(); } }
    // The version that runs now (asked once: it cannot change without a reload).
    function runningVersion() {
        if (S.running) { return $.Deferred().resolve(S.running).promise(); }
        return getJSON("/api/updater/info").then(function (info) {
            var c = info && info.current;
            S.running = (c && (c.tag || c.version)) || "";
            return S.running;
        }, function () { return ""; });
    }
    // The banner follows what the server knows (the cached release list, only when the daily check is on) or the last check made on
    // the Update page, but never a record that is not newer than the version that runs now (it is cleared then).
    function loadUpdate() {
        (window.ZxTopbar && ZxTopbar.badge ? ZxTopbar.badge() : getJSON("/api/updater/badge")).done(function (b) {
            if (b && b.auto_check) {
                if (b.update_available) { S.update = { latest: b.latest || "", current: b.current || "" }; }
                else { S.update = null; if (b.current) { S.running = b.current; } }
                renderUpdate(); return;
            }
            var stored = null;
            try { stored = JSON.parse(zxStore.get(UPDATE_KEY) || "null"); } catch (e) { stored = null; }
            if (!stored || !stored.available || !stored.latest) { S.update = null; renderUpdate(); return; }
            runningVersion().then(function (cur) {
                if (cur && !isNewer(stored.latest, cur)) { forgetStoredUpdate(); S.update = null; }
                else { S.update = { latest: stored.latest, current: cur || stored.host || "" }; }
                renderUpdate();
            });
        });
    }
    // The answer of "Check again" (GET /api/updater/check): shown now, and handed to the top bar like the Update page does.
    function applyCheck(res, quiet) {
        if (window.ZxTopbar && ZxTopbar.setUpdate) { ZxTopbar.setUpdate(res); }
        var tag = res && res.latest && res.latest.tag || "";
        var cur = res && res.current && (res.current.tag || res.current.version) || S.running || "";
        if (cur) { S.running = cur; }
        S.update = res && res.update_available && tag ? { latest: tag, current: cur } : null;
        renderUpdate();
        if (!S.update && !quiet) { toast(t("Dunree is up to date."), "success"); }
    }

    /* ---------------------------------------------------------------- keep the keyboard focus through a redraw */
    var FOCUS_CLASSES = ["zx-switch", "ph-limit", "ph-site__main", "ph-blk__block", "ph-blk__allow"];
    function describeFocus() {
        var a = document.activeElement;
        if (!a || a === document.body || !root || !root.contains(a)) { return null; }
        if (a.id) { return { id: a.id }; }
        var row = a.closest("[data-host], [data-seq]");
        if (!row) { return null; }
        var cls = FOCUS_CLASSES.filter(function (c) { return a.classList.contains(c); })[0];
        if (!cls) { return null; }
        return { host: row.getAttribute("data-host"), seq: row.getAttribute("data-seq"), cls: cls };
    }
    function restoreFocus(d) {
        if (!d) { return false; }
        var a = document.activeElement;
        if (a && a !== document.body && root.contains(a) && a.isConnected) { return false; }   // something already has it
        var n = null;
        if (d.id) { n = root.querySelector("#" + d.id); }
        else {
            var rows = root.querySelectorAll(d.host !== null ? "[data-host]" : "[data-seq]");
            for (var i = 0; i < rows.length && !n; i++) {
                if (d.host !== null ? rows[i].getAttribute("data-host") === d.host : rows[i].getAttribute("data-seq") === d.seq) { n = rows[i].querySelector("." + d.cls); }
            }
        }
        if (!n || n.disabled) { return false; }
        try { n.focus({ preventScroll: true }); } catch (e) { return false; }
        return true;
    }
    function keepFocus(fn) {
        var d = describeFocus(), pend = false;
        if (!d && S.pendingFocus) { d = S.pendingFocus; pend = true; }
        fn();
        if (restoreFocus(d) && pend) { S.pendingFocus = null; }
    }

    /* ---------------------------------------------------------------- health strip */
    function renderHealth() { keepFocus(drawHealth); }
    function drawHealth() {
        var box = refs.health; box.innerHTML = "";
        if (!S.loaded) { var sk = el("div", "ph-skel"); sk.appendChild(el("span", "zx-skeleton zx-skeleton--title")); sk.appendChild(el("span", "zx-skeleton zx-skeleton--text")); sk.appendChild(el("span", "zx-skeleton zx-skeleton--text")); box.appendChild(sk); return; }
        var on = S.sites.filter(function (s) { return !s.Disabled; });
        var down = on.filter(function (s) { return siteState(s) === "down" || siteState(s) === "partial"; });
        var up = on.length - down.length;
        // label first, then the number, then one short line of context
        function tile(label, num, sub, tone, onClick, id) {
            var b = el("button", "ph-tile ph-tile--" + tone); b.type = "button"; if (id) { b.id = id; }
            b.appendChild(el("span", "ph-tile__label", label));
            b.appendChild(el("span", "ph-tile__num", String(num)));
            if (sub) { var sp = el("span", "ph-tile__sub", sub); sp.title = sub; b.appendChild(sp); }
            b.addEventListener("click", onClick); return b;
        }
        var g = S.glance || {};
        var row = el("div", "ph-tiles");
        var reqs = S.today ? num(S.today.TotalRequest) : "-";
        row.appendChild(tile(t("Requests today"), reqs, S.today && S.today.ErrorRequest ? tf("{0} errors", num(S.today.ErrorRequest)) : "", "plain", function () { openTabById("stats"); }, "phTileReq"));
        row.appendChild(tile(t("Blocked"), num(g.BlockedToday || 0), t("today"), "plain", function () { scrollTo(refs.blockedHead); }, "phTileBlocked"));
        var slow = slowestSite();
        row.appendChild(tile(t("Slowest site"), slow ? slow.ms + " ms" : "-", slow ? slow.name : t("Not measured yet"), "plain", function () { openTabById("status"); }, "phTileSlow"));
        row.appendChild(tile(t("Sites up"), on.length ? up + " / " + on.length : "0", down.length ? tf("{0} not answering", down.length) : (on.length ? t("All answering") : t("No sites are turned on")), down.length ? "bad" : "ok", function () { S.problemsOnly = down.length > 0; renderSites(); scrollTo(refs.sitesHead); }, "phTileUp"));
        box.appendChild(row);
        var chips = el("div", "ph-chips");
        var certs = (S.glance && S.glance.CertsExpiring) || [];
        if (certs.length) { chips.appendChild(chip("warn", certs.length === 1 ? tf("1 certificate expires soon: {0}", certs[0].Name) : tf("{0} certificates expire soon", certs.length))); }
        if (S.proxyDown) { chips.appendChild(chip("bad", t("The proxy is not running"))); }
        if (chips.children.length) { box.appendChild(chips); }
    }
    // The slowest answer among the sites Dunree checks (the uptime monitor). No history is kept, so this is "now", not a 95th percentile.
    function slowestSite() {
        var best = null;
        ((S.glance && S.glance.Upstreams) || []).forEach(function (u) { if (u.Online && u.LatencyMs > 0 && (!best || u.LatencyMs > best.ms)) { best = { ms: Math.round(u.LatencyMs), name: String(u.Name || "").replace(/ \(upstream.*$/, "") }; } });
        return best;
    }
    var CLUSTER_TITLE = { ok: N_("Everything is working"), attention: N_("Working, but one thing needs you"), problem: N_("Visitors may not be reaching your site"), unknown: N_("Could not check just now") };
    function chip(tone, text) { var c = el("span", "ph-chip ph-chip--" + tone, text); return c; }
    function scrollTo(node) { if (node && node.scrollIntoView) { node.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }); } }


    /* ---------------------------------------------------------------- "Needs you": what would like attention, in plain words, each with one button */
    // The list is computed here from data the page already has plus two quiet reads (the security checks and, for admins, CrowdSec).
    // "Later" hides one item on this browser for a day (localStorage); nothing is changed on the server.
    var LATER_KEY = "zxHomeLater", LATER_MS = 24 * 3600 * 1000;
    function laterMap() { try { return JSON.parse(localStorage.getItem(LATER_KEY) || "{}") || {}; } catch (e) { return {}; } }
    function snooze(id) { var m = laterMap(); m[id] = Date.now() + LATER_MS; try { localStorage.setItem(LATER_KEY, JSON.stringify(m)); } catch (e) { /* private mode */ } }
    function loadNeeds(minAgeMs) {
        if (minAgeMs && Date.now() - (S.needsAt || 0) < minAgeMs) { return; }
        if (!minAgeMs && Date.now() - (S.needsAt || 0) < 20000) { return; }
        S.needsAt = Date.now();
        quiet("/api/security/posture").done(function (d) { S.posture = d && d.checks ? d : null; renderNeeds(); }).fail(function () { S.posture = null; renderNeeds(); });
        if (!isViewer()) {
            quiet("/api/proxy/ratelimit/local").done(function (d) { S.rateLocal = d && !d.error ? d : null; renderNeeds(); }).fail(function () { S.rateLocal = null; renderNeeds(); });
            quiet("/api/abuse/config").done(function (d) { S.abuseCfg = d && !d.error ? d : null; renderNeeds(); }).fail(function () { S.abuseCfg = null; renderNeeds(); });
            quiet("/api/crowdsec/status").done(function (d) { S.crowdsec = d && !d.error ? d : null; renderNeeds(); }).fail(function () { S.crowdsec = null; renderNeeds(); });
        }
    }
    // "7 of 7 host names have no matching certificate: a.lan, b.lan" -> head "7 of 7 host names ..." and the list kept for a tooltip
    function splitList(x) { var m = /^([^:]{8,}):\s+(\S.*,.*)$/.exec(String(x || "")); return m ? { head: m[1], list: m[2] } : { head: String(x || ""), list: "" }; }
    function firstSentence(x) { x = String(x || "").trim(); var m = /^(.+?[.!?])(\s|$)/.exec(x); return m ? m[1] : x; }
    function sentence(x) { x = String(x || "").trim(); return x ? x.charAt(0).toUpperCase() + x.slice(1) : x; }
    function computeNeeds() {
        var out = [];
        if (S.proxyDown) {
            out.push({ id: "proxy-down", tone: "bad", title: t("The proxy is not running"), body: t("Visitors cannot reach any site until it is started."), action: t("Open Status"), go: function () { openTabById("status"); } });
        }
        var on = S.sites.filter(function (x) { return !x.Disabled; });
        var down = on.filter(function (x) { var st = siteState(x); return st === "down" || st === "partial"; });
        if (down.length) {
            var names = down.slice(0, 3).map(function (x) { return x.RootOrMatchingDomain; }).join(", ") + (down.length > 3 ? ", ..." : "");
            out.push({ id: "sites-down", tone: "bad", title: down.length === 1 ? t("1 site is not answering") : tf("{0} sites are not answering", down.length), body: names, action: t("Show them"), go: function () { S.problemsOnly = true; renderSites(); scrollTo(refs.sitesHead); } });
        }
        var c = S.cluster;
        if (c && (c.level === "problem" || c.level === "attention")) {
            out.push({ id: "cluster-" + c.level, tone: c.level === "problem" ? "bad" : "warn", title: t(CLUSTER_TITLE[c.level]), body: c.reason ? t(c.reason) : t("Cluster and floating IP"), action: t("Open Cluster / HA"), go: function () { openTabById("cluster"); } });
        }
        var certs = (S.glance && S.glance.CertsExpiring) || [];
        if (certs.length) {
            out.push({ id: "certs-expiring", tone: "warn", title: certs.length === 1 ? tf("The certificate for {0} runs out soon", certs[0].Name) : tf("{0} certificates run out soon", certs.length), body: t("Renew them before visitors see a warning."), action: t("Open certificates"), go: function () { openTabById("cert"); } });
        }
        var rl = S.rateLocal;
        if (rl && rl.suggest === "enable" && !isViewer()) {
            out.push({ id: "ratelocal", tone: "warn", title: t("Your own network is being rate limited"), body: tf("{0} requests from your own computers were refused. Turn on 'Visitors on my own network skip rate limits' to stop that.", rl.refused),
                action: t("Turn it on"), go: function () {
                    $.cjax({ method: "POST", url: "/api/proxy/ratelimit/local", data: { enable: "true" }, success: function () { toast(t("Your own network now skips rate limits."), "success"); S.rateLocal = null; S.needsAt = 0; loadNeeds(); }, error: function () { toast(t("Could not change the setting."), "error"); } });
                } });
        }
        // Existing installs keep their detector settings. When rate limit hits (429) count toward an automatic ban, say so once and offer to stop it.
        var ab = S.abuseCfg;
        if (ab && ab.Enabled && ab.Detectors && ab.Detectors.rate_limited && ab.Detectors.rate_limited.Enabled && !isViewer()) {
            var allSites = ab.BanScope === "all";
            out.push({ id: "ratelimit-ban", tone: "warn",
                title: allSites ? t("Rate-limited visitors are banned on all your sites. Turn this off?") : t("Rate-limited visitors are banned automatically. Turn this off?"),
                body: allSites ? t("A visitor who only hit a rate limit on one site, such as your phone, is blocked on every site. Rate limits already slow visitors down without banning them.") : t("A visitor who keeps hitting a rate limit is banned from that site for a while. Rate limits already slow visitors down without banning them."),
                action: t("Turn it off"), go: function () {
                    $.getJSON("/api/abuse/config", function (c) {
                        if (!c || c.error || !c.Detectors || !c.Detectors.rate_limited) { toast(t("Could not change the setting."), "error"); return; }
                        c.Detectors.rate_limited.Enabled = false;
                        $.cjax({ method: "POST", url: "/api/abuse/setConfig", data: { config: JSON.stringify(c) }, success: function (d) {
                            if (d && d.error) { toast(d.error, "error"); return; }
                            toast(t("Rate limit hits no longer count toward a ban."), "success"); S.abuseCfg = null; S.needsAt = 0; loadNeeds();
                        }, error: function () { toast(t("Could not change the setting."), "error"); } });
                    }).fail(function () { toast(t("Could not change the setting."), "error"); });
                } });
        }
        var cs = S.crowdsec;
        if (cs && cs.enabled && cs.mode === "log") {
            var would = cs.today && cs.today.wouldBlock ? cs.today.wouldBlock : 0;
            out.push({ id: "crowdsec-watch", tone: "warn", title: t("CrowdSec is only watching"), body: would ? tf("It flagged {0} visitors today but is not blocking them yet. Start blocking when you are happy with what it flags.", would) : t("It is not blocking anyone yet. Start blocking when you are happy with what it flags."),
                action: t("Open CrowdSec"), go: function () { openTabById("seccenter"); setTimeout(function () { if (window.ZxSec) { window.ZxSec.go("crowdsec"); } }, 400); } });
        }
        var p = S.posture;
        if (p && p.checks && !isViewer()) {
            var skip = { "ops.updates": 1, "cert.expiry": certs.length ? 1 : 0, "ops.uptime": 1 };
            var list = p.checks.filter(function (k) { return (k.status === "fail" || k.status === "warn") && !skip[k.id] && k.remediation; });
            list.sort(function (a, b) { return (b.status === "fail") - (a.status === "fail") || (b.lostPoints || 0) - (a.lostPoints || 0); });
            list.forEach(function (k) {
                var r = k.remediation || {}, sp = splitList(k.evidence && k.evidence[0] ? k.evidence[0] : k.title), ev = sentence(sp.head);
                var item = { id: "posture-" + k.id, tone: k.status === "fail" ? "bad" : "warn", title: ev, tip: sp.list, body: firstSentence(k.why || r.hint || "") };
                if (r.page) { item.action = t(r.label || "Open"); item.go = function () { openTabById(r.page); }; }
                else if (r.href) { item.action = t(r.label || "Open"); item.go = function () { window.open(r.href, "_blank", "noopener"); }; item.newTab = true; }
                else if (r.hint) { item.body = firstSentence(k.why || "") + (k.why ? " " : "") + firstSentence(r.hint); }
                out.push(item);
            });
        }
        // red before amber; inside a tone the order above stays
        return out.map(function (n, i) { n.i = i; return n; }).sort(function (a, b) { return ((b.tone === "bad") - (a.tone === "bad")) || (a.i - b.i); });
    }
    function renderNeeds() { keepFocus(drawNeeds); }
    function drawNeeds() {
        var sec = refs.needs, list = refs.needsList; if (!sec || !list) { return; }
        var head = refs.headline, sub = refs.headSub;
        if (!S.loaded) { if (head) { head.textContent = t("Checking..."); } if (sub) { sub.textContent = ""; } sec.hidden = true; return; }
        var later = laterMap(), now = Date.now();
        var all = computeNeeds();
        var items = all.filter(function (n) { return !(later[n.id] > now); });
        var hidden = all.length - items.length;
        var bad = items.filter(function (n) { return n.tone === "bad"; }).length;
        if (head) {
            if (S.proxyDown) { head.textContent = t("The proxy is not running."); }
            else if (bad) { head.textContent = t("Something needs you now."); }
            else if (items.length) { head.textContent = items.length === 1 ? t("One thing needs a look.") : tf("{0} things need a look.", items.length); }
            else { head.textContent = t("Everything is running."); }
        }
        if (sub) {
            sub.textContent = !items.length ? (hidden ? tf("Nothing new. {0} reminders are set to Later.", hidden) : t("Nothing needs your attention."))
                : (bad ? t("Start with the red items.") : (items.length === 1 ? t("One thing would like your attention. Nothing is broken.") : tf("{0} things would like your attention. Nothing is broken.", items.length)));
        }
        list.innerHTML = "";
        sec.hidden = !items.length;
        var shown = S.needsAll ? items : items.slice(0, S.mode === "phone" ? 3 : 2);
        shown.forEach(function (n, i) {
            var li = el("li", "ph-need ph-need--" + n.tone);
            li.setAttribute("data-need", n.id);
            li.appendChild(el("span", "ph-need__num", String(i + 1)));
            var main = el("div", "ph-need__main");
            var tp = el("p", "ph-need__title", n.title); if (n.tip) { tp.title = n.tip; tp.className += " ph-need__title--list"; } main.appendChild(tp);
            if (n.body) { main.appendChild(el("p", "ph-need__body", n.body)); }
            li.appendChild(main);
            var acts = el("div", "ph-need__acts");
            if (n.go) {
                var b = btn(n.action, "zx-btn zx-btn--primary ph-need__btn", n.go);
                if (n.newTab) { b.title = t("Opens in a new tab"); }
                acts.appendChild(b);
            }
            var lb = btn(t("Later"), "zx-btn zx-btn--ghost ph-need__later", function () { snooze(n.id); renderNeeds(); });
            lb.title = t("Hide this on this browser for a day");
            acts.appendChild(lb);
            li.appendChild(acts);
            list.appendChild(li);
        });
        var foot = refs.needsFoot, more = refs.needsMore;
        var extra = items.length - (S.mode === "phone" ? 3 : 2);
        if (foot && more) {
            foot.hidden = extra <= 0;
            more.textContent = S.needsAll ? t("Show fewer") : tf("Show {0} more", extra);
        }
    }

    /* ---------------------------------------------------------------- update banner and sheet */
    function renderUpdate() { keepFocus(drawUpdate); }
    function drawUpdate() {
        var box = refs.update; box.innerHTML = "";
        if (isViewer() || !S.update) { box.hidden = true; return; }
        box.hidden = false;
        var main = el("div", "ph-update__main");
        main.appendChild(el("b", "ph-update__title", tf("Dunree {0} is available", S.update.latest.replace(/^v/, ""))));
        main.appendChild(el("span", "ph-update__sub", t("A new version is ready to install.")));
        box.appendChild(main);
        if (S.mode === "desktop") {
            // what will happen, in order (the same circles the Update page and the progress panel show); nothing is running yet
            var preview = el("ol", "up-steps ph-update__steps"); preview.setAttribute("aria-label", t("What the update does"));
            ZxUpdateSteps.render(preview, { op: "app", state: "idle", stage: "" }, true);
            Array.prototype.forEach.call(preview.querySelectorAll(".is-current"), function (li) { li.classList.remove("is-current"); li.removeAttribute("aria-current"); });
            box.appendChild(preview);
        }
        var act = el("div", "ph-update__act");
        var go = btn(t("Update now"), "zx-btn zx-btn--primary ph-big", openUpdateSheet); go.id = "phUpdateNow";
        var chk = btn(t("Check again"), "zx-btn zx-btn--ghost", function () {
            chk.disabled = true;
            getJSON("/api/updater/check?force=true").done(function (d) {
                chk.disabled = false;
                if (d && d.unavailable) { if (d.result) { applyCheck(d.result, true); } toast(t("Dunree could not reach the update server just now. Your version is fine; try again in a few minutes."), "info"); return; }
                applyCheck(d && d.result);
            }).fail(function () { chk.disabled = false; toast(t("Dunree could not reach the update server just now. Your version is fine; try again in a few minutes."), "info"); });
        });
        chk.id = "phUpdateCheck"; act.appendChild(go); act.appendChild(chk); box.appendChild(act);
    }

    function openUpdateSheet() {
        var drw = ZxUI.drawer({ title: t("Update Dunree") });
        drw.el.classList.add("ph-sheet", "ph-sheet--full");
        var body = drw.body, foot = drw.foot;
        var stopSk = ZxUI.skeleton(body, { lines: 4, title: true });
        getJSON("/api/updater/info").done(function (info) {
            stopSk();
            if (!drw.isOpen()) { return; }
            var pre = info.preflight || {}, cur = (info.current && (info.current.version || info.current.tag)) || S.update.current || "";
            var facts = el("dl", "ph-facts");
            function fact(k, v) { facts.appendChild(el("dt", "", k)); facts.appendChild(el("dd", "", v)); }
            fact(t("Running now"), String(cur || "-"));
            fact(t("New version"), (S.update && S.update.latest) || "-");
            body.appendChild(facts);
            var link = el("a", "ph-link", t("Read the release notes")); link.href = "#updater"; link.addEventListener("click", function () { drw.close(); openTabById("updater"); });
            body.appendChild(link);
            var blocked = pre.app_blocked || pre.AppBlocked || "";
            if (blocked) {
                var c = el("div", "zx-callout zx-callout--warn"); var cb = el("div", "zx-callout__body", String(blocked)); c.appendChild(cb); body.appendChild(c);
            }
            var bk = el("label", "ph-switchrow");
            var cb2 = el("input", "zx-switch"); cb2.type = "checkbox"; cb2.id = "phBackup"; cb2.checked = !info.settings || info.settings.backup_first !== false;
            var tx = el("span", "ph-switchrow__t"); tx.appendChild(el("b", "", t("Back up first"))); tx.appendChild(el("span", "", t("Saves your settings before the update, so you can go back.")));
            bk.appendChild(tx); bk.appendChild(cb2); body.appendChild(bk);
            var go = btn(t("Update now"), "zx-btn zx-btn--primary ph-big ph-full", null); go.id = "phUpdateGo";
            if (blocked) { go.disabled = true; }
            go.addEventListener("click", function () {
                var backup = cb2.checked;
                // the question is a second sheet (one sheet at a time), so the progress then gets a sheet of its own
                confirmSheet({ title: t("Update Dunree?"), message: t("Dunree will restart for a few seconds. You can keep this screen open."), confirmLabel: t("Update"), cancelLabel: t("Cancel") }).then(function (yes) {
                    if (yes) { openProgressSheet(backup); } else if (isPhoneMode()) { openUpdateSheet(); }
                });
            });
            foot.appendChild(go);
        }).fail(function (x) { stopSk(); body.appendChild(el("p", "ph-sheet__text", errText(x))); });
    }

    function openProgressSheet(backup) {
        var drw = ZxUI.drawer({ title: t("Updating Dunree") });
        drw.el.classList.add("ph-sheet", "ph-sheet--full");
        var prog = el("div", "ph-progress");
        var steps = el("ol", "up-steps up-steps--vertical"); steps.id = "phSteps";
        var msg = el("p", "ph-progress__msg"); msg.id = "phProgressMsg"; msg.setAttribute("role", "status");
        prog.appendChild(steps); prog.appendChild(msg); drw.body.appendChild(prog);
        runUpdate(drw, { backup: backup, steps: steps, msg: msg, prog: prog, go: null, foot: drw.foot });
    }

    function runUpdate(drw, ui) {
        ui.prog.hidden = false;
        var wake = null;
        try { if (navigator.wakeLock && window.isSecureContext) { navigator.wakeLock.request("screen").then(function (w) { wake = w; S.wake = w; }, function () {}); } } catch (e) { /* optional */ }
        function release() { try { if (wake) { wake.release(); } } catch (e) { /* ignore */ } wake = null; S.wake = null; }
        var st0 = { op: "app", state: "running", stage: "Preflight checks" };
        ZxUpdateSteps.render(ui.steps, st0, ui.backup);
        ui.msg.textContent = t("Starting...");
        $.cjax({ method: "POST", url: "/api/updater/start", data: { action: "app", backup: ui.backup ? "true" : "false", confirm: "true" }, success: function () { poll(0, false); },
            error: function (x) { release(); ui.msg.textContent = errText(x); finishButtons(ui); } });
        var restartedFrom = null;
        function poll(failures, sawRunning) {
            $.ajax({ url: "/api/updater/status", method: "GET", timeout: 4000, cache: false, dataType: "json", success: function (st) {
                if (st.state === "running" || st.state === "restarting") {
                    ZxUpdateSteps.render(ui.steps, st, ui.backup);
                    ui.msg.textContent = st.state === "restarting" ? t("Restarting... this takes a few seconds") : (st.stage || t("Working..."));
                    setTimeout(function () { poll(0, true); }, 1500); return;
                }
                if (st.state === "failed") {
                    release();
                    ZxUpdateSteps.render(ui.steps, st, ui.backup);
                    ui.msg.textContent = st.error || t("The update failed. Dunree is still running the old version.");
                    if (!restartedFrom) { offerRollback(ui); }
                    finishButtons(ui); return;
                }
                // idle (or done) after it ran: Dunree restarted into the new version
                if (sawRunning || failures > 0 || st.state === "done") {
                    release();
                    ZxUpdateSteps.render(ui.steps, { op: "app", state: "done", stage: "Done" }, ui.backup);
                    forgetStoredUpdate(); S.update = null;   // the record of the older check is obsolete now
                    getJSON("/api/updater/info").always(function (info) {
                        var v = info && info.current && (info.current.version || info.current.tag);
                        ui.msg.textContent = v ? tf("Updated to {0}", String(v).replace(/^v/, "")) : t("Updated");
                        setTimeout(function () { location.reload(); }, 2000);
                    });
                    return;
                }
                setTimeout(function () { poll(failures, sawRunning); }, 1500);
            }, error: function () {
                // the server is restarting: not an error, keep asking
                ZxUpdateSteps.render(ui.steps, { op: "app", state: "restarting", stage: "Restarting" }, ui.backup);
                ui.msg.textContent = t("Restarting... this takes a few seconds");
                setTimeout(function () { poll(failures + 1, true); }, 1500);
            } });
        }
    }
    function finishButtons(ui) {
        if (!ui.foot.querySelector(".ph-close")) { ui.foot.appendChild(btn(t("Close"), "zx-btn zx-btn--secondary ph-big ph-full ph-close", function () { ui.foot.closest(".zx-drawer").querySelector(".zx-drawer__close").click(); })); }
    }
    function offerRollback(ui) {
        getJSON("/api/updater/info").done(function (info) {
            var p = info.preflight || {};
            if (!(p.rollback_available || p.RollbackAvailable)) { return; }
            var rb = btn(t("Roll back"), "zx-btn zx-btn--secondary ph-big ph-full", function () {
                $.cjax({ method: "POST", url: "/api/updater/rollback", data: { confirm: "true" }, success: function () { ui.msg.textContent = t("Restarting... this takes a few seconds"); setTimeout(function () { location.reload(); }, 6000); }, error: function (x) { ui.msg.textContent = errText(x); } });
            });
            ui.foot.appendChild(rb);
        });
    }

    /* ---------------------------------------------------------------- sites */
    function visibleSites() {
        var q = S.filter.trim().toLowerCase();
        return S.sites.filter(function (s) {
            if (q && s.RootOrMatchingDomain.toLowerCase().indexOf(q) < 0) { return false; }
            if (S.problemsOnly) { var st = siteState(s); return st === "down" || st === "partial"; }
            return true;
        });
    }
    // A redraw (the 30 s poll) replaces S.sites with new objects, while a popover, sheet or dialog still holds the old one.
    // A change is applied to both, so what was saved is what the row shows.
    function patchSite(s, fn) {
        fn(s);
        var host = s.RootOrMatchingDomain;
        S.sites.forEach(function (c) { if (c !== s && c.RootOrMatchingDomain === host) { fn(c); } });
    }
    function limitLabel(s) { return s.RequireRateLimit ? tf("{0}/s", s.RateLimit) : t("No limit"); }

    function renderSites() { keepFocus(drawSites); }
    function drawSites() {
        var list = refs.siteList; list.innerHTML = "";
        refs.sitesFilterNote.hidden = !S.problemsOnly;
        var all = root.querySelector("#phSitesAll"); if (all) { all.textContent = S.sites.length ? tf("All {0}", S.sites.length) : t("All sites"); }
        if (!S.loaded) { for (var i = 0; i < 3; i++) { var sk = el("div", "ph-card ph-card--skel"); sk.appendChild(el("span", "zx-skeleton zx-skeleton--text")); list.appendChild(sk); } return; }
        var items = visibleSites();
        var withRoot = !S.filter.trim() && !S.problemsOnly && S.rootSite;
        if (!items.length && !withRoot) {
            list.appendChild(el("p", "ph-empty", S.sites.length ? t("No site matches.") : (isPhoneMode() ? t("No sites yet. Add one on a computer.") : t("No sites yet. Add one on the Sites page."))));
            return;
        }
        if (S.mode === "desktop") {
            var capped = !S.filter.trim() && !S.problemsOnly && !S.sitesAll && items.length > DESK_SITES;
            list.appendChild(siteTable(capped ? items.slice(0, DESK_SITES) : items, withRoot ? S.rootSite : null));
            if (capped) {
                var more = btn(tf("Show all {0} sites", items.length), "ph-linkbtn", function () { S.sitesAll = true; renderSites(); }); list.appendChild(more);
            }
            return;
        }
        items.forEach(function (s) { list.appendChild(siteCard(s)); });
        if (withRoot) { list.appendChild(rootCard(S.rootSite)); }
    }
    // The pieces a card and a table row share: the limit button and the on / off switch.
    function limitButton(s) {
        var host = s.RootOrMatchingDomain;
        var lim = btn(limitLabel(s), "ph-limit", function () { openLimit(s, lim); });
        lim.setAttribute("aria-label", tf("{0}: limit requests, now {1}", host, limitLabel(s)));
        lim.classList.add("ph-limit--" + (s.RequireRateLimit ? "on" : "off"));
        if (isViewer()) { lim.disabled = true; }
        return lim;
    }
    function switchLabel(s) {
        var host = s.RootOrMatchingDomain;
        var sw = el("label", "ph-switch");
        var cb = el("input", "zx-switch"); cb.type = "checkbox"; cb.checked = !s.Disabled; cb.disabled = isViewer() || !!S.busyToggle[host];
        cb.setAttribute("aria-label", tf("{0}: turn on or off", host));
        cb.addEventListener("change", function () { toggleSite(s, cb); });
        sw.appendChild(cb);
        return sw;
    }
    // Desktop: the sites as a table. Same data, same switch (with the same question before turning off), same limit editor.
    function originsOf(s) { return (s.ActiveOrigins || []).map(function (x) { return x.OriginIpOrDomain; }).filter(Boolean).join(", "); }
    var DESK_SITES = 8;   // the Home card is a short list; the Sites page has them all
    function siteTable(items, root) {
        var wrap = el("div", "ph-tablewrap");
        var tb = el("table", "zx-table ph-table");
        tb.appendChild(el("caption", "zx-sr-only", t("Sites")));
        var hr = el("tr");
        [[t("Site"), "ph-col-site"], [t("Answers in"), "ph-col-ms"], [t("Limit per second"), "ph-col-lim"], [t("On"), "ph-col-sw"]].forEach(function (c) { var th = el("th", c[1], c[0]); th.scope = "col"; hr.appendChild(th); });
        var hd = el("thead"); hd.appendChild(hr); tb.appendChild(hd);
        var body = el("tbody");
        var ups = (S.glance && S.glance.Upstreams) || [];
        items.forEach(function (s) {
            var host = s.RootOrMatchingDomain, st = siteState(s);
            var tr = el("tr", s.Disabled ? "is-off" : ""); tr.setAttribute("data-host", host);
            var c1 = el("td", "ph-col-site");
            var main = el("button", "ph-site__main ph-site__main--row"); main.type = "button"; main.setAttribute("aria-label", tf("{0}: open details", host));
            main.appendChild(dot(st));
            main.appendChild(el("span", "ph-site__name", host));
            main.appendChild(el("span", "zx-sr-only", t(STATE_TEXT[st])));
            main.title = t(STATE_TEXT[st]);
            main.addEventListener("click", function () { openSiteSheet(s); });
            c1.appendChild(main); tr.appendChild(c1);
            var lat = ups.filter(function (u) { return matchUp(u.Name || "", host) && u.Online && u.LatencyMs > 0; }).map(function (u) { return u.LatencyMs; });
            tr.appendChild(el("td", "ph-col-ms", lat.length ? Math.round(Math.max.apply(null, lat)) + " ms" : "-"));
            var c4 = el("td", "ph-col-lim"); c4.appendChild(limitButton(s)); tr.appendChild(c4);
            var c5 = el("td", "ph-col-sw"); c5.appendChild(switchLabel(s)); tr.appendChild(c5);
            if (isViewer()) { tr.title = t("Your account is read-only."); }
            body.appendChild(tr);
        });
        if (root) {
            var rr = el("tr", "ph-row--root");
            var rc = el("td"); rc.colSpan = 3;
            var rb = el("button", "ph-site__main"); rb.type = "button";
            rb.appendChild(el("span", "ph-site__name", t("Default site")));
            rb.appendChild(el("span", "ph-site__state", t("Answers requests for unknown names. It cannot be turned off.")));
            rb.addEventListener("click", function () { openTabById("setroot"); });
            rc.appendChild(rb); rr.appendChild(rc); body.appendChild(rr);
        }
        tb.appendChild(body); wrap.appendChild(tb);
        return wrap;
    }
    function dot(state) { var d = el("span", "ph-dot ph-dot--" + state); d.setAttribute("aria-hidden", "true"); return d; }
    function siteCard(s) {
        var host = s.RootOrMatchingDomain, st = siteState(s);
        var card = el("article", "ph-card ph-site" + (s.Disabled ? " is-off" : ""));
        card.setAttribute("data-host", host);
        var main = el("button", "ph-site__main"); main.type = "button";
        main.setAttribute("aria-label", tf("{0}: open details", host));
        main.appendChild(el("span", "ph-site__name", host));
        var meta = el("span", "ph-site__meta");
        meta.appendChild(dot(st)); meta.appendChild(el("span", "ph-site__state", t(STATE_TEXT[st])));
        main.appendChild(meta);
        main.addEventListener("click", function () { openSiteSheet(s); });
        card.appendChild(main);
        card.appendChild(limitButton(s));
        card.appendChild(switchLabel(s));
        if (isViewer()) { card.title = t("Your account is read-only."); }
        return card;
    }
    function rootCard(r) {
        var card = el("article", "ph-card ph-site ph-site--root");
        var main = el("button", "ph-site__main"); main.type = "button";
        main.appendChild(el("span", "ph-site__name", t("Default site")));
        var meta = el("span", "ph-site__meta"); meta.appendChild(el("span", "ph-site__state", t("Answers requests for unknown names. It cannot be turned off.")));
        main.appendChild(meta);
        main.addEventListener("click", function () { openTabById("setroot"); });
        card.appendChild(main);
        return card;
    }
    function toggleSite(s, cb) {
        var host = s.RootOrMatchingDomain, want = cb.checked;
        function revert(msg) { cb.checked = !want; patchSite(s, function (x) { x.Disabled = want ? true : false; }); S.busyToggle[host] = false; cb.disabled = isViewer(); renderSites(); renderHealth(); S.pendingFocus = null; if (msg) { toast(msg, "error"); } }
        function send() {
            S.pendingFocus = describeFocus();   // a disabled switch drops the focus; it comes back with the redraw
            S.busyToggle[host] = true; cb.disabled = true;
            patchSite(s, function (x) { x.Disabled = !want; }); renderHealth();   // optimistic
            $.cjax({ method: "POST", url: "/api/proxy/toggle", data: { ep: host, enable: want ? "true" : "false" }, dataType: "json", success: function (d) {
                if (d && d.error) { revert(d.error); return; }
                S.busyToggle[host] = false; renderSites(); renderHealth(); S.pendingFocus = null;
                toast(want ? tf("{0} is on", host) : tf("{0} is off", host), "success");
            }, error: function (x) { revert(errText(x)); } });
        }
        if (!want) {
            cb.checked = true;   // stays on until the person confirms
            confirmSheet({ title: tf("Turn off {0}?", host), message: t("Visitors will see an error until you turn it back on."), confirmLabel: t("Turn off"), danger: true }).then(function (yes) {
                if (!yes) { cb.checked = true; return; }
                cb.checked = false; send();
            });
        } else { send(); }
    }

    function openSiteSheet(s) {
        var host = s.RootOrMatchingDomain, st = siteState(s);
        sheet(host, function (drw) {
            var meta = el("p", "ph-sheet__text"); meta.appendChild(dot(st)); meta.appendChild(document.createTextNode(" " + t(STATE_TEXT[st])));
            drw.body.appendChild(meta);
            var list = el("dl", "ph-facts");
            list.appendChild(el("dt", "", t("Limit per second"))); list.appendChild(el("dd", "", limitLabel(s) + (s.RequireRateLimit && s.RateLimitDryRun ? " (" + t("test run") + ")" : "")));
            var o = (s.ActiveOrigins || []).map(function (x) { return x.OriginIpOrDomain; }).filter(Boolean);
            if (o.length) { list.appendChild(el("dt", "", t("Sends visitors to"))); list.appendChild(el("dd", "ph-wrap", o.join(", "))); }
            drw.body.appendChild(list);
            var lim = btn(t("Change the limit"), "zx-btn zx-btn--primary ph-big ph-full", function () { drw.close(); openLimitSheet(s); }); lim.disabled = isViewer();
            drw.foot.appendChild(lim);
            drw.foot.appendChild(btn(t("Edit all settings"), "zx-btn zx-btn--secondary ph-big ph-full", function () {
                drw.close(); openSiteEditor(host);
            }));
            if (isViewer()) { drw.body.appendChild(el("p", "ph-note", t("Your account is read-only."))); }
        });
    }

    /* ---------------------------------------------------------------- quick rate limit */
    // A window with a mouse and room opens the editor beside the button (a popover); a phone, or a touch screen, gets the sheet / side panel.
    function openLimit(s, anchor) {
        if (!isPhoneMode() && finePointer() && anchor && anchor.isConnected) { openLimitPopover(s, anchor); } else { openLimitSheet(s); }
    }
    function openLimitSheet(s) {
        var drw = ZxUI.drawer({ title: s.RootOrMatchingDomain });
        drw.el.classList.add("ph-sheet", "ph-sheet--limit");
        buildLimitForm(s, drw.body, drw.foot, function () { drw.close(); });
        drw.foot.classList.add("ph-foot--limit");
        // the keyboard must not cover the Save button: the sheet follows the visible part of the screen
        keepAboveKeyboard(drw.el);
    }
    function closePopover() {
        var p = S.pop; if (!p) { return; }
        S.pop = null;
        document.removeEventListener("keydown", p.onKey, true); document.removeEventListener("mousedown", p.onDown, true);
        window.removeEventListener("resize", p.place); window.removeEventListener("scroll", p.place, true);
        if (p.el.parentNode) { p.el.parentNode.removeChild(p.el); }
        if (p.focusBack) { var a = anchorFor(p.host); if (a) { try { a.focus({ preventScroll: true }); } catch (e) { /* gone */ } } }
    }
    function anchorFor(host) { var rows = root ? root.querySelectorAll("[data-host]") : []; for (var i = 0; i < rows.length; i++) { if (rows[i].getAttribute("data-host") === host) { return rows[i].querySelector(".ph-limit"); } } return null; }
    function openLimitPopover(s, anchor) {
        closePopover();
        var host = s.RootOrMatchingDomain;
        var pop = el("div", "ph-pop ph-pop--limit"); pop.setAttribute("role", "dialog"); pop.setAttribute("aria-label", host); pop.tabIndex = -1;
        var head = el("div", "ph-pop__head"); head.appendChild(el("b", "ph-pop__title", host));
        var x = btn("", "zx-btn zx-btn--ghost zx-btn--icon ph-pop__close", function () { closePopover(); }); x.setAttribute("aria-label", t("Close")); x.innerHTML = "<i class=\"times icon\" aria-hidden=\"true\"></i>";
        head.appendChild(x); pop.appendChild(head);
        var body = el("div", "ph-pop__body"), foot = el("div", "ph-pop__foot ph-foot--limit"); pop.appendChild(body); pop.appendChild(foot);
        document.body.appendChild(pop);
        var rec = { el: pop, host: host, focusBack: true };
        function place() {
            var a = anchor.isConnected ? anchor : anchorFor(host);
            if (!a) { closePopover(); return; }
            anchor = a;
            var r = a.getBoundingClientRect(), pw = pop.offsetWidth, ph = pop.offsetHeight, vw = document.documentElement.clientWidth, vh = window.innerHeight;
            var left = Math.min(Math.max(8, r.right - pw), vw - pw - 8);
            var top = r.bottom + 6; if (top + ph > vh - 8 && r.top - 6 - ph >= 8) { top = r.top - 6 - ph; }
            top = Math.max(8, Math.min(top, vh - 8 - ph));   // never below the window: Save stays reachable
            pop.style.left = left + "px"; pop.style.top = top + "px";
        }
        rec.place = place;
        rec.onKey = function (e) {
            if (e.key === "Escape" && !document.querySelector(".zx-dialog-backdrop")) { e.preventDefault(); e.stopPropagation(); closePopover(); }
        };
        rec.onDown = function (e) { if (!pop.contains(e.target) && !(anchor && anchor.contains(e.target)) && !document.querySelector(".zx-dialog-backdrop")) { rec.focusBack = false; closePopover(); } };
        S.pop = rec;
        document.addEventListener("keydown", rec.onKey, true); document.addEventListener("mousedown", rec.onDown, true);
        window.addEventListener("resize", place); window.addEventListener("scroll", place, true);
        buildLimitForm(s, body, foot, closePopover);
        place();
        var first = pop.querySelector("#phLimitNum:not(:disabled), #phLimitOn"); (first || pop).focus();
    }
    // The form itself (switch, number with steps and presets, burst, test run, Save). `close` closes whatever holds it.
    function buildLimitForm(s, body, foot, close) {
        var host = s.RootOrMatchingDomain;
        var orig = { on: !!s.RequireRateLimit, n: s.RateLimit > 0 ? s.RateLimit : 100, burst: s.RateLimitBurst || 0, dry: !!s.RateLimitDryRun };
        var swRow = el("label", "ph-switchrow");
        var swT = el("span", "ph-switchrow__t"); swT.appendChild(el("b", "", t("Limit requests"))); swT.appendChild(el("span", "", t("Slows down anyone who asks for too much, so one visitor cannot overload this site.")));
        var swIn = el("input", "zx-switch"); swIn.type = "checkbox"; swIn.checked = orig.on; swIn.id = "phLimitOn";
        swRow.appendChild(swT); swRow.appendChild(swIn); body.appendChild(swRow);

        var fld = el("div", "ph-field");
        var lab = el("label", "ph-field__label", t("Limit per second")); lab.setAttribute("for", "phLimitNum");
        if (window.ZxHelp) { lab.appendChild(ZxHelp.button("rate-limiting#rate", t("What are requests per second?"))); }
        var hint = el("p", "ph-field__hint", t("How many requests one visitor can make per second"));
        var row = el("div", "ph-stepper");
        var inp = el("input", "zx-input ph-stepper__in"); inp.type = "text"; inp.id = "phLimitNum"; inp.inputMode = "numeric"; inp.setAttribute("pattern", "[0-9]*"); inp.autocomplete = "off"; inp.value = String(orig.n);
        inp.setAttribute("aria-describedby", "phLimitErr");
        // a preset or a step means "use this limit": the switch follows, so Save never says "saved" for a limit that stays off
        function turnOn() { if (!swIn.checked) { swIn.checked = true; inp.disabled = false; } }
        function step(d) { return btn((d > 0 ? "+" : "−") + Math.abs(d), "zx-btn zx-btn--secondary ph-step", function () { var v = parseInt(inp.value, 10); v = isNaN(v) ? 0 : v; inp.value = String(Math.max(1, Math.min(MAX_RATE, v + d))); turnOn(); validate(); }); }
        [-10, -1].forEach(function (d) { row.appendChild(step(d)); });
        row.appendChild(inp);
        [1, 10].forEach(function (d) { row.appendChild(step(d)); });
        var err = el("p", "ph-field__err"); err.id = "phLimitErr"; err.setAttribute("role", "alert");
        var chips = el("div", "ph-quick");
        [10, 50, 100, 500].forEach(function (n) { chips.appendChild(btn(String(n), "zx-btn zx-btn--secondary ph-quick__chip", function () { inp.value = String(n); turnOn(); validate(); })); });
        fld.appendChild(lab); fld.appendChild(hint); fld.appendChild(row); fld.appendChild(chips); fld.appendChild(err);
        body.appendChild(fld);

        var more = el("details", "zx-disclosure ph-more"); more.appendChild(el("summary", "", t("More")));
        var mb = el("div", "zx-disclosure__body");
        var bl = el("label", "ph-field__label", t("Burst (extra requests allowed at once)")); bl.setAttribute("for", "phBurst");
        if (window.ZxHelp) { bl.appendChild(ZxHelp.button("rate-limiting#burst", t("What does burst mean?"))); }
        var burst = el("input", "zx-input"); burst.type = "text"; burst.id = "phBurst"; burst.inputMode = "numeric"; burst.setAttribute("pattern", "[0-9]*"); burst.value = String(orig.burst);
        var dryRow = el("label", "ph-switchrow");
        var dryT = el("span", "ph-switchrow__t"); dryT.appendChild(el("b", "", t("Test run (count but do not block)"))); dryT.appendChild(el("span", "", t("Dunree only counts how often the limit would apply. Nobody is blocked.")));
        if (window.ZxHelp) { dryT.firstChild.appendChild(ZxHelp.button("rate-limiting#dry-run", t("What is a dry run?"))); }
        var dry = el("input", "zx-switch"); dry.type = "checkbox"; dry.checked = orig.dry; dry.id = "phLimitDry";
        dryRow.appendChild(dryT); dryRow.appendChild(dry);
        mb.appendChild(bl); mb.appendChild(burst); mb.appendChild(dryRow); more.appendChild(mb); body.appendChild(more);
        if (isViewer()) { body.appendChild(el("p", "ph-note", t("Your account is read-only."))); }

        var save = btn(t("Save"), "zx-btn zx-btn--primary ph-big ph-full", null); save.id = "phLimitSave";
        var cancel = btn(t("Cancel"), "zx-btn zx-btn--secondary ph-big ph-full", function () { close(); });
        foot.appendChild(cancel); foot.appendChild(save);

        function parse(v) { return /^\d+$/.test(String(v).trim()) ? parseInt(v, 10) : NaN; }
        function validate() {
            var msg = "";
            if (swIn.checked) {
                var n = parse(inp.value);
                if (isNaN(n)) { msg = t("Enter a whole number, for example 100."); }
                else if (n < 1) { msg = t("The limit must be at least 1 request per second."); }
                else if (n > MAX_RATE) { msg = t("The limit can be 1000000 requests per second at most."); }
            }
            var b = parse(burst.value || "0");
            if (!msg && isNaN(b)) { msg = t("Burst must be a whole number, or 0."); }
            err.textContent = msg; inp.setAttribute("aria-invalid", msg ? "true" : "false");
            save.disabled = !!msg || isViewer();
            return !msg;
        }
        [inp, burst].forEach(function (i) { i.addEventListener("input", validate); });
        swIn.addEventListener("change", function () { inp.disabled = !swIn.checked; validate(); });
        inp.disabled = !swIn.checked;
        validate();
        save.addEventListener("click", function () {
            if (!validate()) { return; }
            var data = { rootname: host, rate: swIn.checked ? "true" : "false" };
            if (swIn.checked) { data.ratenum = String(parse(inp.value)); }
            var b = parse(burst.value || "0");
            if (b !== orig.burst) { data.rateburst = String(b); }
            if (dry.checked !== orig.dry) { data.ratedry = dry.checked ? "true" : "false"; }
            ZxUI.setLoading(save, true);
            $.cjax({ method: "POST", url: "/api/proxy/edit", data: data, dataType: "json", success: function (d) {
                ZxUI.setLoading(save, false);
                if (d && d.error) { err.textContent = d.error; return; }
                var on = swIn.checked, n = parse(inp.value), dr = dry.checked;
                patchSite(s, function (x) { x.RequireRateLimit = on; if (on) { x.RateLimit = n; } x.RateLimitBurst = b; x.RateLimitDryRun = dr; });
                close(); renderSites();
                toast(tf("Limit saved for {0}", host), "success");
            }, error: function (x) { ZxUI.setLoading(save, false); err.textContent = errText(x); } });
        });
    }
    function keepAboveKeyboard(panel) {
        var vv = window.visualViewport;
        if (!vv) { return; }
        function fit() { var off = Math.max(0, window.innerHeight - vv.height - vv.offsetTop); panel.style.marginBottom = off > 120 ? off + "px" : ""; panel.style.maxHeight = off > 120 ? Math.round(vv.height * 0.96) + "px" : ""; }
        vv.addEventListener("resize", fit); vv.addEventListener("scroll", fit);
        var obs = new MutationObserver(function () { if (!panel.isConnected) { vv.removeEventListener("resize", fit); vv.removeEventListener("scroll", fit); obs.disconnect(); } });
        obs.observe(document.body, { childList: true, subtree: true });
    }

    /* ---------------------------------------------------------------- blocked */
    function reasonLabel(k) { return S.reasons[k] || ({ ratelimit: t("Too many requests"), blacklist: t("On the block list"), "auto-ban": t("Blocked automatically"), waf: t("Looked like an attack"), bot: t("Looked like a bot") })[k] || k; }
    function renderBlocked() { keepFocus(drawBlocked); }
    function drawBlocked() {
        var list = refs.blockedList; list.innerHTML = "";
        if (!S.loaded) { var sk = el("div", "ph-card ph-card--skel"); sk.appendChild(el("span", "zx-skeleton zx-skeleton--text")); list.appendChild(sk); return; }
        if (!S.blocked.length) { list.appendChild(el("p", "ph-empty", t("Nothing was blocked in the last 24 hours."))); }
        S.blocked.slice(0, S.mode === "desktop" ? 8 : 5).forEach(function (e) { list.appendChild(blockedCard(e)); });
        drawFold();
    }
    // A desktop window folds a section that has nothing to show into one quiet line, so the page is not full of empty boxes.
    function drawFold() {
        var fold = refs.fold, sec = refs.blockedSec; if (!fold || !sec) { return; }
        var empty = S.mode === "desktop" && S.loaded && !S.blocked.length && !S.foldOpen;
        sec.classList.toggle("is-folded", empty); fold.hidden = !empty;
    }
    function blockedCard(e) {
        var card = el("article", "ph-card ph-blk"); card.setAttribute("data-seq", String(e.seq));
        var top = el("div", "ph-blk__top");
        top.appendChild(el("code", "ph-blk__ip", e.ip));
        top.appendChild(el("span", "ph-blk__when", ago(e.t)));
        card.appendChild(top);
        var bits = [];
        if (e.country) { bits.push(e.country); }
        if (e.host) { bits.push(e.host); }
        card.appendChild(el("p", "ph-blk__where", bits.join(" · ")));
        card.appendChild(el("p", "ph-blk__why", reasonLabel(e.reason)));
        var acts = el("div", "ph-blk__acts");
        var block = btn(t("Block"), "zx-btn zx-btn--secondary ph-big", function () { blockIP(e); }); block.disabled = isViewer(); block.classList.add("ph-blk__block");
        acts.appendChild(block);
        var off = S.explain[e.seq];
        if (off === undefined) { acts.appendChild(el("span", "ph-blk__pending", "")); }
        else if (off) { var allow = btn(t("Allow"), "zx-btn zx-btn--secondary ph-big ph-blk__allow", function () { allowIP(e, off); }); allow.disabled = isViewer(); acts.appendChild(allow); }
        else { acts.appendChild(btn(t("Open details"), "zx-btn zx-btn--ghost ph-big", function () { openBlockedPage(e); })); }
        card.appendChild(acts);
        return card;
    }
    function openBlockedPage(e) { if (typeof window.statsOpenBlocked === "function") { window.statsOpenBlocked({ ip: e.ip }); } else { openTabById("stats"); } }
    function resolveAllowOffers() {
        var pending = S.blocked.filter(function (e) { return S.explain[e.seq] === undefined; });
        if (!pending.length) { return; }
        var left = pending.length;
        pending.forEach(function (e) {
            getJSON("/api/blocked/explain?seq=" + encodeURIComponent(e.seq)).done(function (ex) {
                var f = ((ex && ex.fixes) || []).filter(function (x) { return x.id === "access-ip-allow"; })[0];
                S.explain[e.seq] = (ex && ex.canFix && f) ? f : null;
            }).fail(function () { S.explain[e.seq] = null; }).always(function () { if (--left === 0) { renderBlocked(); } });
        });
    }
    function undoToast(msg, fn) { toast(msg, "success", { undo: fn, undoLabel: t("Undo"), duration: 30000 }); }
    function allowIP(e, fix) {
        var extra = el("p", "ph-sheet__text ph-sheet__preview", fix.preview || "");
        confirmSheet({ title: tf("Allow {0}?", e.ip), message: t("This address was blocked. Allowing it lets it through again."), extra: extra, confirmLabel: t("Allow this address") }).then(function (yes) {
            if (!yes) { return; }
            $.cjax({ method: "POST", url: "/api/blocked/fix", contentType: "application/json", dataType: "json", data: JSON.stringify({ seq: e.seq, fixId: fix.id, previewId: fix.previewId }), success: function (d) {
                if (!d || d.error) { toast((d && d.error) || t("The fix could not be applied"), "error"); S.explain[e.seq] = undefined; resolveAllowOffers(); return; }
                undoToast(tf("{0} is allowed", e.ip), function () {
                    $.cjax({ method: "POST", url: "/api/blocked/undo", contentType: "application/json", dataType: "json", data: JSON.stringify({ undoToken: d.undoToken }), success: function (u) { toast(u && u.error ? u.error : t("Undone"), u && u.error ? "error" : "success"); }, error: function (x) { toast(errText(x), "error"); } });
                });
            }, error: function (x) { toast(errText(x), "error"); } });
        });
    }
    function blockIP(e) {
        var mine = (S.me.ip && e.ip === S.me.ip) || (S.me.direct && e.ip === S.me.direct);
        if (mine) {
            confirmSheet({ title: t("This is you"), message: isPhoneMode() ? t("This is the address of the phone you are using. Blocking it would lock you out.") : t("This is the address of the device you are using. Blocking it would lock you out."), confirmLabel: t("OK"), cancelLabel: t("Cancel") });
            return;
        }
        var priv = isPrivateIP(e.ip);
        var msg = priv ? t("This looks like an address inside your own network. Blocking it may lock out your own devices.") : tf("{0} will not be able to reach any of your sites. You can undo this.", e.ip);
        confirmSheet({ title: tf("Block {0}?", e.ip), message: msg, confirmLabel: priv ? t("Block anyway") : t("Block"), danger: true }).then(function (yes) {
            if (!yes) { return; }
            $.cjax({ method: "POST", url: "/api/blacklist/ip/add", data: { ip: e.ip, id: "default", comment: isPhoneMode() ? "Blocked from phone" : "Blocked from Home" }, dataType: "json", success: function (d) {
                if (d && d.error) { toast(d.error, "error"); return; }
                undoToast(tf("{0} is blocked", e.ip), function () {
                    $.cjax({ method: "POST", url: "/api/blacklist/ip/remove", data: { ip: e.ip, id: "default" }, dataType: "json", success: function (u) { toast(u && u.error ? u.error : t("Undone"), u && u.error ? "error" : "success"); }, error: function (x) { toast(errText(x), "error"); } });
                });
            }, error: function (x) { toast(errText(x), "error"); } });
        });
    }

    /* ---------------------------------------------------------------- install card, offline banner */
    function renderInstall() {
        var box = refs.install; box.innerHTML = "";
        if (S.mode === "desktop") { return; }   // "Install on this phone" has no place on a computer window
        if (!window.ZxPwa || ZxPwa.dismissedRecently()) { return; }
        var c = ZxPwa.buildInstallCard({ dismissable: true, onDone: renderInstall });
        if (c) { box.appendChild(c); }
    }
    function renderOffline() {
        refs.offline.hidden = !S.offline;
        root.classList.toggle("is-stale", S.offline);
    }
    /* ---------------------------------------------------------------- traffic summary (desktop window only; data is already in memory) */
    function num(n) { try { return Number(n || 0).toLocaleString(); } catch (e) { return String(n || 0); } }
    function bytes(n) {
        n = Number(n) || 0; var u = ["B", "KB", "MB", "GB", "TB"], i = 0;
        while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
        return (i === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)) + " " + u[i];
    }
    /* The 24-hour chart: requests served (blue) and blocked (red) per clock hour, drawn as inline SVG at the size of its box.
       Both lines share one scale so the red line shows honestly how small (or large) the blocked share is. */
    var NSVG = "http://www.w3.org/2000/svg";
    function svgEl(tag, attrs) { var n = document.createElementNS(NSVG, tag); Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); }); return n; }
    function hh(ts) { return ("0" + new Date(ts * 1000).getHours()).slice(-2) + ":00"; }
    function drawChart() {
        var box = refs.chart; if (!box) { return; }
        var d = S.day24, W = box.clientWidth, H = box.clientHeight;
        box.innerHTML = "";
        var draw = !box.__zxDrew && !(window.ZxMotion && ZxMotion.reduced()) && !!(d && d.hours && d.hours.length);   // the lines draw themselves once per visit, not on every refresh
        if (draw) { box.__zxDrew = true; }
        if (!d || !d.hours || !d.hours.length) { box.appendChild(el("p", "ph-note", S.loaded ? t("The hourly chart is not available.") : t("Loading..."))); return; }
        if (W < 120 || H < 80) { return; }
        var padL = 36, padR = 8, padT = 8, padB = 24, pw = W - padL - padR, ph = H - padT - padB, hrs = d.hours, n = hrs.length;
        var max = 1; hrs.forEach(function (x) { max = Math.max(max, x.served, x.blocked); });
        var nice = function (v) { var p = Math.pow(10, Math.floor(Math.log10(v))), m = v / p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p; };
        max = nice(max);
        var X = function (i) { return padL + (n > 1 ? i * pw / (n - 1) : 0); }, Y = function (v) { return padT + ph - (v / max) * ph; };
        var svg = svgEl("svg", { width: W, height: H, viewBox: "0 0 " + W + " " + H, role: "img", "class": "ph-chart__svg" });
        svg.setAttribute("aria-label", tf("Requests per hour for the last 24 hours: {0} served, {1} blocked.", num(d.totalServed), num(d.totalBlocked)));
        for (var g = 0; g <= 4; g++) {
            var gy = padT + ph - g * ph / 4;
            svg.appendChild(svgEl("line", { x1: padL, x2: W - padR, y1: gy, y2: gy, "class": "ph-chart__grid" }));
            var gl = svgEl("text", { x: padL - 6, y: gy + 4, "text-anchor": "end", "class": "ph-chart__tick" }); gl.textContent = g === 0 ? "0" : shortNum(max * g / 4); svg.appendChild(gl);
        }
        hrs.forEach(function (x, i) {
            var hr = new Date(x.t * 1000).getHours();
            if (i === n - 1 || (hr % 6 === 0 && i < n - 3)) {
                var tx = svgEl("text", { x: X(i), y: H - 6, "text-anchor": i === n - 1 ? "end" : (i === 0 ? "start" : "middle"), "class": "ph-chart__tick" });
                tx.textContent = i === n - 1 ? t("Now") : ("0" + hr).slice(-2) + ":00"; svg.appendChild(tx);
            }
        });
        function line(key, cls) {
            var pts = hrs.map(function (x, i) { return X(i).toFixed(1) + "," + Y(x[key]).toFixed(1); });
            var pl = svgEl("polyline", { points: pts.join(" "), "class": "ph-chart__line " + cls + (draw ? " zx-draw" : "") });
            if (draw) { pl.setAttribute("pathLength", "1"); }
            svg.appendChild(pl);
        }
        line("served", "ph-chart__line--served"); line("blocked", "ph-chart__line--blocked");
        // one invisible column per hour carries the native tooltip
        hrs.forEach(function (x, i) {
            var cw = n > 1 ? pw / (n - 1) : pw, r = svgEl("rect", { x: X(i) - cw / 2, y: padT, width: cw, height: ph, "class": "ph-chart__hit" });
            var ti = svgEl("title"); ti.textContent = hh(x.t) + ": " + tf("{0} served, {1} blocked", num(x.served), num(x.blocked)); r.appendChild(ti); svg.appendChild(r);
        });
        box.appendChild(svg);
        if (!d.totalServed && !d.totalBlocked) { var em = el("p", "ph-chart__empty", t("No requests in the last 24 hours.")); box.appendChild(em); }
    }
    document.addEventListener("zx:tabopen", function () { if (refs && refs.chart) { refs.chart.__zxDrew = false; } });
    function shortNum(v) { return v >= 1e6 ? (v / 1e6).toFixed(v % 1e6 ? 1 : 0) + "M" : v >= 1e3 ? (v / 1e3).toFixed(v % 1e3 ? 1 : 0) + "k" : String(Math.round(v)); }
    function renderTraffic() {
        if (S.mode !== "desktop" || !root) { return; }
        var d = S.day24;
        if (refs.legendServed) { refs.legendServed.textContent = d ? num(d.totalServed) : "-"; }
        if (refs.legendBlocked) { refs.legendBlocked.textContent = d ? num(d.totalBlocked) : "-"; }
        if (refs.chartNote) {
            refs.chartNote.textContent = d && d.blockedOff ? t("The blocked request log is switched off, so the blocked line stays at zero.") : (d && d.blockedPartial ? t("The blocked log is full, so the blocked line can be too low for the busiest hours.") : "");
            refs.chartNote.hidden = !refs.chartNote.textContent;
        }
        drawChart();
    }
    function render() {
        renderOffline(); renderHealth(); renderNeeds(); renderUpdate(); renderSites(); renderBlocked(); renderReadonly(); renderTraffic();
        applyFocus();
    }
    /* ---------------------------------------------------------------- window size: switch the layout live, keep every bit of state */
    function applyMode() {
        var m = currentMode();
        if (m === S.mode && root.getAttribute("data-mode") === m) { return false; }
        var before = S.mode;
        S.mode = m; root.setAttribute("data-mode", m);
        closePopover();   // a popover belongs to a desktop window
        renderInstall();
        if (S.loaded) { render(); }
        if (m === "desktop" && before !== "desktop") { if (S.loaded && S.blocked.length >= 5) { loadAll(); } else { loadExtras(10000); } }   // the phone asked for 5 blocked visitors, a desktop shows 8
        return true;
    }
    function watchWindow() {
        var qs = [MQ_DESKTOP, "(min-width: 749px)", "(max-width: 748px), (max-height: 500px) and (pointer: coarse)"], t0 = null;
        function again() { clearTimeout(t0); t0 = setTimeout(applyMode, 60); }
        qs.forEach(function (q) { try { var m = window.matchMedia(q); if (m.addEventListener) { m.addEventListener("change", applyMode); } else if (m.addListener) { m.addListener(applyMode); } } catch (e) { /* resize below covers it */ } });
        window.addEventListener("resize", again);   // a safety net: some embedded browsers do not fire media changes
    }
    function renderReadonly() { refs.readonly.hidden = !isViewer(); }
    var focusWanted = null;
    function applyFocus() {
        if (!focusWanted || !S.loaded) { return; }
        var f = focusWanted; focusWanted = null;
        setTimeout(function () { scrollTo(f === "blocked" ? refs.blockedHead : f === "updates" ? refs.update : refs.sitesHead); }, 50);
    }

    /* ---------------------------------------------------------------- polling */
    function onScreen() { return !document.hidden && root && root.isConnected && $(root).closest(".functiontab").is(":visible"); }
    function startPolling() {
        clearInterval(S.timer);
        S.timer = setInterval(function () { if (onScreen()) { loadAll(); } }, POLL_MS);
        document.addEventListener("visibilitychange", function () { if (onScreen()) { loadAll(); } });
    }

    /* ---------------------------------------------------------------- mount */
    function mount(node) {
        root = node;
        refs = {
            offline: root.querySelector("#phOffline"), readonly: root.querySelector("#phReadonly"), health: root.querySelector("#phHealth"), update: root.querySelector("#phUpdate"),
            sitesHead: root.querySelector("#phSitesHead"), search: root.querySelector("#phSearch"), siteList: root.querySelector("#phSiteList"), sitesFilterNote: root.querySelector("#phProblemNote"),
            blockedHead: root.querySelector("#phBlockedHead"), blockedList: root.querySelector("#phBlockedList"), install: root.querySelector("#phInstall")
        };
        S.mode = currentMode(); root.setAttribute("data-mode", S.mode);
        root.addEventListener("click", function (ev) {
            var a = ev.target.closest && ev.target.closest("[data-go]"); if (!a || !root.contains(a)) { return; }
            ev.preventDefault();
            var go = a.getAttribute("data-go");
            if (go === "blocked") { if (typeof window.statsOpenBlocked === "function") { window.statsOpenBlocked({}); } else { openTabById("stats"); } } else { openTabById(go); }
        });
        watchWindow();
        root.querySelector("#phRetry").addEventListener("click", function () { loadAll(); });
        refs.needs = root.querySelector("#phNeeds"); refs.needsList = root.querySelector("#phNeedsList"); refs.needsFoot = root.querySelector("#phNeedsFoot"); refs.needsMore = root.querySelector("#phNeedsMore");
        refs.headline = root.querySelector("#phHeadline"); refs.headSub = root.querySelector("#phHeadSub");
        refs.chart = root.querySelector("#phChartBox"); refs.legendServed = root.querySelector("#phLegServed"); refs.legendBlocked = root.querySelector("#phLegBlocked"); refs.chartNote = root.querySelector("#phChartNote");
        refs.fold = root.querySelector("#phFold"); refs.blockedSec = root.querySelector(".ph-blocked");
        root.querySelector("#phFoldShow").addEventListener("click", function () { S.foldOpen = true; drawFold(); });
        if (window.ResizeObserver && refs.chart) { var rt = null; new ResizeObserver(function () { clearTimeout(rt); rt = setTimeout(function () { if (S.mode === "desktop") { drawChart(); } }, 80); }).observe(refs.chart); }
        refs.needsMore.addEventListener("click", function () { S.needsAll = !S.needsAll; renderNeeds(); });
        root.querySelector("#phRefresh").addEventListener("click", function () { loadAll(); });
        root.querySelector("#phSeeAll").addEventListener("click", function (ev) { ev.preventDefault(); if (typeof window.statsOpenBlocked === "function") { window.statsOpenBlocked({}); } else { openTabById("stats"); } });
        root.querySelector("#phClearProblems").addEventListener("click", function () { S.problemsOnly = false; renderSites(); });
        var timer = null;
        refs.search.addEventListener("input", function () { clearTimeout(timer); timer = setTimeout(function () { S.filter = refs.search.value; renderSites(); }, 100); });
        refs.search.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); refs.search.blur(); } });
        $.getJSON("/api/auth/role").done(function (r) { S.role = r === "viewer" ? "viewer" : "admin"; render(); });
        $.getJSON("/api/info/myaddress").done(function (m) { if (m) { S.me = { ip: m.ip || "", direct: m.direct || "" }; } });
        if (window.ZxPwa) { ZxPwa.onChange(renderInstall); }
        render(); renderInstall();
        startPolling();
        loadAll();
        window.addEventListener("online", function () { loadAll(); });
        window.addEventListener("offline", function () { S.offline = true; renderOffline(); });
        tabSwitchEventBind["home"] = function () {
            var sr = window.__zxHomeFocus; if (sr) { focusWanted = sr; window.__zxHomeFocus = null; }
            loadAll();
        };
        if (window.__zxHomeFocus) { focusWanted = window.__zxHomeFocus; window.__zxHomeFocus = null; }
    }

    window.ZxPhoneHome = { mount: mount, state: S, reload: function () { loadAll(); } };
})();
