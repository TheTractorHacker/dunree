/*
    Dunree admin UI navigation (window.ZxNav)

    THE MENU IS DEFINED HERE, in the NAV array below, and rendered into #navTree of index.html.
    Breadcrumbs and the command palette (script/palette.js) are derived from the same array.

    To add a page to the menu (one line, in the group it belongs to):
        1. index.html: add the component container      <div id="mypage" class="functiontab" target="mypage.html"></div>
        2. this file:  add one entry to the `items` of a group
               {tag: "mypage", label: N_("My page"), icon: "star", kw: "synonyms people may type"},
    That is all: menu entry, breadcrumb "Group > My page", palette result, deep link (#mypage), saved group state.
    Entry fields
        tag     id of the .functiontab container (also the URL hash). Never rename an existing one.
        label   English label wrapped in N_() so tools/i18n/extract.py finds it; translated by the DOM translator.
        icon    Fomantic UI (Font Awesome 5 free) icon name.
        kw      optional extra search words for the command palette ("firewall" finds the WAF).
        id      optional DOM id of the menu link (Quick Start uses it to show/hide itself).
        hidden  start hidden (the page shows the entry itself).
        dev     only shown when the server runs with -dev.
        href    instead of a tab: a link that opens in a new browser tab (used by the UI kit page).
    Group fields: id (suffix of #group-ID, saved in localStorage), label, icon, items, optional home (a tag the
    breadcrumb of the group links to, for groups that get an overview page).

    Old tag ids, group ids of the saved menu state (see MENU_GROUP_MIGRATION in index.html) and #hash deep links keep working.
*/
(function () {
    "use strict";
    if (window.ZxNav) { return; }

    // Marks a string for the i18n extractor; the text is translated in the DOM like all other UI text.
    function N_(s) { return s; }

    var NAV = [
        { id: "sites", label: N_("Sites"), icon: "sitemap", items: [
            { tag: "qstart", label: N_("Quick Start"), icon: "magic", id: "qstartNavItem", hidden: true, kw: "setup wizard first run tour getting started" },
            { tag: "httprp", label: N_("HTTP Proxy"), icon: "sitemap", kw: "reverse proxy hosts domains upstream rules websites" },
            { tag: "setroot", label: N_("Default Site"), icon: "home", kw: "fallback catch all root unknown host" },
            { tag: "errorpages", label: N_("Error pages"), icon: "exclamation triangle", kw: "403 404 429 502 503 forbidden blocked not found custom template branding logo theme maintenance" },
            { tag: "redirectset", label: N_("Redirection"), icon: "level up alternate", kw: "redirect 301 302 forward" },
            { tag: "vdir", label: N_("Folders (paths)"), icon: "folder", kw: "virtual directory vdir path prefix subpath" },
            { tag: "streamproxy", label: N_("Stream Proxy"), icon: "exchange", kw: "tcp udp port forward stream" },
            { tag: "webserv", label: N_("Static Web Server"), icon: "globe", kw: "static files webdav web server hosting" },
            { tag: "rules", label: N_("Advanced: new rule form"), icon: "plus square", hidden: true, kw: "advanced rule form create proxy rule manual" }
        ] },
        { id: "security", label: N_("Security"), icon: "shield alternate", items: [
            { tag: "secoverview", label: N_("Security Overview"), icon: "tachometer alternate", kw: "score posture overview protected recommendations fix harden checklist" },
            { tag: "seccenter", label: N_("Security Center"), icon: "user secret", kw: "auto ban autoban abuse bots header rules basic auth audit admin accounts users" },
            { tag: "waf", label: N_("WAF"), icon: "shield alternate", kw: "firewall web application owasp coraza crs attacks sql injection xss" },
            { tag: "ruleset", label: N_("Rules"), icon: "filter", kw: "rules builder when then expression block allow redirect challenge rate limit log only conditions country path user agent firewall custom" },
            { tag: "access", label: N_("Access Rules"), icon: "ban", kw: "ban block blacklist whitelist allow deny ip country geo blocklist" },
            { tag: "sso", label: N_("SSO / OAuth2"), icon: "user circle", kw: "login oidc oauth authentication forward auth authentik single sign on" },
            { tag: "captcha", label: N_("CAPTCHA"), icon: "check square", kw: "challenge turnstile recaptcha bot human verification" }
        ] },
        { id: "certs", label: N_("Certificates"), icon: "certificate", items: [
            { tag: "cert", label: N_("TLS / SSL"), icon: "lock", kw: "ssl https certificate pem upload sni expire fallback" },
            { tag: "acme", label: N_("ACME Client"), icon: "asterisk", kw: "lets encrypt letsencrypt auto renew certificate authority dns challenge zerossl" }
        ] },
        { id: "traffic", label: N_("Traffic"), icon: "chart line", items: [
            { tag: "status", label: N_("Status"), icon: "info circle", kw: "dashboard home health overview summary live details" },
            { tag: "stats", label: N_("Statistics"), icon: "chart bar", kw: "analytics requests graphs countries top" },
            { tag: "visitors", label: N_("Visitors"), icon: "users", kw: "clients ips who visited logs" },
            { tag: "utm", label: N_("Uptime Monitor"), icon: "time", kw: "health check up down monitor ping availability" }
        ] },
        { id: "settings", label: N_("Settings"), icon: "cog", items: [
            { tag: "settings", label: N_("Settings"), icon: "cog", kw: "language interface locale error pages preferences" },
            { tag: "updater", label: N_("Update"), icon: "download", kw: "upgrade version release rollback" },
            { tag: "history", label: N_("History"), icon: "history", kw: "undo revert restore versions changes diff rollback snapshot backup" },
            { tag: "utils", label: N_("Utilities"), icon: "paperclip", kw: "password change backup restore logs geoip cidr tools" }
        ] },
        { id: "network", advanced: true, label: N_("Network"), icon: "random", items: [
            { tag: "globalsettings", label: N_("Listeners"), icon: "arrow alternate circle right", kw: "ingress port 443 80 listen tls http3 quic timeouts proxy protocol bind" },
            { tag: "trustproxy", label: N_("Trusted Proxies"), icon: "handshake", kw: "cdn cloudflare x-forwarded-for real ip proxy list" },
            { tag: "zrok", label: N_("Tunnels (zrok)"), icon: "plug", kw: "tunnel zrok openziti share expose" },
            { tag: "ech", label: N_("Encrypted Client Hello"), icon: "user secret", kw: "ech privacy sni encrypt" },
            { tag: "iface", label: N_("Network Interfaces"), icon: "wifi", kw: "adapters nic addresses ip" },
            { tag: "networktool", label: N_("Network Tools"), icon: "terminal", kw: "ping traceroute whois port scan mdns wake on lan wol ssh" },
            { tag: "dnscleanup", label: N_("DNS Cleanup"), icon: "eraser", kw: "dns records cloudflare delete remove trash archive restore unused old cname a record zone clean up" }
        ] },
        { id: "ha", advanced: true, label: N_("Fleet & HA"), icon: "server", items: [
            { tag: "fleet", label: N_("Fleet"), icon: "cubes", kw: "hub nodes central management groups rollout sync" },
            { tag: "cluster", label: N_("Cluster / HA"), icon: "server", kw: "high availability primary follower failover replicate" },
            { tag: "floatingip", label: N_("Floating IP"), icon: "random", kw: "vip keepalived vrrp virtual ip failover address backup main server" }
        ] },
        { id: "plugins", advanced: true, label: N_("Plugins"), icon: "puzzle piece", items: [
            { tag: "plugins", label: N_("Plugins"), icon: "puzzle piece", kw: "extensions addons plugins" },
            { tag: "appstore", label: N_("Add-ons"), icon: "shopping bag", kw: "app store apps plugin store marketplace addon addons" }
        ] },
        { id: "system", advanced: true, label: N_("System"), icon: "wrench", items: [
            { tag: "aiassist", label: N_("AI assistant"), icon: "lightbulb outline", kw: "claude llm model explain suggest rules ai assistant anthropic ollama" },
            { tag: "apitokens", label: N_("API Tokens"), icon: "key", kw: "api key automation bearer" },
            { tag: "kit", label: N_("UI kit"), icon: "paint brush", dev: true, href: "ui/kit.html", kw: "components design tokens styleguide" }
        ] },
        { id: "help", advanced: true, label: N_("Help"), icon: "question circle outline", items: [
            { tag: "help", label: N_("Guides"), icon: "book", kw: "help guide how to explain burst rate limit 429 what does mean documentation manual faq" },
            { tag: "helpapi", label: N_("API"), icon: "code", kw: "api docs documentation rest curl token openapi swagger developer script automation" }
        ] }
    ];

    // Home (the phone page) sits above the groups: it is not part of a group, but it breadcrumbs and searches as "Overview > Home"
    var TOP = [{ tag: "home", label: N_("Home"), icon: "home", kw: "phone start summary sites blocked update install" }];

    // The five places of the bottom bar (phones). "More" opens the whole menu as a sheet.
    var BOTTOM = [
        { key: "home", tag: "home", label: N_("Home"), icon: "home" },
        { key: "sites", tag: "httprp", label: N_("Sites"), icon: "sitemap" },
        { key: "blocked", tag: "stats", label: N_("Blocked"), icon: "ban", action: "blocked" },
        { key: "security", tag: "secoverview", label: N_("Security"), icon: "shield alternate" },
        { key: "more", label: N_("More"), icon: "bars", action: "more" }
    ];

    // The boards draw Advanced as ONE flat list (no nested accordions): fold every advanced group into one.
    (function () {
        var flat = { id: "advanced", label: N_("Advanced"), icon: "sliders horizontal", items: [] }, out = [], at = -1;
        NAV.forEach(function (g) {
            if (g.advanced) { if (at < 0) { at = out.length; out.push(flat); } flat.items = flat.items.concat(g.items); } else { out.push(g); }
        });
        // the column lists the main pages; "All tools" opens the search with every one of them, so nothing has to scroll
        var first = ["globalsettings", "trustproxy", "iface", "networktool", "fleet", "cluster", "plugins"];
        flat.items.sort(function (a, b) {
            var ia = first.indexOf(a.tag), ib = first.indexOf(b.tag);
            return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
        });
        flat.items.forEach(function (it) { if (first.indexOf(it.tag) < 0) { it.more = true; } });
        NAV.length = 0;
        out.forEach(function (g) { NAV.push(g); });
    })();

    var devMode = false;      // set by the /api/info/x answer
    var byTag = {};

    function index() {
        byTag = {};
        TOP.forEach(function (it) { byTag[it.tag] = { group: { id: "home", label: N_("Overview") }, item: it }; });
        NAV.forEach(function (g) { g.items.forEach(function (it) { if (it.tag) { byTag[it.tag] = { group: g, item: it }; } }); });
    }
    index();

    function esc(s) { return window.ZxUI ? ZxUI.esc(s) : String(s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); }

    /* ---------------------------------------------------------------- rendering */
    function itemHtml(g, it) {
        var tg = g.id ? " tab_group=\"" + esc(g.id) + "\"" : "";
        var attrs = it.tag && !it.href ? " tag=\"" + esc(it.tag) + "\"" + tg + " href=\"#" + esc(it.tag) + "\"" : "";
        if (it.href) { attrs = " data-nav-tag=\"" + esc(it.tag) + "\" tab_group=\"" + esc(g.id) + "\" href=\"" + esc(it.href) + "\" target=\"_blank\" rel=\"noopener\""; }
        if (it.id) { attrs += " id=\"" + esc(it.id) + "\""; }
        if (it.hidden || (it.dev && !devMode)) { attrs += " style=\"display:none;\""; }
        return "<a class=\"item" + (it.dev ? " nav-dev" : "") + (it.more ? " nav-more" : "") + "\"" + attrs + "><i class=\"simplistic " + esc(it.icon) + " icon\"></i> " + esc(it.label) + "</a>";
    }

    // The group of the page this load is about to open. The menu is drawn with only that group open from the first
    // frame: the pages load later, and drawing every group open and closing it then made the menu jump.
    function startGroup() {
        var tag = window.location.hash.slice(1).split("?")[0].split("/")[0];
        if (!tag) {
            try { tag = window.localStorage.getItem("startPage") === "status" ? "status" : "home"; } catch (e) { tag = "home"; }
        }
        return byTag[tag] ? byTag[tag].group.id : "";
    }

    function groupHtml(g, open) {
        var items = g.items.map(function (it) { return itemHtml(g, it); }).join("");
        if (!items) { return ""; }
        if (g.items.some(function (it) { return it.more; })) {
            items += "<div class=\"nav-all\" role=\"button\" tabindex=\"0\" aria-haspopup=\"dialog\" data-group=\"" + esc(g.id) + "\" data-n=\"" + tools(g.id).length + "\"><span>" + esc(N_("All tools")) + "</span></div>";
        }
        return "<div class=\"menugroup-container\" data-group=\"" + esc(g.id) + "\">" +
            "<div class=\"menugroup-header\" role=\"button\" tabindex=\"0\" aria-expanded=\"" + (open ? "true" : "false") + "\" aria-controls=\"group-" + esc(g.id) + "\" data-group=\"" + esc(g.id) + "\">" +
            "<i class=\"" + esc(g.icon) + " icon menugroup-icon-i\" aria-hidden=\"true\"></i><span>" + esc(g.label) + "</span>" +
            "<i class=\"chevron down icon menugroup-chevron" + (open ? "" : " collapsed") + "\" id=\"chevron-" + esc(g.id) + "\" aria-hidden=\"true\"></i></div>" +
            "<div class=\"menugroup-items\" id=\"group-" + esc(g.id) + "\" role=\"group\" aria-label=\"" + esc(g.label) + "\"" + (open ? "" : " style=\"display:none;\"") + ">" + items + "</div></div>";
    }

    function render() {
        var host = document.getElementById("navTree");
        if (!host) { return; }
        var html = TOP.map(function (it) { return itemHtml({ id: "" }, it); }).join("");
        var start = startGroup();
        NAV.forEach(function (g) { html += groupHtml(g, g.id === start); });
        host.innerHTML = html;
    }
    render();
    (function () {   // "All tools": the search, listing every page of the group
        var host = document.getElementById("navTree");
        if (!host) { return; }
        function all(t) {
            if (!window.ZxPalette) { return; }
            closeMore();
            // in a flyout the row is gone once the search opens: start from the group's tile, so closing the search returns there
            var fly = t.closest(".menugroup-container.is-fly");
            if (fly) { fly.querySelector(".menugroup-header").focus(); }
            ZxPalette.open({ group: t.getAttribute("data-group") });
        }
        host.addEventListener("click", function (e) { var t = e.target.closest && e.target.closest(".nav-all"); if (t) { e.preventDefault(); all(t); } });
        host.addEventListener("keydown", function (e) { var t = e.target.closest && e.target.closest(".nav-all"); if (t && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); all(t); } });
    })();

    // every page of one menu group, the links that open in a new tab included
    function tools(groupId) {
        var out = [];
        NAV.forEach(function (g) {
            if (g.id !== groupId) { return; }
            g.items.forEach(function (it) { if (it.tag && !it.hidden && !(it.dev && !devMode)) { out.push({ tag: it.tag, label: it.label, group: g.label, icon: it.icon, href: it.href || "" }); } });
        });
        return out;
    }

    /* ---------------------------------------------------------------- lookups */
    function crumbsFor(tag) {
        var hit = byTag[tag];
        if (hit) {
            var c = [{ label: hit.group.label, tag: hit.group.home || null }];
            c.push({ label: hit.item.label, tag: tag, current: true });
            return c;
        }
        if (tag === "pluginContextWindow") { return [{ label: N_("Plugins"), tag: "plugins" }, { label: "", current: true, plugin: true }]; }
        return [{ label: tag || "", current: true }];
    }

    function crumbsHtml(list) {
        return "<ol>" + list.map(function (c) {
            if (c.current) { return "<li><span class=\"zx-crumb\" aria-current=\"page\">" + esc(c.label) + "</span></li>"; }
            if (c.tag) { return "<li><a href=\"#" + esc(c.tag) + "\" data-nav-open=\"" + esc(c.tag) + "\">" + esc(c.label) + "</a></li>"; }
            return "<li><span class=\"zx-crumb\">" + esc(c.label) + "</span></li>";
        }).join("") + "</ol>";
    }

    /* ---------------------------------------------------------------- breadcrumbs */
    var strip = null;
    function ensureStrip() {
        if (strip && strip.isConnected) { return strip; }
        strip = document.createElement("div");
        strip.id = "zxCrumbStrip";
        strip.className = "zx-crumbstrip";
        strip.innerHTML = "<nav class=\"zx-crumbs\" aria-label=\"Breadcrumb\"></nav>";
        var first = document.querySelector(".contentWindow .functiontab");
        if (first && first.parentNode) { first.parentNode.insertBefore(strip, first); }
        return strip;
    }

    function updateCrumbs(tag, btn) {
        var list = crumbsFor(tag);
        if (tag === "pluginContextWindow") {
            var name = btn && btn.length ? btn.text().replace(/\s+/g, " ").trim() : "";
            list[1].label = name || N_("Plugin");
        }
        if ((tag === "home" || tag === "settings") && list.length > 1) { list = list.slice(0, 1); }   // the board shows just "Overview" above the title
        var html = crumbsHtml(list);
        var s = ensureStrip();
        var slot = document.querySelector("#" + tag + " [data-zx-crumbs]");   // a page that renders its own page header
        if (slot) {
            slot.classList.add("zx-crumbs");
            slot.setAttribute("aria-label", "Breadcrumb");
            slot.innerHTML = html;
            s.hidden = true;
        } else {
            s.hidden = false;
            s.firstChild.innerHTML = html;
        }
        var crumbHost = slot || s.firstChild;
        if (crumbHost && !(window.ZxMotion && ZxMotion.reduced())) { crumbHost.classList.remove("zx-crumb-in"); void crumbHost.offsetWidth; crumbHost.classList.add("zx-crumb-in"); }
    }

    /* ---------------------------------------------------------------- state on tab change (called by openTabById) */
    function onOpen(tag, btn) {
        try {
            var $ = window.jQuery;
            $("#mainmenu a.item[aria-current]").removeAttr("aria-current");
            $(btn).attr("aria-current", "page");
            updateCrumbs(tag, $(btn));
            markBottom(tag);
            setTimeout(function () { markBottom(tag); }, 150);
            document.dispatchEvent(new CustomEvent("zx:tabopen", { detail: { tag: tag } }));
        } catch (e) { console.error("ZxNav.onOpen", e); }
    }

    /* ---------------------------------------------------------------- keyboard: arrows move through the menu */
    function visibleFocusables() {
        var menu = document.getElementById("mainmenu");
        if (!menu) { return []; }
        return Array.prototype.filter.call(menu.querySelectorAll(".menugroup-header, a.item[tag], a.item[href], .nav-all, .recent-section-header, .recent-item, #navFilterInput"), function (n) {
            return n.offsetParent !== null && !n.classList.contains("navHidden");
        });
    }
    function initKeyboard() {
        var menu = document.getElementById("mainmenu");
        if (!menu) { return; }
        menu.addEventListener("keydown", function (e) {
            var t = e.target;
            if (t.tagName === "INPUT" && e.key !== "ArrowDown") { return; }
            var list = visibleFocusables(), i = list.indexOf(t);
            if (i < 0) { return; }
            if (e.key === "ArrowDown") { e.preventDefault(); (list[i + 1] || list[0]).focus(); }
            else if (e.key === "ArrowUp") { e.preventDefault(); (list[i - 1] || list[list.length - 1]).focus(); }
            else if (e.key === "Home") { e.preventDefault(); list[0].focus(); }
            else if (e.key === "End") { e.preventDefault(); list[list.length - 1].focus(); }
            else if ((e.key === "ArrowRight" || e.key === "ArrowLeft") && t.classList.contains("menugroup-header")) {
                var open = t.getAttribute("aria-expanded") !== "false";
                if ((e.key === "ArrowRight" && !open) || (e.key === "ArrowLeft" && open)) { e.preventDefault(); t.click(); }
                else if (e.key === "ArrowRight" && open) { e.preventDefault(); (list[i + 1] || t).focus(); }
            } else if (e.key === "ArrowLeft" && t.matches("a.item[tab_group]")) {
                var hdr = menu.querySelector(".menugroup-header[data-group='" + t.getAttribute("tab_group") + "']");
                if (hdr) { e.preventDefault(); hdr.focus(); }
            }
        });
        // group headers toggle their group (toggleMenuGroup lives in index.html and remembers the state)
        menu.addEventListener("click", function (e) {
            var h = e.target.closest && e.target.closest(".menugroup-header[data-group]");
            if (h && typeof window.toggleMenuGroup === "function") { window.toggleMenuGroup(h.getAttribute("data-group")); }
        });
        // links: a normal click opens the page in this app (the default navigation to #tag would jump the scroll position)
        menu.addEventListener("click", function (e) {
            var a = e.target.closest && e.target.closest("a.item[tag]");
            if (a) { e.preventDefault(); }
        });
        document.addEventListener("click", function (e) {
            var a = e.target.closest && e.target.closest("[data-nav-open]");
            if (a) { e.preventDefault(); if (typeof window.openTabById === "function") { window.openTabById(a.getAttribute("data-nav-open")); } }
        });
    }

    // keeps aria-expanded of the group headers in step with the real state (called by index.html after every toggle)
    function syncAria() {
        document.querySelectorAll("#mainmenu .menugroup-header[data-group]").forEach(function (h) {
            var items = document.getElementById("group-" + h.getAttribute("data-group"));
            var hidden = !items || items.style.display === "none" || getComputedStyle(items).display === "none";
            h.setAttribute("aria-expanded", hidden ? "false" : "true");
        });
    }

    /* ---------------------------------------------------------------- dev-only entries */
    function applyDevMode(dev) {
        if (!!dev === devMode) { return; }
        devMode = !!dev;
        document.querySelectorAll("#navTree .nav-dev").forEach(function (a) { a.style.display = devMode ? "" : "none"; });
        document.querySelectorAll("#navTree .nav-all").forEach(function (a) { a.setAttribute("data-n", tools(a.getAttribute("data-group")).length); });
    }


    /* ---------------------------------------------------------------- phone: bottom bar and the More sheet */
    var PHONE_MQ = "(max-width: 748px), (max-height: 500px) and (pointer: coarse)";
    function isPhone() { try { return window.matchMedia(PHONE_MQ).matches; } catch (e) { return window.innerWidth < 750; } }
    window.zxIsPhone = isPhone;

    function tr(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function renderBottom() {
        var host = document.getElementById("zxBottomNav");
        if (!host) { return; }
        host.innerHTML = BOTTOM.map(function (b) {
            return "<button type=\"button\" class=\"zx-bottomnav__item\" data-key=\"" + esc(b.key) + "\"" + (b.tag ? " data-tag=\"" + esc(b.tag) + "\"" : "") + (b.action === "more" ? " aria-haspopup=\"dialog\" aria-expanded=\"false\" aria-controls=\"mainmenu\"" : "") + ">" +
                "<i class=\"" + esc(b.icon) + " icon\" aria-hidden=\"true\"></i><span class=\"zx-bottomnav__label\">" + esc(b.label) + "</span>" +
                (b.key === "home" || b.key === "blocked" ? "<span class=\"zx-bottomnav__badge\" hidden></span>" : "") + "</button>";
        }).join("");
        host.addEventListener("click", function (e) {
            var b = e.target.closest && e.target.closest(".zx-bottomnav__item");
            if (!b) { return; }
            var key = b.getAttribute("data-key");
            if (key === "more") { toggleMore(); return; }
            closeMore();
            if (key === "blocked") {
                if (typeof window.statsOpenBlocked === "function") { window.statsOpenBlocked({}); } else if (typeof window.openTabById === "function") { window.openTabById("stats"); }
                setTimeout(function () { markBottom("stats"); }, 120);
                return;
            }
            if (typeof window.openTabById === "function") { window.openTabById(b.getAttribute("data-tag")); }
        });
        markBottom(currentTab);
    }
    var currentTab = "";
    // Which bottom item is "here": the page's own item, Blocked while the Statistics page shows its Blocked tab, otherwise More.
    function markBottom(tag) {
        currentTab = tag || currentTab;
        var host = document.getElementById("zxBottomNav");
        if (!host) { return; }
        var key = "more";
        if (currentTab === "home") { key = "home"; }
        else if (currentTab === "httprp") { key = "sites"; }
        else if (currentTab === "secoverview") { key = "security"; }
        else if (currentTab === "stats") { key = document.getElementById("sBlocked") && window.getComputedStyle(document.getElementById("sBlocked")).display !== "none" ? "blocked" : "more"; }
        Array.prototype.forEach.call(host.querySelectorAll(".zx-bottomnav__item"), function (n) {
            if (n.getAttribute("data-key") === key) { n.setAttribute("aria-current", "page"); } else { n.removeAttribute("aria-current"); }
        });
    }
    // the update dot on Home (set by the phone home) and the new-blocked dot are plain attributes of the bar
    function setBadge(key, on) {
        var n = document.querySelector("#zxBottomNav [data-key=\"" + key + "\"] .zx-bottomnav__badge");
        if (n) { n.hidden = !on; }
    }

    var moreReturn = null;
    function openMore() {
        if (!isPhone()) { return; }
        ensureMoreChrome();
        moreReturn = document.activeElement;
        document.body.classList.remove("zx-more-leaving");
        document.body.classList.add("zx-more-open");
        var b = document.querySelector("#zxBottomNav [data-key=\"more\"]");
        if (b) { b.setAttribute("aria-expanded", "true"); }
        var tb = document.querySelector(".toolbar");
        if (tb) { tb.setAttribute("role", "dialog"); tb.setAttribute("aria-modal", "true"); tb.setAttribute("aria-label", tr("More")); tb.scrollTop = 0; }
        if (window.ZxUI && ZxUI.sheetBack && !openMore.tok) { openMore.tok = ZxUI.sheetBack.push(function () { closeMore(true); }); }
        var f = document.querySelector(".zx-more-head__close"); if (f) { f.focus({ preventScroll: true }); }
    }
    function closeMore(fromBack) {
        var body = document.body;
        if (!body.classList.contains("zx-more-open") || body.classList.contains("zx-more-leaving")) { return; }
        if (window.ZxMotion && !ZxMotion.reduced()) {   // the sheet slides away and the backdrop fades, then the menu is really closed
            body.classList.add("zx-more-leaving");
            setTimeout(function () { if (body.classList.contains("zx-more-leaving")) { body.classList.remove("zx-more-leaving", "zx-more-open"); } }, 190);
        } else { body.classList.remove("zx-more-open"); }
        var b = document.querySelector("#zxBottomNav [data-key=\"more\"]");
        if (b) { b.setAttribute("aria-expanded", "false"); }
        if (openMore.tok) { var tk = openMore.tok; openMore.tok = null; if (!fromBack) { ZxUI.sheetBack.release(tk); } }
        if (moreReturn && moreReturn.focus && document.contains(moreReturn)) { try { moreReturn.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }
    }
    function toggleMore() { if (document.body.classList.contains("zx-more-open")) { closeMore(); } else { openMore(); } }
    // grab handle, title, close button and the scrim: made once, shown by ui/phonenav.css on a phone only
    function ensureMoreChrome() {
        var tb = document.querySelector(".toolbar");
        if (!tb || document.querySelector(".zx-more-head")) { return; }
        var head = document.createElement("div");
        head.className = "zx-more-head";
        head.innerHTML = "<span class=\"zx-more-head__title\">" + esc(tr("More")) + "</span><button type=\"button\" class=\"zx-more-head__close\" aria-label=\"" + esc(tr("Close")) + "\"><i class=\"times icon\" aria-hidden=\"true\"></i></button>";
        tb.insertBefore(head, tb.firstChild);
        head.querySelector("button").addEventListener("click", function () { closeMore(); });
        var scrim = document.createElement("div");
        scrim.className = "zx-more-scrim";
        scrim.addEventListener("click", function () { closeMore(); });
        document.body.appendChild(scrim);
        document.addEventListener("keydown", function (e) { if (e.key === "Escape" && document.body.classList.contains("zx-more-open") && !document.querySelector(".zx-drawer-backdrop, .zx-dialog-backdrop")) { e.preventDefault(); closeMore(); } });
    }
    // bar steps aside while the on-screen keyboard is open (the visible height shrinks by more than 150px while a field has focus) and while the site editor covers the screen
    function initBarVisibility() {
        function field() { var a = document.activeElement; return !!a && /^(input|textarea|select)$/i.test(a.tagName) && a.type !== "checkbox" && a.type !== "radio" && a.type !== "button"; }
        function update() {
            var vv = window.visualViewport, kb = !!vv && field() && (window.innerHeight - vv.height) > 150;
            var editor = document.getElementById("httprpEditModalWrapper");
            var editing = !!editor && editor.offsetParent !== null && isPhone();
            document.body.classList.toggle("zx-nav-hidden", kb || editing);
        }
        if (window.visualViewport) { window.visualViewport.addEventListener("resize", update); }
        document.addEventListener("focusin", update); document.addEventListener("focusout", function () { setTimeout(update, 50); });
        document.addEventListener("zx:tabopen", update);
        window.addEventListener("resize", function () { if (!isPhone()) { closeMore(); } update(); });
        new MutationObserver(update).observe(document.body, { attributes: true, subtree: true, attributeFilter: ["style", "class"] });
        update();
    }
    if (window.jQuery) {
        jQuery(function () {
            renderBottom();
            ensureMoreChrome();
            initBarVisibility();
            // a page picked in the sheet closes it (openTabById also hides the old drawer)
            document.addEventListener("click", function (e) { if (document.body.classList.contains("zx-more-open") && e.target.closest && e.target.closest(".toolbar a.item[tag]")) { closeMore(); } });
            document.addEventListener("click", function (e) { if (e.target.closest && e.target.closest(".sTabs button")) { setTimeout(function () { markBottom("stats"); }, 60); } });
        });
    }

    window.ZxNav = {
        NAV: NAV,
        find: function (tag) { return byTag[tag] || null; },
        crumbsFor: crumbsFor,
        pages: function () {
            var out = [];
            TOP.forEach(function (it) { out.push({ tag: it.tag, label: it.label, group: it.label, groupId: "home", icon: it.icon, kw: it.kw || "" }); });
            NAV.forEach(function (g) { g.items.forEach(function (it) { if (it.tag && !it.href && !(it.dev && !devMode)) { out.push({ tag: it.tag, label: it.label, group: g.label, groupId: g.id, icon: it.icon, kw: it.kw || "" }); } }); });
            return out;
        },
        tools: tools,
        groupIds: function () { return NAV.map(function (g) { return g.id; }); },
        onOpen: onOpen,
        openMore: openMore, closeMore: closeMore, markBottom: markBottom, setBadge: setBadge, isPhone: isPhone,
        syncAria: syncAria,
        isDev: function () { return devMode; }
    };

    if (window.jQuery) {
        jQuery(function () {
            initKeyboard();
            ensureStrip();
            jQuery.get("./api/info/x", function (info) { if (info && info.Development) { applyDevMode(true); } });
        });
    }
})();
