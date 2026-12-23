/*
    Dunree admin UI - UX kit

    Small, self-contained progressive enhancements for the management UI.
    Loaded at the end of index.html. Everything here is optional: if this file
    fails, the UI still works.

      1. Menu filter box (focus with "/")
      2. Non-blocking toast instead of blocking alert()
      3. Keyboard / screen reader accessibility (aria-labels, focusable menu groups)
      4. Unsaved-changes warning for the HTTP proxy rule editor
      5. Rate limited toast on failed API requests
*/
(function () {
    "use strict";

    function storeGet(key) {
        try { return zxStore.get(key); } catch (e) { return null; }
    }
    function storeSet(key, val) {
        try { zxStore.set(key, val); } catch (e) { /* storage blocked */ }
    }

    /* ---------------------------------------------------------------
       1. Menu filter
    --------------------------------------------------------------- */
    function initMenuFilter() {
        var $menu = $("#mainmenu");
        if ($menu.length === 0 || $("#navFilterInput").length > 0) { return; }
        var $box = $(
            '<div class="navFilter" role="search">' +
            '<div class="ui small fluid icon input">' +
            '<input id="navFilterInput" type="search" autocomplete="off" spellcheck="false" ' +
            'placeholder="Filter menu  ( / )" aria-label="Filter menu items">' +
            '<i class="search icon"></i></div>' +
            '<div id="navFilterEmpty" class="navFilterEmpty" style="display:none;">No matching menu item</div>' +
            '</div>');
        $menu.prepend($box);

        var $input = $("#navFilterInput");

        function apply() {
            var q = $.trim($input.val()).toLowerCase();
            $menu.toggleClass("navFiltering", q !== "");
            var shown = 0;
            $menu.find("a.item").each(function () {
                var $a = $(this);
                var hay = ($a.text() + " " + ($a.attr("tag") || "") + " " + ($a.attr("title") || "")).toLowerCase();
                var hit = q === "" || hay.indexOf(q) > -1;
                $a.toggleClass("navHidden", !hit);
                if (hit && q !== "") { shown++; }
            });
            $menu.find(".menugroup-container").each(function () {
                var any = $(this).find("a.item:not(.navHidden)").length > 0;
                $(this).toggleClass("navHidden", !any);
            });
            $("#navFilterEmpty").toggle(q !== "" && shown === 0);
        }

        $input.on("input search", apply);
        $input.on("keydown", function (e) {
            if (e.key === "Escape") {
                $input.val("");
                apply();
                $input.blur();
            } else if (e.key === "Enter") {
                var $first = $menu.find("a.item:not(.navHidden):visible").filter(function () {
                    return $(this).closest(".navHidden").length === 0 && $(this).attr("tag");
                }).first();
                if ($first.length) { $first.trigger("click"); $input.val(""); apply(); $input.blur(); }
            }
        });

        // "/" focuses the filter (unless typing somewhere)
        $(document).on("keydown", function (e) {
            if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) { return; }
            var t = e.target;
            var tag = (t && t.tagName || "").toLowerCase();
            if (tag === "input" || tag === "textarea" || tag === "select" || (t && t.isContentEditable)) { return; }
            e.preventDefault();
            if (typeof window.zxIsPhone === "function" ? window.zxIsPhone() : window.innerWidth < 750) {
                if (window.ZxNav && ZxNav.openMore) { ZxNav.openMore(); }   //the menu filter is inside the More sheet
            }
            // on a computer the menu is filtered through the search field of the top bar (same as Ctrl K)
            if (window.innerWidth >= 749 && window.ZxPalette) { ZxPalette.open(); return; }
            $input.trigger("focus").select();
        });
    }

    /* ---------------------------------------------------------------
       2. Toast instead of alert()
    --------------------------------------------------------------- */
    function toast(message, ok) {
        message = String(message === undefined ? "" : message);
        if (typeof window.msgbox === "function") {
            window.msgbox(message, ok === true, ok === true ? 3000 : 6000);
            return true;
        }
        if (window.parent && window.parent !== window && typeof window.parent.msgbox === "function") {
            window.parent.msgbox(message, ok === true, ok === true ? 3000 : 6000);
            return true;
        }
        return false;
    }

    var nativeAlert = window.alert;
    function softAlert(message) {
        if (!toast(message, false)) { nativeAlert.call(window, message); }
    }
    window.alert = softAlert;

    // Snippets are loaded in same-origin iframes: give them the same non-blocking alert
    function patchFrame(frame) {
        try {
            if (frame.contentWindow && frame.contentWindow.location.origin === window.location.origin) {
                frame.contentWindow.alert = softAlert;
            }
        } catch (e) { /* cross origin, ignore */ }
    }
    document.addEventListener("load", function (e) {
        if (e.target && e.target.tagName === "IFRAME") { patchFrame(e.target); }
    }, true);

    function initToastRegion() {
        $("#messageBox").attr({ role: "status", "aria-live": "polite" });
    }

    /* ---------------------------------------------------------------
       3. Accessibility
    --------------------------------------------------------------- */
    var ICON_LABELS = {
        "trash": "Delete", "times": "Close", "close": "Close", "edit": "Edit", "pencil": "Edit",
        "sign-out": "Log out", "sign out": "Log out", "content": "Toggle menu", "bars": "Toggle menu",
        "sun": "Switch theme", "moon": "Switch theme", "plus": "Add", "save": "Save",
        "copy": "Copy", "download": "Download", "upload": "Upload", "refresh": "Refresh",
        "redo": "Refresh", "sync": "Refresh", "search": "Search", "question": "Help",
        "cog": "Settings", "setting": "Settings", "eye": "Show", "pin": "Pin", "filter": "Filter",
        "check": "Confirm", "info": "Information", "play": "Start", "stop": "Stop", "external": "Open"
    };

    function iconLabel($el) {
        var cls = ($el.find("i").first().attr("class") || "").toLowerCase();
        var found = "";
        $.each(ICON_LABELS, function (key, label) {
            if (!found && new RegExp("(^|\\s)" + key.replace(" ", "\\s") + "(\\s|$)").test(cls)) { found = label; }
        });
        return found;
    }

    function labelIconButtons(root) {
        $(root).find("button, a.button, a.icon").addBack("button, a.button, a.icon").each(function () {
            var $b = $(this);
            if ($b.attr("aria-label") || $b.attr("aria-labelledby")) { return; }
            if ($.trim($b.text()) !== "") { return; }
            if ($b.find("i").length === 0) { return; }
            var label = $b.attr("title") || iconLabel($b);
            if (label) { $b.attr("aria-label", label); }
        });
    }

    function makeMenuAccessible(root) {
        $(root).find(".menugroup-header, .recent-section-header").each(function () {
            var $h = $(this);
            if ($h.attr("role")) { return; }
            var gid = ($h.find(".menugroup-chevron").attr("id") || "").replace("chevron-", "");
            $h.attr({ role: "button", tabindex: "0" });
            if (gid) { $h.attr("aria-controls", "group-" + gid); }
        });
        $(root).find(".menugroup-header, .recent-section-header").each(function () {
            var gid = ($(this).find(".menugroup-chevron").attr("id") || "").replace("chevron-", "");
            if (gid) { $(this).attr("aria-expanded", $("#group-" + gid).is(":hidden") ? "false" : "true"); }
        });
        $(root).find("a.item[tag]").each(function () {
            if (!this.hasAttribute("tabindex")) { $(this).attr({ tabindex: "0", role: "link" }); }
        });
    }

    function initKeyboardMenu() {
        $(document).on("keydown", "#mainmenu a.item, #mainmenu .menugroup-header, #mainmenu .recent-section-header, #mainmenu .recent-item", function (e) {
            if (e.key === "Enter" || e.key === " ") {
                if ($(e.target).is("input")) { return; }
                e.preventDefault();
                this.click();
            }
        });
        // keep aria-expanded in sync after a group was toggled
        $(document).on("click", "#mainmenu .menugroup-header, #mainmenu .recent-section-header", function () {
            var $h = $(this);
            setTimeout(function () { makeMenuAccessible($h.parent()); }, 260);
        });
    }

    // Only the nodes that were added since the last run are scanned (scanning document.body on every
    // DOM change cost several ms per run on pages that update text every second). Mutations that only
    // touch text / chart readouts add no element with a button, so they are ignored cheaply.
    var a11yTimer = null;
    var a11yPending = [];
    var a11yMenuDirty = false;

    function onA11yMutations(records) {
        for (var i = 0; i < records.length; i++) {
            var added = records[i].addedNodes;
            for (var j = 0; j < added.length; j++) {
                var n = added[j];
                if (n.nodeType !== 1) { continue; }
                if (a11yPending.length < 200) { a11yPending.push(n); }
                else { a11yPending = [document.body]; }
                if (!a11yMenuDirty && (n.id === "mainmenu" || (records[i].target && records[i].target.closest && records[i].target.closest("#mainmenu")))) { a11yMenuDirty = true; }
            }
        }
        if (a11yPending.length === 0 || a11yTimer) { return; }
        a11yTimer = setTimeout(function () {
            a11yTimer = null;
            var nodes = a11yPending; a11yPending = [];
            var menu = a11yMenuDirty; a11yMenuDirty = false;
            for (var k = 0; k < nodes.length; k++) {
                if (nodes[k].isConnected) { labelIconButtons(nodes[k]); }
            }
            if (menu) { makeMenuAccessible($("#mainmenu")); }
        }, 250);
    }

    function initA11y() {
        labelIconButtons(document.body);
        makeMenuAccessible($("#mainmenu"));
        initKeyboardMenu();
        if (window.MutationObserver) {
            new MutationObserver(onA11yMutations).observe(document.body, { childList: true, subtree: true });
        }
    }

    /* ---------------------------------------------------------------
       4. Unsaved changes warning for the proxy rule editor
    --------------------------------------------------------------- */
    var editorDirty = false;
    var editorGuardPass = false;

    window.resetEditorDirty = function () { editorDirty = false; if (window.HrpEditor && window.HrpEditor.bar) { window.HrpEditor.bar.reset(); } };
    // The site editor (script/siteeditor.js) tracks its own fields with a Save bar. Edits to those fields are the bar's
    // business; this flag only keeps covering the sub forms that save themselves ([data-hrp-selfsave]) and the old behaviour
    // when the editor script is not there.
    function barDirty() { return !!(window.HrpEditor && window.HrpEditor.bar && window.HrpEditor.bar.isDirty()); }
    function guardDirty() { return editorDirty || barDirty(); }

    function initEditorGuard() {
        // any user edit inside the editor marks it dirty
        $(document).on("input change", "#httprpEditModal input, #httprpEditModal textarea, #httprpEditModal select", function (e) {
            if (e.originalEvent === undefined || e.originalEvent.isTrusted === false) { return; } //programmatic change while populating
            if ($(this).closest(".ui.dropdown, .search").length && e.type === "input") { /* typing in a dropdown search */ return; }
            if (window.HrpEditor && window.HrpEditor.bar && !$(this).closest("[data-hrp-selfsave]").length) { return; } //tracked by the Save bar
            editorDirty = true;
        });
        // a successful save through the API clears the flag
        $(document).ajaxSuccess(function (ev, xhr, settings) {
            if (!editorDirty || !settings || (settings.type || settings.method || "GET").toUpperCase() === "GET") { return; }
            var u = String(settings.url || "");
            if (u.indexOf("/api/proxy/") !== 0 && u.indexOf("/api/waf/") !== 0) { return; }
            var data = xhr && xhr.responseJSON;
            if (data && data.error !== undefined) { return; }
            editorDirty = false;
        });
        // intercept the ways of closing the editor (capture phase, runs before inline handlers)
        document.addEventListener("click", function (e) {
            if (!guardDirty() || editorGuardPass) { return; }
            var closer = $(e.target).closest("#httprpEditDarkenLayer, .httpProxyEditClosePC, .httpProxyEditCloseMobile");
            if (closer.length === 0) { return; }
            e.stopImmediatePropagation();
            e.preventDefault();
            $("#confirmBox").show();
            window.confirmBox("You have changes in this editor that may not be saved. Close anyway?", function (choice) {
                if (choice === true) {
                    editorDirty = false;
                    editorGuardPass = true;
                    if (barDirty()) { window.HrpEditor.bar.reset(); } //closing discards: the next open starts clean
                    closer[0].click();
                    editorGuardPass = false;
                }
            }, 10);
        }, true);
        // opening the editor again starts clean
        $(document).on("click", "#httpProxyList .editBtn, #httpProxyList [onclick*='editEndpoint']", function () {
            editorDirty = false;
        });
        // let the component kit (script/zxui.js) know about this guard: one registry of everything holding unsaved work
        if (window.ZxUI && ZxUI.unsaved) {
            ZxUI.unsaved.register({ id: "proxy-editor-selfsave", isDirty: function () { return editorDirty && $("#httprpEditModalWrapper").is(":visible"); } });
        }
        window.addEventListener("beforeunload", function (e) {
            if (guardDirty() && $("#httprpEditModalWrapper").is(":visible")) {
                e.preventDefault();
                e.returnValue = "";
            }
        });
    }

    /* ---------------------------------------------------------------
       5. Failed API requests -> toast (rate limited)
    --------------------------------------------------------------- */
    var lastAjaxToast = 0;

    /* A request answered with 401, or redirected to the login page (what the server does when the session cookie is gone or
       expired), means the session ended. Show ONE banner with a sign-in link instead of a stream of failed requests. */
    function endedSession(xhr, settings) {
        if (!xhr || !window.ZxSession) { return false; }
        return ZxSession.isEnd({ status: xhr.status, url: settings && settings.url, responseURL: xhr.responseURL, body: xhr.responseText });
    }
    //signing out by itself is script/sessionend.js (window.ZxSession): it also covers fetch() and the Home page

    /* Read-only (viewer) accounts: the server answers 403 to these admin-only endpoints (mod/auth/router.go, viewerDeniedPrefixes and
       viewerDeniedExact). A page that asks for them anyway got a red toast and a console error on every visit, so once the role is known
       the request is answered with a 403 right here, without a network call, and no toast is shown for such an answer. Keep in step with router.go. */
    var VIEWER_DENIED = ["/api/conf/export", "/api/conf/import", "/api/info/pprof", "/api/system/dbusage", "/api/users/", "/api/cluster/vip/", "/api/cluster/autolink/", "/api/cluster/dashboard", "/api/cluster/events", "/api/fleet/hub/", "/api/history/", "/api/security/audit/", "/api/deployrole/get", "/api/destguard/get", "/api/adminallow/get", "/api/abuse/config", "/api/securityheaders/", "/api/crowdsec/", "/api/dnscleanup/", "/api/security/overview", "/api/baseline/", "/api/netplan/", "/api/cert/download", "/api/ech/export", "/api/ech/fallbacks", "/api/zrok/logs", "/api/proxy/script/", "/web.ssh/", "/plugin.ui/"];
    var VIEWER_DENIED_EXACT = ["/api/proxy/testupstream", "/api/tools/httptest", "/api/tools/tlsinspect", "/api/tools/portcheck", "/api/tools/portscan", "/api/tools/ipscan", "/api/tools/ping", "/api/tools/traceroute", "/api/tools/dns", "/api/tools/whois", "/api/sso/OAuth2/discovery", "/api/proxy/tlscheck", "/api/acme/wizard", "/api/ech/dnscheck"];
    function viewerDenied(url) {
        var u = String(url || "").split("?")[0], i = u.indexOf("/api/");
        if (i < 0) { i = u.indexOf("/web.ssh/"); }
        if (i < 0) { i = u.indexOf("/plugin.ui/"); }
        if (i < 0) { return false; }
        u = u.slice(i);
        return VIEWER_DENIED_EXACT.indexOf(u) >= 0 || VIEWER_DENIED.some(function (p) { return u.indexOf(p) === 0; });
    }
    function initViewerGuard() {
        if (!window.jQuery) { return; }
        //window.ZxIsViewer is set by index.html before any page script runs
        $.ajaxTransport("+*", function (opts) {
            if (!window.ZxIsViewer || !viewerDenied(opts.url)) { return undefined; }
            return { send: function (headers, done) { done(403, "Forbidden", { text: "" }); }, abort: function () {} };
        });
    }
    initViewerGuard();

    function initAjaxErrorToast() {
        $(document).ajaxError(function (ev, xhr, settings) {
            if (window.ZxSession && ZxSession.ended() && (endedSession(xhr, settings) || (xhr && xhr.status === 401))) { return; } //already explained by the banner
            if (!xhr || xhr.statusText === "abort" || xhr.status === 0 && xhr.readyState === 0) { return; }
            if (xhr.status === 403 && viewerDenied(settings && settings.url)) { return; } //a read-only account asking for an admin-only page: the page says so itself
            //The server explains itself in {"error": "..."} (also with HTTP 4xx): show that text, not a bare status code
            var reason = "";
            try {
                var body = xhr.responseJSON || JSON.parse(xhr.responseText);
                if (body && typeof body.error === "string") { reason = body.error; }
            } catch (e) { /* not JSON */ }
            if (reason) { toast(reason, false); return; }
            var now = Date.now();
            if (now - lastAjaxToast < 10000) { return; }
            lastAjaxToast = now;
            var url = String((settings && settings.url) || "").split("?")[0];
            var what = xhr.status ? ("HTTP " + xhr.status) : "network error";
            toast("Request failed (" + what + "): " + url, false);
        });
    }

    /* ---------------------------------------------------------------
       6. Scroll cue for tab bars that scroll sideways on narrow screens: a fade at the cut-off edge
          (classes zx-scroll-start / zx-scroll-end, styled in main.css) so hidden tabs can be discovered
    --------------------------------------------------------------- */
    function updateScrollCue(el) {
        var max = el.scrollWidth - el.clientWidth;
        el.classList.toggle("zx-scroll-end", max > 2 && el.scrollLeft < max - 2);
        el.classList.toggle("zx-scroll-start", max > 2 && el.scrollLeft > 2);
    }
    function initScrollCue() {
        var SEL = ".ui.tabular.menu, .zx-tabs";
        var timer = null;
        function scan() { document.querySelectorAll(SEL).forEach(updateScrollCue); }
        function later() { clearTimeout(timer); timer = setTimeout(scan, 120); }
        document.addEventListener("scroll", function (e) {
            if (e.target && e.target.matches && e.target.matches(SEL)) { updateScrollCue(e.target); }
        }, true);
        window.addEventListener("resize", later);
        new MutationObserver(later).observe(document.body, { childList: true, subtree: true });
        // the chosen tab is brought fully into view (a tab that was half cut off by the edge is no longer a trap on phones)
        document.addEventListener("click", function (e) {
            var tab = e.target.closest && e.target.closest(".ui.tabular.menu > .item, .zx-tabs > .zx-tab");
            if (!tab) { return; }
            var strip = tab.parentNode;
            setTimeout(function () {
                if (strip.scrollWidth <= strip.clientWidth + 2) { return; }
                var tr = tab.getBoundingClientRect(), sr = strip.getBoundingClientRect(), left = tr.left - sr.left + strip.scrollLeft, right = left + tr.width, pad = 40;
                if (left - pad < strip.scrollLeft) { strip.scrollLeft = Math.max(0, left - pad); }
                else if (right + pad > strip.scrollLeft + strip.clientWidth) { strip.scrollLeft = right + pad - strip.clientWidth; }
                updateScrollCue(strip);
            }, 30);
        });
        scan();
    }

    /*
        Selection bar in the place of the list toolbar (components.md 9.4).
        var swap = zxBulkSwap(barElement, toolbarElement);  swap.set(true | false);
        The bar (.zxs-bulk, the element right after the toolbar) is laid over the toolbar: the toolbar keeps its room but is not shown
        (.zxs-swapped), the bar is pulled up by exactly that room and is at least as tall. Nothing below moves when a selection starts
        or ends. The bar stays sticky; the fit follows the toolbar when the window changes size.
        The bar must not be taller than the toolbar either, so it takes the first of its forms that fits (data-fit, see zxpages.css):
        one line in full, one line in three shorter forms, or two lines where the toolbar has two.
    */
    var BULK_FITS = ["", "brief", "brief words", "brief words twoline", "brief icons"], BULK_ONE_LINE = 68;
    window.zxBulkSwap = function (bar, tools) {
        var on = false, ro = null;
        function fit() {
            if (!on || !bar || !tools) { return; }
            bar.style.marginTop = "0"; bar.style.marginBottom = ""; bar.style.minHeight = ""; bar.style.position = "static";
            var room = bar.getBoundingClientRect().top - tools.getBoundingClientRect().top;   // the toolbar and the gap under it
            var h = tools.offsetHeight, form = null;
            for (var i = 0; i < BULK_FITS.length && form === null; i++) {
                bar.setAttribute("data-fit", BULK_FITS[i]);
                var two = BULK_FITS[i].indexOf("twoline") > -1, bh = bar.offsetHeight;
                if (two ? bh <= Math.max(h, 1) : bh <= Math.min(BULK_ONE_LINE, Math.max(h, 48))) { form = BULK_FITS[i]; }
            }
            if (form === null) { bar.setAttribute("data-fit", "brief words twoline"); }   // nothing fits (a very long language): readable comes first
            if (room > 0 && h > 0) {
                bar.style.marginTop = (-room) + "px";
                bar.style.minHeight = h + "px";
                bar.style.marginBottom = Math.max(0, room - bar.offsetHeight) + "px";
            } else { bar.style.marginTop = ""; }
            bar.style.position = "";
        }
        function set(v) {
            v = !!v;
            if (!bar || !tools) { return; }
            if (v === on) { if (v) { fit(); } return; }
            on = v;
            bar.hidden = !v;
            tools.classList.toggle("zxs-swapped", v);
            if (v) {
                fit();
                if (!ro && window.ResizeObserver) { ro = new ResizeObserver(fit); ro.observe(tools); }
                window.addEventListener("resize", fit);
            } else {
                bar.style.marginTop = ""; bar.style.marginBottom = ""; bar.style.minHeight = "";
                window.removeEventListener("resize", fit);
            }
        }
        return { set: set, fit: fit };
    };

    $(function () {
        try {
            initScrollCue();
            initMenuFilter();
            initToastRegion();
            initA11y();
            initEditorGuard();
            initAjaxErrorToast();
        } catch (e) {
            console.error("uxkit init failed", e);
        }
    });
})();
