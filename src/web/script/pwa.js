/*
    Dunree phone mode (window.ZxPwa): service worker, safe update prompt, install help, theme colour.

    - Registers /sw.js (src/pwa.go serves it without a login). The worker keeps only static program files and the offline page,
      never the API and never a page (see sw.js). A failed registration is silent for the person: Dunree stays a normal web page.
    - A new worker waits. A banner "A new version of Dunree is ready" offers Reload / Later. Nothing reloads under your hands:
      not while a form has unsaved changes, not while an update is running.
    - Install help: one dismissable card (phone home) in plain words for Android Chrome, iPhone Safari, and the addresses that
      can only be added as a shortcut (plain http, self-signed certificate).
    - Keeps <meta name="theme-color"> in step with the theme the person picked in Dunree (the manifest can hold only one colour).
    Everything stored on the phone by this file is a per-viewer convenience (zxStore: "Not now" for 30 days).
*/
(function () {
    "use strict";
    if (window.ZxPwa) { return; }
    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function N_(s) { return s; }
    var store = window.zxStore || { get: function () { return null; }, set: function () {}, remove: function () {} };
    var DAY = 86400000;

    var ZxPwa = window.ZxPwa = { regError: null, registration: null, info: null };
    var deferred = null, installed = false, accepted = false;
    var listeners = [];
    // a listener that returns false is removed (a card that was taken out of the page)
    function changed() { listeners = listeners.filter(function (f) { try { return f() !== false; } catch (e) { return true; /* a listener must not stop the others */ } }); }
    ZxPwa.onChange = function (fn) { listeners.push(fn); };
    ZxPwa.notify = changed;

    /* ---------------------------------------------------------------- environment */
    ZxPwa.isStandalone = function () {
        try { if (window.matchMedia("(display-mode: standalone)").matches || window.matchMedia("(display-mode: minimal-ui)").matches) { return true; } } catch (e) { /* no matchMedia */ }
        return navigator.standalone === true;
    };
    ZxPwa.isIOS = function () {
        var ua = navigator.userAgent || "";
        return /iPad|iPhone|iPod/.test(ua) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
    };
    ZxPwa.isInAppBrowser = function () {
        return /FBAN|FBAV|Instagram|Line\/|Twitter|MicroMessenger|Snapchat|LinkedInApp|GSA\//.test(navigator.userAgent || "");
    };
    ZxPwa.canPrompt = function () { return !!deferred && !installed; };

    /* ---------------------------------------------------------------- install: what can this address do? */
    // kind: installed | prompt | ios | inapp | insecure | selfsigned | menu
    ZxPwa.installKind = function () {
        if (installed || ZxPwa.isStandalone()) { return "installed"; }
        if (!window.isSecureContext) { return "insecure"; }
        if (deferred) { return "prompt"; }
        if (ZxPwa.isIOS()) { return ZxPwa.isInAppBrowser() ? "inapp" : "ios"; }
        var tls = ZxPwa.info && ZxPwa.info.WebUITLS;
        // a server with its own certificate authority (-webui_tls auto): until the worker is registered the device does not trust it (yet)
        if ((tls === "auto" && !ZxPwa.registration) || ZxPwa.regError) { return "selfsigned"; }
        return "menu";
    };
    ZxPwa.dismissedRecently = function () {
        if (store.get("pwaInstallNever") === "1") { return true; }
        var v = parseInt(store.get("pwaInstallNotNow") || "0", 10);
        return v > 0 && Date.now() - v < 30 * DAY;
    };
    ZxPwa.promptInstall = function () {
        if (!deferred) { return Promise.resolve("none"); }
        var ev = deferred;
        deferred = null;
        ev.prompt();
        return ev.userChoice.then(function (c) { changed(); return c && c.outcome; }, function () { changed(); return "dismissed"; });
    };
    window.addEventListener("beforeinstallprompt", function (e) { e.preventDefault(); deferred = e; changed(); });
    window.addEventListener("appinstalled", function () { installed = true; deferred = null; changed(); });

    function el(tag, cls, text) { var n = document.createElement(tag); if (cls) { n.className = cls; } if (text !== undefined) { n.textContent = text; } return n; }

    // Builds the card for the current situation. opts.dismissable adds "Not now". Returns null when nothing is to be shown.
    ZxPwa.buildInstallCard = function (opts) {
        opts = opts || {};
        var kind = ZxPwa.installKind();
        if (kind === "installed") { return null; }
        var card = el("section", "zx-pwa-card");
        card.setAttribute("data-pwa-kind", kind);
        card.setAttribute("aria-label", t("Install Dunree on this phone"));
        var head = el("h3", "zx-pwa-card__title", t("Install Dunree on this phone"));
        card.appendChild(head);
        function para(text) { card.appendChild(el("p", "zx-pwa-card__text", text)); }
        function steps(list) {
            var ol = el("ol", "zx-pwa-steps");
            list.forEach(function (s, i) {
                var li = el("li", "zx-pwa-steps__item");
                li.appendChild(el("span", "zx-pwa-steps__n", String(i + 1)));
                li.appendChild(el("span", "zx-pwa-steps__t", s));
                ol.appendChild(li);
            });
            card.appendChild(ol);
        }
        // the shortcut steps, written out here (Dunree does not serve the guide file, so there is no link that could lead nowhere)
        function shortcutSteps() {
            steps(ZxPwa.isIOS()
                ? [t("Tap the Share button (the square with an arrow)."), t("Scroll down and tap Add to Home Screen."), t("Tap Add.")]
                : [t("Open the browser menu (the three dots)."), t("Tap Add to Home screen or Install app."), t("Tap Add.")]);
        }
        var actions = el("div", "zx-pwa-card__actions");
        if (kind === "prompt") {
            para(t("Open Dunree from your home screen like an app. It starts fast and shows a clear message when your VPN is off."));
            var b = el("button", "zx-btn zx-btn--primary zx-pwa-install", t("Install app"));
            b.type = "button";
            b.addEventListener("click", function () { ZxPwa.promptInstall().then(function () { if (opts.onDone) { opts.onDone(); } }); });
            actions.appendChild(b);
        } else if (kind === "ios") {
            para(t("On iPhone this is done with the Share button of the browser."));
            steps([t("Tap the Share button (the square with an arrow)."), t("Scroll down and tap Add to Home Screen."), t("Tap Add.")]);
        } else if (kind === "inapp") {
            para(t("Open this page in Safari first. Then use the Share button and choose Add to Home Screen."));
        } else if (kind === "insecure") {
            para(t("Install is not available on this address. Your phone only offers real installation over a trusted HTTPS address. You can still add a shortcut to your home screen."));
            shortcutSteps();
        } else if (kind === "selfsigned") {
            para(t("This address uses a certificate your phone does not trust, so it can only be added as a shortcut. For a real app install, open Dunree through a trusted HTTPS address (a certificate your phone accepts)."));
            shortcutSteps();
            if (window.ZxPwaTrust && ZxPwaTrust.needed()) {
                var tb = el("button", "zx-btn zx-btn--primary zx-pwa-trust", t("Make this app installable"));
                tb.type = "button";
                tb.addEventListener("click", function () { ZxPwaTrust.openSheet(); });
                actions.appendChild(tb);
            }
        } else {
            para(t("Open the browser menu and choose Install app or Add to Home screen."));
            shortcutSteps();
        }
        if (opts.dismissable) {
            var no = el("button", "zx-btn zx-btn--ghost zx-pwa-dismiss", t("Not now"));
            no.type = "button";
            no.addEventListener("click", function () { store.set("pwaInstallNotNow", String(Date.now())); if (opts.onDone) { opts.onDone(); } changed(); });
            actions.appendChild(no);
            var never = el("button", "zx-btn zx-btn--ghost zx-pwa-dismiss", t("Don't show again"));
            never.type = "button";
            never.addEventListener("click", function () { store.set("pwaInstallNever", "1"); if (opts.onDone) { opts.onDone(); } changed(); });
            actions.appendChild(never);
        }
        if (actions.children.length) { card.appendChild(actions); }
        return card;
    };

    // The same card in a sheet (More menu row "Install on this phone")
    ZxPwa.openInstallSheet = function () {
        if (!window.ZxUI || !ZxUI.drawer) { return; }
        var drw = ZxUI.drawer({ title: t("Install Dunree on this phone") });
        function fill() {
            $(drw.body).empty();
            var c = ZxPwa.buildInstallCard({ onDone: function () { drw.close(); } });
            if (c) { c.querySelector(".zx-pwa-card__title").remove(); drw.body.appendChild(c); }
            else { drw.body.appendChild(el("p", "zx-pwa-card__text", t("Dunree is already installed on this phone."))); }
        }
        fill();
    };

    /* ---------------------------------------------------------------- theme colour */
    var themeMetas = [];
    function initThemeMeta() {
        var list = document.querySelectorAll('meta[name="theme-color"]');
        themeMetas = Array.prototype.slice.call(list);
        document.addEventListener("zoraxy:theme", syncThemeColor);
        syncThemeColor();
    }
    function syncThemeColor() {
        if (!themeMetas.length) { return; }
        var stored = store.get("theme");
        var single = document.getElementById("zxThemeColor");
        if (stored === "dark" || stored === "light") {
            themeMetas.forEach(function (m) { if (m.parentNode) { m.parentNode.removeChild(m); } });
            if (!single) { single = document.createElement("meta"); single.name = "theme-color"; single.id = "zxThemeColor"; document.head.appendChild(single); }
            single.content = stored === "dark" ? "#1a1a1e" : "#ffffff";
        } else {
            if (single && single.parentNode) { single.parentNode.removeChild(single); }
            themeMetas.forEach(function (m) { if (!m.parentNode) { document.head.appendChild(m); } });
        }
    }

    /* ---------------------------------------------------------------- update prompt */
    var banner = null, later = false;
    function updateRunning() {
        // an update that is running (or the server is restarting) never gets a reload prompt
        return new Promise(function (resolve) {
            if (!window.jQuery) { resolve(false); return; }
            window.jQuery.ajax({ url: "/api/updater/status", dataType: "json", cache: false, timeout: 4000 }).done(function (s) {
                resolve(!!s && (s.state === "running" || s.state === "restarting"));
            }).fail(function () { resolve(false); });
        });
    }
    function busy() {
        if (document.body.classList.contains("zx-has-savebar")) { return true; }
        try { if (window.ZxUI && ZxUI.hasUnsaved && ZxUI.hasUnsaved()) { return true; } } catch (e) { /* ignore */ }
        return false;
    }
    function hideBanner() { if (banner && banner.parentNode) { banner.parentNode.removeChild(banner); } banner = null; }
    function showBanner(worker) {
        if (banner || later) { return; }
        banner = el("div", "zx-pwa-update");
        banner.id = "zxPwaUpdate";
        banner.setAttribute("role", "status");
        banner.appendChild(el("span", "zx-pwa-update__text", t("A new version of Dunree is ready. Reload to use it.")));
        var row = el("span", "zx-pwa-update__actions");
        var r = el("button", "zx-btn zx-btn--primary zx-btn--sm", t("Reload")); r.type = "button";
        var l = el("button", "zx-btn zx-btn--ghost zx-btn--sm", t("Later")); l.type = "button";
        r.addEventListener("click", function () { accepted = true; hideBanner(); try { worker.postMessage({ type: "SKIP_WAITING" }); } catch (e) { location.reload(); } });
        l.addEventListener("click", function () { later = true; hideBanner(); });
        row.appendChild(r); row.appendChild(l); banner.appendChild(row);
        document.body.appendChild(banner);
    }
    function offerWhenSafe(reg) {
        var tries = 0;
        (function check() {
            if (!reg.waiting || later || banner) { return; }
            if (busy()) { setTimeout(check, 15000); return; }
            updateRunning().then(function (running) {
                if (running || busy()) { if (tries++ < 2000) { setTimeout(check, 15000); } return; }
                if (reg.waiting) { showBanner(reg.waiting); }
            });
        })();
    }

    /* ---------------------------------------------------------------- service worker */
    function register(info) {
        if (!("serviceWorker" in navigator)) { return; }
        if (!window.isSecureContext) { return; }
        var dev = !!(info && info.Development);
        var devOK = store.get("pwaDev") === "1";
        if (dev && !devOK) {
            // hot reload of files from disk must keep working: no worker, and no stale one from an earlier run
            navigator.serviceWorker.getRegistrations().then(function (rs) { rs.forEach(function (r) { r.unregister(); }); }).catch(function () {});
            return;
        }
        navigator.serviceWorker.register("/sw.js", { scope: "/", updateViaCache: "none" }).then(function (reg) {
            ZxPwa.registration = reg;
            if (reg.waiting && navigator.serviceWorker.controller) { offerWhenSafe(reg); }
            reg.addEventListener("updatefound", function () {
                var w = reg.installing;
                if (!w) { return; }
                w.addEventListener("statechange", function () {
                    if (w.state === "installed" && navigator.serviceWorker.controller) { later = false; offerWhenSafe(reg); }
                });
            });
            document.addEventListener("visibilitychange", function () { if (!document.hidden) { reg.update().catch(function () {}); } });
            setInterval(function () { reg.update().catch(function () {}); }, 6 * 3600 * 1000);
            changed();
        }).catch(function (e) {
            ZxPwa.regError = String(e && e.message || e);
            if (window.console) { console.info("Dunree: the service worker could not be registered (" + ZxPwa.regError + "). The page works as a normal web page."); }
            changed();
        });
        var reloaded = false;
        navigator.serviceWorker.addEventListener("controllerchange", function () {
            // the first install also changes the controller (clients.claim): only reload after the person tapped Reload
            if (!accepted || reloaded) { return; }
            reloaded = true;
            location.reload();
        });
    }

    // "nothing from your session is stored on the phone": on log out and when the session ended, the worker drops its cache
    function clearRuntime() {
        try {
            if (navigator.serviceWorker && navigator.serviceWorker.controller) { navigator.serviceWorker.controller.postMessage({ type: "CLEAR_RUNTIME" }); }
        } catch (e) { /* ignore */ }
    }
    ZxPwa.clearRuntime = clearRuntime;

    function init() {
        initThemeMeta();
        if (ZxPwa.isStandalone()) { document.documentElement.classList.add("zx-standalone"); }
        if (window.jQuery) {
            window.jQuery(document).ajaxComplete(function (ev, xhr, opt) {
                if (opt && /\/api\/auth\/logout/.test(opt.url || "")) { clearRuntime(); }
            });
            window.jQuery(document).ajaxError(function (ev, xhr) { if (xhr && xhr.status === 401) { clearRuntime(); } });
        }
        var done = function (info) { ZxPwa.info = info || null; register(info); changed(); };
        fetch("/api/info/x", { credentials: "same-origin", cache: "no-store" }).then(function (r) { return r.json(); }).then(done, function () { done(null); });
    }
    if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
})();
