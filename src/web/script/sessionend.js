/*
    Session end (window.ZxSession): when the admin server says the sign-in ended, sign the person out by itself.

    One shared helper for everything that talks to the admin server: jQuery requests (uxkit.js hooks them), fetch() (wrapped here,
    so every fetch user is covered) and the Home phone page (it uses jQuery with global:false, the XHR hook still sees it).

      ZxSession.isEnd({status, url, responseURL, body})   true when the answer means "the session ended" (pure, testable)
      ZxSession.safeNext(value, origin)                   a same-origin relative path, or "" (pure, testable; login.html has the twin)
      ZxSession.end()                                     stop everything, clean up, sign out, go to /login.html (once)

    What counts as the end: the admin server's own plain "Unauthorized" 401, or a redirect to /login.html. Not counted: the login
    calls themselves (/api/auth/*), plugin pages (a 401 passed through from a plugin), JSON {"error"} bodies.
    Loop guard: never on the login / reset / offline pages; after three endings within 20 seconds the page stops redirecting
    and keeps the banner with a Sign-in button.
*/
(function () {
    "use strict";
    var ZxSession = window.ZxSession = {};
    var ended = false;
    var AUTH_CALL = /\/api\/auth\/(login|logout|checkLogin|authEnabled|register|userCount|setupTokenRequired)$/;
    var NO_PAGES = /\/(login|reset|offline)\.html$/;
    function tr(s) { return typeof window.t === "function" ? window.t(s) : s; }

    ZxSession.isEnd = function (r) {
        if (!r) { return false; }
        var url = String(r.url || "").split("?")[0];
        if (AUTH_CALL.test(url)) { return false; }
        if (r.status === 401) {
            if (/\/plugin(\.ui)?\//.test(url)) { return false; }
            return /^\s*(401 - )?Unauthorized\s*$/i.test(String(r.body || ""));
        }
        var ru = String(r.responseURL || "");
        return /\/login\.html(\?|#|$)/.test(ru) && !/\/login\.html(\?|#|$)/.test(url);
    };

    // same-origin, relative, never the login page itself, no scheme tricks (//host, /\host, javascript:)
    ZxSession.safeNext = function (value, origin) {
        value = String(value || "");
        if (!value || value.charAt(0) !== "/" || /^\/[\/\\]/.test(value) || /[\u0000-\u001f\\]/.test(value)) { return ""; }
        try {
            var base = origin || window.location.origin;
            var u = new URL(value, base);
            if (u.origin !== base) { return ""; }
            if (/\/(login|reset)\.html$/.test(u.pathname)) { return ""; }
            return u.pathname + u.search + u.hash;
        } catch (e) { return ""; }
    };

    function onNoPage() { return NO_PAGES.test(window.location.pathname); }
    function dirty() {
        try { return !!(window.ZxUI && ZxUI.unsaved && ZxUI.unsaved.any()); } catch (e) { return false; }
    }
    function stopEverything() {
        //stop timers: ids are small increasing numbers, clear every one handed out so far
        var top = window.setTimeout(function () { }, 0);
        for (var i = 0; i <= top; i++) { window.clearTimeout(i); window.clearInterval(i); }
        if (window.jQuery) {
            //refuse new requests (except the sign-out call) and abort the running ones
            jQuery.ajaxPrefilter(function (o, oo, jq) { if (!/\/api\/auth\/logout/.test(o.url || "")) { jq.abort(); } });
        }
    }
    function cleanClient() {
        try { window.sessionStorage.clear(); } catch (e) { }
        try { if (window.ZxPwa && ZxPwa.clearRuntime) { ZxPwa.clearRuntime(); } } catch (e) { }
        try {
            if (window.caches && caches.keys) {
                caches.keys().then(function (ns) { ns.forEach(function (n) { if (/runtime|api/i.test(n)) { caches.delete(n); } }); });
            }
        } catch (e) { }
    }
    function bestEffortLogout() {
        try { var meta = document.querySelector('meta[name="zoraxy.csrf.Token"]'); return origFetch("/api/auth/logout", { method: "POST", headers: { "X-CSRF-Token": meta ? meta.getAttribute("content") : "" }, credentials: "same-origin", cache: "no-store", keepalive: true }).catch(function () { }); } catch (e) { return Promise.resolve(); }
    }
    function loopTripped() {
        try {
            var now = Date.now(), list = JSON.parse(window.localStorage.getItem("zxSessionEnds") || "[]").filter(function (x) { return now - x < 20000; });
            list.push(now);
            window.localStorage.setItem("zxSessionEnds", JSON.stringify(list));
            return list.length > 3;
        } catch (e) { return false; }
    }
    function banner(unsaved, tripped) {
        var bar = document.createElement("div");
        bar.className = "zx-session-banner";
        bar.setAttribute("role", "alert");
        var msg = document.createElement("span");
        msg.className = "zx-session-banner__msg";
        msg.textContent = (unsaved || tripped) ? tr("Your session ended. Work on this page that is not saved may be lost.") : tr("Your session ended. Taking you to sign in...");
        bar.appendChild(msg);
        if (unsaved || tripped) {
            var link = document.createElement("a");
            link.href = ZxSession.loginUrl();
            link.className = "zx-btn zx-btn--primary zx-session-banner__link";
            link.textContent = tr("Sign in again");
            bar.appendChild(link);
        }
        document.body.appendChild(bar);
        document.body.classList.add("zx-session-ended");
    }
    ZxSession.loginUrl = function () {
        var next = ZxSession.safeNext(window.location.pathname + window.location.search + window.location.hash);
        return "/login.html?ended=1" + (next && next !== "/" ? "&next=" + encodeURIComponent(next) : "");
    };
    ZxSession.ended = function () { return ended; };
    ZxSession.end = function () {
        if (ended || onNoPage()) { return; }
        ended = true;
        var unsaved = dirty();
        var tripped = loopTripped();
        var url = ZxSession.loginUrl();
        stopEverything();
        cleanClient();
        if (document.body) { banner(unsaved, tripped); } else { document.addEventListener("DOMContentLoaded", function () { banner(unsaved, tripped); }); }
        var out = bestEffortLogout();
        if (unsaved || tripped) { return; }
        var go = function () { window.location.replace(url); };
        window.setTimeout(go, 1500); //created after stopEverything, so it survives
        void out;
    };

    //fetch(): wrap once, every fetch user is covered
    var origFetch = window.fetch ? window.fetch.bind(window) : null;
    if (origFetch) {
        window.fetch = function (input, init) {
            if (ended && !/\/api\/auth\/logout/.test(String(input && input.url || input))) { return Promise.reject(new DOMException("session ended", "AbortError")); }
            var url = String(input && input.url || input);
            return origFetch(input, init).then(function (resp) {
                try {
                    var same = new URL(url, window.location.href).origin === window.location.origin;
                    if (same && !ended) {
                        if (resp.status === 401) {
                            resp.clone().text().then(function (b) { if (ZxSession.isEnd({ status: 401, url: url, body: b })) { ZxSession.end(); } }, function () { });
                        } else if (resp.redirected && ZxSession.isEnd({ status: resp.status, url: url, responseURL: resp.url })) {
                            ZxSession.end();
                        }
                    }
                } catch (e) { }
                return resp;
            });
        };
    }
    ZxSession.hookXhr = function ($) {
        if (!$.ajaxSettings || typeof $.ajaxSettings.xhr !== "function") { return; }
        var origXhr = $.ajaxSettings.xhr;
        $.ajaxSettings.xhr = function () {
            var x = origXhr.apply(this, arguments), settings = this;
            try {
                x.addEventListener("load", function () {
                    if (ZxSession.isEnd({ status: x.status, responseURL: x.responseURL, url: settings.url, body: x.status === 401 ? x.responseText : "" })) { ZxSession.end(); }
                });
            } catch (e) { }
            return x;
        };
        $(document).ajaxComplete(function (ev, xhr, settings) {
            if (ZxSession.isEnd({ status: xhr.status, responseURL: xhr.responseURL, url: settings && settings.url, body: xhr.responseText })) { ZxSession.end(); }
        });
    };
    window.zxSessionExpired = ZxSession.end; // old name
    if (window.jQuery) { ZxSession.hookXhr(window.jQuery); } //loaded right after jQuery: every request is watched, also the Home page's quiet ones
})();
