/*
    Dunree service worker (phone mode). Served by src/pwa.go, which replaces the build token below.

    What it does: keeps the static program files (script, style, images, translations) as a fallback (network first for code, so an update is
    never mixed with old files), so the app still starts when the link is slow,
    and shows /offline.html when a page cannot be fetched at all (VPN off).
    What it never does: touch /api/, plugin pages, the web terminal, any POST, any page (HTML) from the server
    or anything an admin session returned. Pages are always fetched live because index.html holds a one-time
    security token. A page answer with ANY status (login redirect, 401, 500) is handed through unchanged.
*/
const BUILD = "__DUNREE_BUILD__";
const CACHE_PREFIX = "dunree-static-";
const CACHE = CACHE_PREFIX + BUILD;
const OFFLINE = "/offline.html";
const PRECACHE = [OFFLINE, "/img/public/brand/dunree-mark.svg", "/img/public/brand/dunree-mark-dark.svg",
    "/script/safestorage.js", "/script/i18n.js", "/script/jquery-3.6.0.min.js", "/script/semantic/semantic.min.css", "/script/semantic/semantic.min.js"];
const STATIC_PREFIX = ["/script/", "/img/", "/locales/", "/ui/"];
// Program files (script, style, translations) are asked from the server first and the cache is only the fallback, so the first load after an
// update never pairs the new index.html with old scripts. Images and the offline page change rarely: cache first, refreshed in the background.
const CACHE_FIRST_PREFIX = ["/img/"];
const NETWORK_WAIT_MS = 4000;   // a slow link: a cached copy is used when the server has not answered after this long
const STATIC_FILES = ["/main.css", "/darktheme.css"];
const NEVER_PREFIX = ["/api/", "/plugin/", "/plugin.ui/", "/web.ssh/", "/api/v1/"];
const STATIC_EXT = /\.(css|js|svg|png|webp|ico|woff2|json)$/i;

// Decides whether the worker may answer a request from (and store it in) the cache. Exposed for the smoke test.
function isCacheable(url) {
    if (url.origin !== self.location.origin) { return false; }
    const p = url.pathname;
    if (NEVER_PREFIX.some(function (x) { return p.startsWith(x); })) { return false; }
    if (p === OFFLINE) { return true; }
    const inScope = STATIC_FILES.indexOf(p) >= 0 || STATIC_PREFIX.some(function (x) { return p.startsWith(x); });
    if (!inScope || !STATIC_EXT.test(p)) { return false; }
    if (p.startsWith("/locales/") && !/\.json$/i.test(p)) { return false; }
    return true;
}

// A response is stored only when it is a plain, direct, non-HTML answer that the server did not mark no-store.
function isStorable(response) {
    if (!response || !response.ok || response.type !== "basic" || response.redirected) { return false; }
    const ct = (response.headers.get("Content-Type") || "").toLowerCase();
    if (ct.indexOf("text/html") >= 0) { return false; }
    const cc = (response.headers.get("Cache-Control") || "").toLowerCase();
    if (cc.indexOf("no-store") >= 0) { return false; }
    return true;
}

self.addEventListener("install", function (event) {
    // a new version waits (it never takes over by itself) until the person taps Reload (script/pwa.js)
    event.waitUntil(caches.open(CACHE).then(function (cache) {
        return Promise.all(PRECACHE.map(function (u) {
            return fetch(u, { cache: "reload", credentials: "same-origin" }).then(function (r) {
                if ((u === OFFLINE && r.ok) || isStorable(r)) { return cache.put(u, r); }
            }).catch(function () { /* one missing file must not stop the install */ });
        }));
    }));
});

self.addEventListener("activate", function (event) {
    event.waitUntil(caches.keys().then(function (names) {
        return Promise.all(names.filter(function (n) { return n.indexOf(CACHE_PREFIX) === 0 && n !== CACHE; }).map(function (n) { return caches.delete(n); }));
    }).then(function () {
        // first install: take over the open page. After an update this runs only when the person accepted it (SKIP_WAITING).
        return self.clients.claim();
    }));
});

self.addEventListener("message", function (event) {
    const d = event.data || {};
    if (d.type === "SKIP_WAITING") { self.skipWaiting(); }
    else if (d.type === "CLEAR_RUNTIME") {
        // Log out or a 401: drop what was fetched later, but keep what the install stored (the offline page and the brand and start files).
        // Those hold no session data, and nothing would put them back: a worker only precaches when it installs.
        const keep = PRECACHE.map(function (u) { return new URL(u, self.location.origin).href; });
        event.waitUntil(caches.keys().then(function (names) {
            return Promise.all(names.filter(function (n) { return n.indexOf(CACHE_PREFIX) === 0; }).map(function (n) {
                if (n !== CACHE) { return caches.delete(n); }
                return caches.open(n).then(function (c) {
                    return c.keys().then(function (reqs) {
                        return Promise.all(reqs.filter(function (r) { return keep.indexOf(r.url) < 0; }).map(function (r) { return c.delete(r); }));
                    });
                });
            }));
        }));
    }
    else if (d.type === "VERSION" && event.ports && event.ports[0]) { event.ports[0].postMessage({ build: BUILD }); }
});

self.addEventListener("fetch", function (event) {
    const req = event.request;
    if (req.method !== "GET") { return; }                                   // POST, PUT, DELETE: untouched
    const url = new URL(req.url);
    if (url.origin !== self.location.origin) { return; }
    if (NEVER_PREFIX.some(function (x) { return url.pathname.startsWith(x); })) { return; }
    if (req.headers.has("range") || req.headers.has("authorization")) { return; }
    const accept = req.headers.get("accept") || "";
    if (accept.indexOf("text/event-stream") >= 0 || req.headers.get("upgrade") === "websocket") { return; }

    if (req.mode === "navigate") {
        // network only. Only when the fetch itself fails (no network at all) the offline page is shown.
        event.respondWith(fetch(req).catch(function () {
            return caches.open(CACHE).then(function (c) { return c.match(OFFLINE); }).then(function (r) {
                return r || new Response("Can't reach Dunree. Check your VPN.", { status: 503, headers: { "Content-Type": "text/plain; charset=utf-8" } });
            });
        }));
        return;
    }

    if (!isCacheable(url)) { return; }                                       // everything else: network only

    const cacheFirst = CACHE_FIRST_PREFIX.some(function (x) { return url.pathname.startsWith(x); }) || url.pathname === OFFLINE;
    event.respondWith(caches.open(CACHE).then(function (cache) {
        return cache.match(req).then(function (hit) {
            // no-cache: the browser's own HTTP cache must not hand out an old file either (a cheap 304 when nothing changed)
            const live = fetch(cacheFirst ? req : new Request(req, { cache: "no-cache" })).then(function (res) {
                if (isStorable(res)) { cache.put(req, res.clone()); }
                return res;
            });
            try { event.waitUntil(live.catch(function () {})); } catch (e) { /* the answer below keeps the worker alive anyway */ }
            if (!hit) { return live; }
            if (cacheFirst) { return hit; }                                   // stale while revalidate
            return new Promise(function (resolve) {                           // network first, the cache when it fails or is too slow
                let done = false;
                function finish(r) { if (!done) { done = true; clearTimeout(timer); resolve(r); } }
                const timer = setTimeout(function () { finish(hit); }, NETWORK_WAIT_MS);
                live.then(function (res) { finish(res.status >= 500 ? hit : res); }, function () { finish(hit); });
            });
        });
    }));
});
