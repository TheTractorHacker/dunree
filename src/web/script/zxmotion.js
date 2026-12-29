/*
    Dunree admin UI - motion helpers (window.ZxMotion).  Styles: ui/zxmotion.css.  Notes: docs/ux/motion.md.

    What moves, and who starts it
      ZxMotion.pageIn(el)        the page that was just opened: fades and rises 8px, its cards / tiles / first rows arrive one after the other
      (observer)                 content that arrives later (a table filled after a fetch, a card added by an action) arrives the same way, once
                                 per page visit for a block that is re-rendered by a timer, so a refresh never flickers
      (observer)                 numbers in .zx-stat__value / .ph-tile__num / [data-zx-count] count up to their new value (integers only)
      ZxMotion.slide($el, open)  a menu group opens and closes (height + opacity)
      ZxMotion.leave(el, done)   a dialog, drawer, toast or row leaves; done runs when it is gone
      ZxMotion.removeRow(tr)     a table row fades out, then is removed
      ZxMotion.tick(button)      the button shows a tick for a moment ("Saved")
      ZxMotion.nav               the sliding page marker of the side menu, the icon rail, the swipe-down of the phone page menu
    Everything is a no-op under prefers-reduced-motion (the CSS also stops the animations).  Only transform and opacity change,
    except the menu group height, the rail width and the count-up text.  No animation is longer than 400 ms and none blocks a click.
*/
(function () {
    "use strict";
    if (window.ZxMotion) { return; }

    var mq = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
    function reduced() { return !!(mq && mq.matches); }
    function isPhone() { return typeof window.zxIsPhone === "function" ? window.zxIsPhone() : window.innerWidth < 750; }
    var DUR = 180;
    var EASE = "cubic-bezier(0.2, 0.7, 0.2, 1)";
    var visit = 0;   // counts page openings: a block re-rendered by a timer animates once per visit, not on every refresh

    /* ----------------------------------------------------------------------------- page in */
    function pageIn(el) {
        if (!el) { return; }
        visit++;
        if (reduced()) { return; }
        el.classList.remove("zx-page-enter");
        void el.offsetWidth;
        el.classList.add("zx-page-enter");
        var off = function () { el.classList.remove("zx-page-enter"); el.removeEventListener("animationend", off); };
        el.addEventListener("animationend", off);
        setTimeout(off, 600);
        reveal(el);
    }

    var RISE_SEL = ".zx-stat, .ph-tile, .zx-card, .zx-empty, .zx-sectionhead, .zx-table tbody > tr";
    function inReach(e) {
        var r = e.getBoundingClientRect();
        return r.bottom > 0 && r.top < (window.innerHeight || 800) * 1.4 && r.width > 0;
    }
    function rise(list) {
        var n = 0;
        for (var i = 0; i < list.length && n < 24; i++) {
            var e = list[i];
            if (e.__zxR === visit || !inReach(e)) { continue; }
            e.__zxR = visit;
            e.style.setProperty("--zx-i", String(Math.min(n, 8)));
            e.classList.add("zx-rise");
            (function (x) {
                var off = function () { x.classList.remove("zx-rise"); x.style.removeProperty("--zx-i"); x.removeEventListener("animationend", off); };
                x.addEventListener("animationend", off);
                setTimeout(off, 900);
            })(e);
            n++;
        }
    }
    function reveal(root) {
        if (reduced() || !root) { return; }
        var items = root.querySelectorAll(RISE_SEL), rows = new Map(), list = [];
        for (var i = 0; i < items.length; i++) {
            var e = items[i];
            if (e.parentElement && e.parentElement.closest(".zx-rise")) { continue; }   // inside something that already rises
            if (e.matches("tr")) {
                var c = rows.get(e.parentElement) || 0;
                if (c >= 8) { continue; }
                rows.set(e.parentElement, c + 1);
            }
            list.push(e);
        }
        rise(list);
    }

    /* ----------------------------------------------------------------------------- content that arrives later */
    function visiblePage(e) {
        var p = e.closest(".functiontab");
        return !p || (p.offsetParent !== null);
    }
    function onAdded(records) {
        if (reduced() || document.hidden) { return; }
        var byParent = new Map();
        records.forEach(function (rec) {
            if (!rec.addedNodes.length) { return; }
            var info = byParent.get(rec.target) || { added: [], removed: 0 };
            for (var i = 0; i < rec.addedNodes.length; i++) { if (rec.addedNodes[i].nodeType === 1) { info.added.push(rec.addedNodes[i]); } }
            info.removed += rec.removedNodes.length;
            byParent.set(rec.target, info);
        });
        byParent.forEach(function (info, parent) {
            if (!info.added.length || !parent.isConnected || !visiblePage(parent)) { return; }
            var first = parent.__zxV !== visit;
            if (!first && (info.removed > 0 || info.added.length > 3)) { return; }   // a timer refresh, not something new
            parent.__zxV = visit;
            var found = [];
            info.added.forEach(function (n) {
                if (n.classList && (n.classList.contains("zx-leave") || n.classList.contains("zx-page-enter"))) { return; }
                if (n.matches && n.matches(RISE_SEL)) { found.push(n); }
                if (n.querySelectorAll && found.length < 24) { Array.prototype.push.apply(found, n.querySelectorAll(RISE_SEL)); }
            });
            var out = [], rows = 0;
            found.forEach(function (e) {
                if (e.parentElement && e.parentElement.closest(".zx-rise")) { return; }
                if (e.matches("tr") && rows++ >= 8) { return; }
                out.push(e);
            });
            rise(out);
        });
    }

    /* ----------------------------------------------------------------------------- numbers count up */
    var NUM = /^(\D*?)(\d{1,3}(?:,\d{3})+|\d+)(\D*)$/;
    function countTarget(node) {
        var el = node.nodeType === 1 ? node : node.parentElement;
        return el && el.closest ? el.closest(".zx-stat__value, .ph-tile__num, [data-zx-count]") : null;
    }
    function countUp(el) {
        if (reduced() || document.hidden || el.offsetParent === null) { el.__zxLast = null; return; }
        var text = el.textContent;
        if (el.__zxLast !== undefined && el.__zxLast !== null && text === el.__zxLast) { return; }   // our own write
        var m = NUM.exec(text.trim());
        if (!m) { el.__zxN = undefined; return; }
        if (/^\.\d/.test(m[3])) { el.__zxN = undefined; return; }   // a decimal: shown as it comes
        var to = parseInt(m[2].replace(/,/g, ""), 10);
        var from = el.__zxN === undefined ? 0 : el.__zxN;
        el.__zxN = to;
        if (to === from || to > 1e9) { return; }
        if (el.__zxRaf) { cancelAnimationFrame(el.__zxRaf); }
        var commas = m[2].indexOf(",") >= 0, pre = m[1], post = m[3];
        var dur = Math.min(360, 180 + Math.abs(to - from) * 2);
        var t0 = null;
        function fmt(v) { var s = String(Math.round(v)); if (commas) { s = s.replace(/\B(?=(\d{3})+(?!\d))/g, ","); } return pre + s + post; }
        function frame(ts) {
            if (t0 === null) { t0 = ts; }
            var p = Math.min(1, (ts - t0) / dur), e = 1 - Math.pow(1 - p, 3);
            var out = p >= 1 ? text : fmt(from + (to - from) * e);
            el.__zxLast = out;
            if (el.textContent !== out) { el.textContent = out; }
            if (p < 1) { el.__zxRaf = requestAnimationFrame(frame); } else { el.__zxRaf = 0; }
        }
        el.__zxRaf = requestAnimationFrame(frame);
    }
    function onText(records) {
        var seen = new Set();
        records.forEach(function (rec) {
            var el = countTarget(rec.target);
            if (el && !seen.has(el)) { seen.add(el); countUp(el); }
            for (var i = 0; i < rec.addedNodes.length; i++) {
                var n = rec.addedNodes[i];
                var t = countTarget(n);
                if (t && !seen.has(t)) { seen.add(t); countUp(t); }
            }
        });
    }

    /* ----------------------------------------------------------------------------- a menu group opens and closes */
    function rawEl(x) { return x && x.jquery ? x[0] : x; }
    // While the first page is still loading the side menu does not animate: groups take their final state at once
    // (index.html sets window.zxNavSettled when the landing page is open). A click or key press ends that early.
    var acted = false;
    ["pointerdown", "keydown"].forEach(function (ev) { document.addEventListener(ev, function () { acted = true; }, true); });

    function slide(target, open, done) {
        var el = rawEl(target);
        if (!el) { return; }
        if (el.__zxAnim) { try { el.__zxAnim.cancel(); } catch (e) {} el.__zxAnim = null; }
        el.style.overflow = "";
        var menu = !!(el.classList && el.classList.contains("menugroup-items"));
        function finish() { el.__zxAnim = null; el.style.overflow = ""; if (!open) { el.style.display = "none"; } if (done) { done(); } if (ZxMotion.nav) { ZxMotion.nav.update(true); } if (menu && window.ZxNav) { ZxNav.syncAria(); } }
        if (open) {
            el.style.display = "";
            if (getComputedStyle(el).display === "none") { el.style.display = "block"; }
        } else if (el.style.display === "none" || getComputedStyle(el).display === "none") { finish(); return; }
        if (reduced() || !el.animate || (menu && !acted && !window.zxNavSettled)) { finish(); return; }
        var h = el.scrollHeight;
        el.style.overflow = "hidden";
        var frames = open ? [{ height: "0px", opacity: 0 }, { height: h + "px", opacity: 1 }] : [{ height: el.offsetHeight + "px", opacity: 1 }, { height: "0px", opacity: 0 }];
        var a = el.animate(frames, { duration: DUR, easing: EASE });
        el.__zxAnim = a;
        a.onfinish = finish;
        a.oncancel = function () { el.style.overflow = ""; };
        if (ZxMotion.nav) { ZxMotion.nav.track(DUR + 60); }
    }

    /* ----------------------------------------------------------------------------- things that leave */
    function leave(el, done) {
        if (!el) { if (done) { done(); } return; }
        if (reduced()) { if (done) { done(); } return; }
        el.classList.add("zx-leaving");
        var gone = false;
        function end() { if (gone) { return; } gone = true; if (done) { done(); } }
        el.addEventListener("animationend", function (e) { if (e.target === el || el.contains(e.target)) { end(); } });
        setTimeout(end, 220);
    }
    function removeRow(tr, done) {
        if (!tr) { return; }
        if (reduced()) { if (tr.parentNode) { tr.parentNode.removeChild(tr); } if (done) { done(); } return; }
        tr.classList.add("zx-leave");
        setTimeout(function () { if (tr.parentNode) { tr.parentNode.removeChild(tr); } if (done) { done(); } }, 200);
    }
    function tick(btn, ms) {
        if (!btn) { return; }
        btn.classList.add("is-done");
        setTimeout(function () { btn.classList.remove("is-done"); }, ms || 1400);
    }

    /* ----------------------------------------------------------------------------- side menu: sliding marker, rail, phone sheet */
    var nav = (function () {
        var ind = null, menu = null, until = 0, looping = false;
        function build() {
            menu = document.getElementById("mainmenu");
            if (!menu || ind) { return; }
            ind = document.createElement("div");
            ind.id = "zxNavInd";
            ind.setAttribute("aria-hidden", "true");
            menu.insertBefore(ind, menu.firstChild);
            menu.classList.add("zx-nav-ind");
        }
        function update(instant) {
            if (!ind) { build(); }
            if (!ind) { return; }
            var a = menu.querySelector("a.item.active") || menu.querySelector("a.item[aria-current='page']");
            if (!a || a.offsetParent === null) { ind.style.opacity = "0"; return; }
            var m = menu.getBoundingClientRect(), r = a.getBoundingClientRect();
            if (!r.height) { ind.style.opacity = "0"; return; }
            var first = ind.style.opacity !== "1";
            ind.classList.toggle("is-instant", !!instant || first || reduced());
            ind.style.width = r.width + "px";
            ind.style.height = r.height + "px";
            ind.style.transform = "translate(" + Math.round(r.left - m.left) + "px, " + Math.round(r.top - m.top) + "px)";
            ind.style.opacity = "1";
        }
        function track(ms) {
            until = Math.max(until, performance.now() + ms);
            if (looping) { return; }
            looping = true;
            (function step() {
                update(true);
                if (performance.now() < until) { requestAnimationFrame(step); } else { looping = false; }
            })();
        }
        function setRail(on, silent) {
            if (!silent && !reduced()) { document.body.classList.add("zx-rail-moving"); clearTimeout(setRail.t); setRail.t = setTimeout(function () { document.body.classList.remove("zx-rail-moving"); }, 360); }
            document.body.classList.toggle("zx-rail", !!on);
            var b = document.getElementById("zxRailBtn");
            if (b) {
                b.setAttribute("aria-pressed", on ? "true" : "false");
                b.setAttribute("aria-label", on ? "Expand menu" : "Collapse menu");
                b.title = on ? "Expand menu ([)" : "Collapse menu ([)";
            }
            // a collapsed menu shows only icons: the names come back as tooltips
            // (group tiles and their pages open in a flyout that names them, so only the other entries need one)
            Array.prototype.forEach.call(document.querySelectorAll("#mainmenu a.item"), function (n) {
                if (on && !(n.closest && n.closest(".menugroup-items"))) {
                    if (!n.title) { var label = (n.textContent || "").replace(/\s+/g, " ").trim(); if (label) { n.title = label; n.setAttribute("data-zx-rail-title", "1"); } }
                } else if (n.getAttribute("data-zx-rail-title")) { n.removeAttribute("title"); n.removeAttribute("data-zx-rail-title"); }
            });
            try { if (!silent && window.zxStore) { zxStore.set("dunree_nav_rail", on ? "1" : "0"); } } catch (e) {}
            track(330);
        }
        function initRail() {
            var bar = document.querySelector(".toolbar");
            if (!bar || document.getElementById("zxRailBtn")) { return; }
            var b = document.createElement("button");
            b.type = "button"; b.id = "zxRailBtn"; b.className = "zx-rail-btn";
            b.innerHTML = "<i class=\"angle double left icon\" aria-hidden=\"true\"></i><span class=\"zx-rail-btn__label\">Collapse menu</span>";
            b.setAttribute("aria-pressed", "false");
            b.addEventListener("click", function () { setRail(!document.body.classList.contains("zx-rail")); });
            var first = bar.firstElementChild;
            bar.insertBefore(b, first);
            var saved = null;
            try { saved = window.zxStore ? zxStore.get("dunree_nav_rail") : null; } catch (e) {}
            if (saved === "1" && !isPhone()) { setRail(true, true); }
            document.addEventListener("keydown", function (e) {
                if (e.key !== "[" || e.ctrlKey || e.metaKey || e.altKey || isPhone()) { return; }
                var t = e.target, tag = t && t.tagName;
                if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (t && t.isContentEditable)) { return; }
                setRail(!document.body.classList.contains("zx-rail"));
            });
        }
        // phone: pull the page menu down by its handle to close it
        function initSwipe() {
            var y0 = 0, t0 = 0, dy = 0, bar = null, active = false;
            document.addEventListener("touchstart", function (e) {
                var h = e.target.closest && e.target.closest(".zx-more-head");
                if (!h || !document.body.classList.contains("zx-more-open")) { return; }
                bar = document.querySelector(".toolbar"); if (!bar) { return; }
                active = true; y0 = e.touches[0].clientY; t0 = performance.now(); dy = 0;
                bar.classList.remove("is-released"); bar.classList.add("is-dragging");
            }, { passive: true });
            document.addEventListener("touchmove", function (e) {
                if (!active) { return; }
                dy = Math.max(0, e.touches[0].clientY - y0);
                bar.style.transform = "translateY(" + dy + "px)";
                var sc = document.querySelector(".zx-more-scrim"); if (sc) { sc.style.opacity = String(Math.max(0, 1 - dy / 320)); }
            }, { passive: true });
            function end() {
                if (!active) { return; }
                active = false;
                var v = dy / Math.max(1, performance.now() - t0);
                bar.classList.remove("is-dragging");
                var sc = document.querySelector(".zx-more-scrim"); if (sc) { sc.style.opacity = ""; }
                if (dy > 90 || v > 0.6) {
                    bar.style.transform = "";
                    if (window.ZxNav && ZxNav.closeMore) { ZxNav.closeMore(); }
                } else {
                    bar.classList.add("is-released"); bar.style.transform = "";
                    setTimeout(function () { bar.classList.remove("is-released"); }, 220);
                }
            }
            document.addEventListener("touchend", end, { passive: true });
            document.addEventListener("touchcancel", end, { passive: true });
        }
        function init() {
            build(); initRail(); initSwipe();
            update(true);
            document.addEventListener("zx:tabopen", function () { update(false); setTimeout(function () { update(true); }, DUR + 80); });
            window.addEventListener("resize", function () { update(true); });
            if (window.ResizeObserver && menu) { new ResizeObserver(function () { if (!looping) { update(true); } }).observe(menu); }
            if (document.fonts && document.fonts.ready) { document.fonts.ready.then(function () { update(true); }); }
            setTimeout(function () { update(true); }, 400);
        }
        return { init: init, update: update, track: track, setRail: setRail };
    })();


    /* ----------------------------------------------------------------------------- loading placeholders
       A table cell, list item or note that only says "Loading..." gets shimmering bars (zx-loading, CSS in zxmotion.css). The words stay in the
       page for screen readers; the class is removed again when the text changes. */
    var LOADING_RE = /^\s*(Loading)\b[^\n]{0,70}$/i;
    var LOADING_SEL = "td, li, p, small, div, span, .zx-empty-cell, .zx-empty__text, .zx-help, .zx-muted";
    function isLoadingText(el) {
        if (el.children.length > 1 || (el.children.length === 1 && !/^(I|SPAN)$/.test(el.children[0].tagName))) { return false; }
        var t = el.textContent || "";
        return t.length < 90 && LOADING_RE.test(t);
    }
    function markLoading(el) {
        if (!el || el.nodeType !== 1 || !el.matches || !el.matches(LOADING_SEL)) { return; }
        if (el.closest(".zx-dialog, .zx-toast, .ui.loader, button, a, select, option, label, .zx-badge, .zx-savebar, .zx-pill, [class*=Pill], [id$=Pill], [role=status], .zx-page-header__actions, .zx-related, h1, h2, h3, h4, h5")) { return; }
        var on = isLoadingText(el);
        if (on && el.dataset.zxLoadDone) { return; }
        if (on && !el.classList.contains("zx-loading")) {
            el.classList.add("zx-loading"); el.setAttribute("aria-busy", "true");
            /* a placeholder that never gets replaced (a section this account may not read) must not stay hidden text */
            setTimeout(function () { if (el.classList.contains("zx-loading")) { el.classList.remove("zx-loading"); el.removeAttribute("aria-busy"); el.dataset.zxLoadDone = "1"; } }, 12000);
        }
        else if (!on && el.classList.contains("zx-loading")) { el.classList.remove("zx-loading"); el.removeAttribute("aria-busy"); }
    }
    function scanLoading(root) {
        if (!root || root.nodeType !== 1) { return; }
        markLoading(root);
        if (root.querySelectorAll) {
            var list = root.querySelectorAll(LOADING_SEL);
            for (var i = 0; i < list.length && i < 400; i++) { markLoading(list[i]); }
        }
    }
    function onLoadingMutations(records) {
        records.forEach(function (rec) {
            if (rec.type === "characterData") { markLoading(rec.target.parentElement); return; }
            for (var i = 0; i < rec.addedNodes.length; i++) {
                var n = rec.addedNodes[i];
                if (n.nodeType === 3) { markLoading(rec.target); } else { scanLoading(n); markLoading(rec.target); }
            }
        });
    }

    /* ----------------------------------------------------------------------------- start */
    var ZxMotion = window.ZxMotion = {
        reduced: reduced, pageIn: pageIn, reveal: reveal, slide: slide, leave: leave, removeRow: removeRow, tick: tick, nav: nav,
        DUR: DUR, EASE: EASE
    };
    window.zxSlide = slide;

    function start() {
        nav.init();
        var cw = document.querySelector(".contentWindow");
        if (cw && window.MutationObserver) {
            new MutationObserver(onAdded).observe(cw, { childList: true, subtree: true });
            new MutationObserver(onText).observe(cw, { childList: true, characterData: true, subtree: true });
            new MutationObserver(onLoadingMutations).observe(cw, { childList: true, characterData: true, subtree: true });
            scanLoading(cw);
        }
    }
    if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", start); } else { start(); }
})();
