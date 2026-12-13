/*
    Dunree admin UI - "Burst traffic" panel (window.ZxBurst)

    Shows, for one site, what its rate limiter measured (GET /api/proxy/ratelimit/analytics?host=...):
    the busiest second of any one visitor, as bars (peak per minute for the last hour, per quarter hour for the last
    24 hours) with the burst setting as a dashed line, four numbers, a plain suggestion with a button that FILLS the
    burst field (it never saves), and the same numbers as a table.

        var panel = ZxBurst.mount(containerEl, "example.com", {
            getBurst: function () { return 200; },        // the burst in the field, so the line follows what is typed
            onApply: function (n) { field.value = n; },    // called by "Use this burst"; the caller marks the form as changed
            note: "optional extra sentence"
        });
        panel.setBurst(n);   // redraw with another burst (the field changed)
        panel.refresh();     // fetch again
        panel.destroy();

    Maths mirrors mod/dynamicproxy/ratelimit_burst.go (adviseBurst): the suggestion is 1.5 times the busiest second, rounded up to a round number.
*/
(function () {
    "use strict";
    if (window.ZxBurst) { return; }
    var NS = "http://www.w3.org/2000/svg";
    var NICE = [10, 20, 30, 50, 75, 100, 150, 200, 300, 400, 500, 750, 1000, 1500, 2000, 3000, 5000, 10000];
    var REFRESH_MS = 30000;

    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function tf(s) {
        var a = Array.prototype.slice.call(arguments, 1), x = t(s);
        return x.replace(/\{(\d+)\}/g, function (m, n) { return a[+n] !== undefined ? a[+n] : m; });
    }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) { e.className = cls; } if (text !== undefined) { e.textContent = text; } return e; }
    function sv(tag, attrs) { var e = document.createElementNS(NS, tag); for (var k in attrs) { e.setAttribute(k, attrs[k]); } return e; }
    function num(n) { return Number(n || 0).toLocaleString(); }
    function clock(sec) { return new Date(sec * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }); }
    function dayClock(sec) { var d = new Date(sec * 1000); return d.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + clock(sec); }

    function advise(peak, burst, hasTraffic) {
        if (!hasTraffic) { return { state: "nodata" }; }
        var need = Math.ceil(peak * 1.5);
        if (burst >= need) { return { state: "ok" }; }
        var sug = NICE[NICE.length - 1];
        for (var i = 0; i < NICE.length; i++) { if (NICE[i] >= need) { sug = NICE[i]; break; } }
        return sug <= burst ? { state: "ok" } : { state: "raise", suggested: sug };
    }

    // records -> bins {t, peak, denied, dry}
    function bin(recs, now, windowSec, binSec) {
        var n = Math.ceil(windowSec / binSec), end = Math.ceil(now / binSec) * binSec, start = end - n * binSec, out = [];
        for (var i = 0; i < n; i++) { out.push({ t: start + i * binSec, peak: 0, denied: 0, dry: 0, clients: 0 }); }
        recs.forEach(function (r) {
            var i = Math.floor((r.t - start) / binSec);
            if (i < 0 || i >= n) { return; }
            var b = out[i];
            if (r.peak > b.peak) { b.peak = r.peak; }
            b.denied += r.denied; b.dry += r.dry; b.clients += r.clients;
        });
        return out;
    }
    function niceMax(v) {
        var steps = [5, 10, 20, 30, 50, 100, 150, 200, 300, 500, 1000, 2000, 3000, 5000, 10000, 20000, 50000, 100000];
        for (var i = 0; i < steps.length; i++) { if (steps[i] >= v) { return steps[i]; } }
        return Math.ceil(v / 1000) * 1000;
    }

    function mount(container, host, opts) {
        opts = opts || {};
        var state = { seen: false, data: null, win: "hour", err: "", burst: null, timer: null, dead: false, applied: false };
        try { var w = window.localStorage.getItem("dunree_burst_window"); if (w === "day") { state.win = "day"; } } catch (e) { /* storage may be blocked */ }
        var userPicked = false, ro = null, lastW = 0;

        container.textContent = "";
        var root = el("section", "zx-burst");
        root.setAttribute("aria-label", t("Burst traffic"));
        container.appendChild(root);
        // the visitors that were refused recently, with one click exemptions (script/ratelimitexempt.js). Its own box: the chart redraws, this does not.
        var exBox = el("div", "zx-burst__refused");
        container.appendChild(exBox);
        if (window.ZxExempt) { window.ZxExempt.mountRefused(exBox, host); }

        function effBurst() {
            if (state.burst !== null) { return state.burst; }
            if (typeof opts.getBurst === "function") { var b = opts.getBurst(); if (b > 0) { return b; } }
            return state.data ? state.data.burst : 0;
        }

        function load() {
            if (state.dead) { return; }
            if (container.isConnected) { state.seen = true; }
            else if (state.seen) { destroy(); return; }   // it was on the page and is gone (a first load may run before the caller has attached it)
            fetch("/api/proxy/ratelimit/analytics?host=" + encodeURIComponent(host), { credentials: "same-origin", cache: "no-store" })
                .then(function (r) { return r.json(); })
                .then(function (d) {
                    if (state.dead) { return; }
                    if (d && d.error) { state.err = d.error; state.data = null; }
                    else {
                        state.err = ""; state.data = d;
                        if (!userPicked && state.win === "hour" && !d.hourSummary.hasTraffic && d.daySummary.hasTraffic) { state.win = "day"; }
                    }
                    draw();
                }).catch(function () { if (!state.dead) { state.err = t("The numbers could not be loaded."); draw(); } });
        }

        function header() {
            var head = el("div", "zx-burst__head"), h = el("h4", "zx-burst__title", t("Burst traffic"));
            if (window.ZxHelp) { h.appendChild(window.ZxHelp.button("burst-traffic#burst-panel", t("What is burst traffic?"))); }
            head.appendChild(h);
            var win = el("div", "zx-burst__win");
            win.setAttribute("role", "group"); win.setAttribute("aria-label", t("Time range"));
            [["hour", t("Last hour")], ["day", t("Last 24 hours")]].forEach(function (p) {
                var b = el("button", "", p[1]); b.type = "button"; b.setAttribute("aria-pressed", state.win === p[0] ? "true" : "false");
                b.addEventListener("click", function () {
                    state.win = p[0]; userPicked = true;
                    try { window.localStorage.setItem("dunree_burst_window", p[0]); } catch (e) { /* ignore */ }
                    draw();
                    var again = root.querySelector(".zx-burst__win button[aria-pressed=true]"); if (again) { again.focus(); }
                });
                win.appendChild(b);
            });
            head.appendChild(win);
            root.appendChild(head);
            root.appendChild(el("p", "zx-burst__sub", t("The most requests one visitor sent in a single second. A web page often needs 50 to 150 of them at once.")));
        }

        function stat(label, value, unit) {
            var d = el("div", "zx-burst__stat"), dt = el("dt", "", label), dd = el("dd", "", value);
            if (unit) { dd.appendChild(document.createTextNode(" ")); dd.appendChild(el("small", "", unit)); }
            d.appendChild(dt); d.appendChild(dd);
            return d;
        }

        function draw() {
            root.textContent = "";
            header();
            var d = state.data;
            if (!d) { root.appendChild(el("p", "zx-burst__empty", state.err || t("Loading..."))); return; }
            var sum = state.win === "hour" ? d.hourSummary : d.daySummary, burst = effBurst();
            if (!d.enabled && !sum.hasTraffic) {
                root.appendChild(el("p", "zx-burst__empty", t("Turn on the rate limit, or a dry run, to measure burst traffic. Visitors are only measured while a limit is on.")));
                return;
            }
            if (!sum.hasTraffic) {
                root.appendChild(el("p", "zx-burst__empty", t("No visitors measured yet. Numbers appear after the first visitors reach this site.")));
                return;
            }
            var dry = d.dryRun, st = el("dl", "zx-burst__stats");
            st.appendChild(stat(t("Highest burst seen"), num(sum.peak), t("requests in 1 s")));
            st.appendChild(stat(t("Typical page load"), num(sum.typical), t("requests in 1 s")));
            st.appendChild(stat(dry ? t("Would have been refused") : t("Requests refused"), num(dry ? sum.wouldBeRefused : sum.refused)));
            st.appendChild(stat(t("Visitors refused"), num(sum.visitorsRefused), t("in the worst minute")));
            root.appendChild(st);

            var chartBox = el("div", "zx-burst__chart");
            root.appendChild(chartBox);
            var bins = state.win === "hour" ? bin(d.hour, d.now, 3600, 60) : bin(d.day, d.now, 86400, 900);
            drawChart(chartBox, bins, burst, dry, sum);

            var lg = el("ul", "zx-burst__legend");
            [["", t(state.win === "hour" ? "Busiest visitor in a minute" : "Busiest visitor in 15 minutes")], ["over", t("Busier than the burst setting")], ["line", tf("Burst setting ({0})", num(burst))]].forEach(function (p) {
                var li = el("li"); li.appendChild(el("span", "zx-burst__sw " + p[0])); li.appendChild(document.createTextNode(p[1])); lg.appendChild(li);
            });
            root.appendChild(lg);

            // the suggestion
            var adv = advise(sum.peak, burst, true), box = el("div", "zx-burst__advice" + (adv.state === "ok" ? " ok" : "")), p = el("p");
            box.setAttribute("role", "status");
            if (adv.state === "raise") {
                p.textContent = tf("Visitors loaded up to {0} requests at once. We suggest a burst of {1}.", num(sum.peak), num(adv.suggested));
                box.appendChild(p);
                if (typeof opts.onApply === "function") {
                    var ab = el("button", "zx-btn zx-btn--primary", tf("Use {0}", num(adv.suggested))); ab.type = "button";
                    ab.addEventListener("click", function () {
                        opts.onApply(adv.suggested);
                        state.burst = adv.suggested; state.applied = true; draw();
                    });
                    box.appendChild(ab);
                }
            } else {
                p.textContent = tf("Visitors loaded up to {0} requests at once. Your burst of {1} is enough.", num(sum.peak), num(burst));
                box.appendChild(p);
            }
            if (state.applied && adv.state !== "raise") { box.appendChild(el("p", "", t("Filled in. Nothing is saved until you press Save."))); }
            root.appendChild(box);
            if (opts.note) { root.appendChild(el("p", "zx-burst__sub", opts.note)); }

            // the same numbers as a table
            var det = el("details"), sm = el("summary", "", t("Show the numbers as a table"));
            det.appendChild(sm);
            var wrap = el("div", "zx-help-tablewrap"), tb = el("table", "zx-help-table"), th = el("thead"), tr = el("tr");
            [t("Time"), t("Busiest visitor (requests in 1 s)"), dry ? t("Would have been refused") : t("Refused")].forEach(function (c) { var h = el("th", "", c); h.scope = "col"; tr.appendChild(h); });
            th.appendChild(tr); tb.appendChild(th);
            var body = el("tbody");
            bins.forEach(function (b) {
                if (!b.peak) { return; }
                var r = el("tr"); r.appendChild(el("td", "", state.win === "hour" ? clock(b.t) : dayClock(b.t))); r.appendChild(el("td", "", num(b.peak))); r.appendChild(el("td", "", num(dry ? b.dry : b.denied))); body.appendChild(r);
            });
            tb.appendChild(body); wrap.appendChild(tb); det.appendChild(wrap); root.appendChild(det);
        }

        function drawChart(box, bins, burst, dry, sum) {
            var W = Math.max(240, Math.floor(box.clientWidth || root.clientWidth - 32 || 320)), H = W < 420 ? 150 : 180;
            var m = { l: 40, r: 8, t: 14, b: 22 }, pw = W - m.l - m.r, ph = H - m.t - m.b;
            var maxPeak = 0; bins.forEach(function (b) { if (b.peak > maxPeak) { maxPeak = b.peak; } });
            var yMax = niceMax(Math.max(maxPeak, burst) * 1.1);
            function y(v) { return m.t + ph - (v / yMax) * ph; }
            var svg = sv("svg", { width: W, height: H, viewBox: "0 0 " + W + " " + H, role: "img" });
            svg.setAttribute("aria-label", tf("Bar chart: the busiest visitor per {0}. Highest {1} requests in one second, burst setting {2}.", state.win === "hour" ? t("minute") : t("15 minutes"), num(sum.peak), num(burst)));
            // grid and y labels: 0, half, max
            [0, yMax / 2, yMax].forEach(function (v) {
                svg.appendChild(sv("line", { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v), "class": "gl" }));
                var yl = sv("text", { x: m.l - 6, y: y(v) + 4, "text-anchor": "end", "class": "ax" }); yl.textContent = num(Math.round(v)); svg.appendChild(yl);
            });
            // x labels
            var nlab = W < 420 ? 3 : 5, stepBins = Math.max(1, Math.floor(bins.length / (nlab - 1)));
            for (var i = 0; i <= nlab - 1; i++) {
                var bi = Math.min(bins.length - 1, i * stepBins), x = m.l + (bi / bins.length) * pw;
                var lt = sv("text", { x: i === 0 ? x : x, y: H - 5, "text-anchor": i === 0 ? "start" : "middle", "class": "ax" });
                lt.textContent = state.win === "hour" ? clock(bins[bi].t) : (bi === 0 ? dayClock(bins[bi].t) : clock(bins[bi].t));
                svg.appendChild(lt);
            }
            // bars
            var bw = Math.max(1, pw / bins.length - (pw / bins.length > 4 ? 1.5 : 0.5)), rects = [];
            bins.forEach(function (b, i) {
                if (!b.peak) { return; }
                var x = m.l + (i / bins.length) * pw, top = y(b.peak), r = sv("rect", { x: x, y: top, width: bw, height: Math.max(1, m.t + ph - top), rx: 1, "class": "bar" + (b.peak > burst ? " over" : "") });
                r.setAttribute("data-i", i); svg.appendChild(r); rects.push(r);
            });
            // the burst setting
            if (burst > 0) {
                svg.appendChild(sv("line", { x1: m.l, x2: W - m.r, y1: y(burst), y2: y(burst), "class": "setting" }));
                var sl = sv("text", { x: m.l + 4, y: y(burst) - 5, "text-anchor": "start", "class": "setting-label" });
                sl.textContent = tf("Burst {0}", num(burst)); svg.appendChild(sl);
            }
            box.appendChild(svg);
            // hover / touch tooltip
            var tip = el("div", "zx-burst__tip"); tip.hidden = true; box.appendChild(tip);
            var cur = null;
            function show(ev) {
                var rect = svg.getBoundingClientRect(), px = (ev.clientX - rect.left) - m.l, i = Math.floor((px / pw) * bins.length);
                if (i < 0 || i >= bins.length || !bins[i].peak) { hide(); return; }
                var b = bins[i];
                if (cur) { cur.classList.remove("is-on"); }
                cur = rects.filter(function (r) { return +r.getAttribute("data-i") === i; })[0] || null;
                if (cur) { cur.classList.add("is-on"); }
                tip.textContent = "";
                tip.appendChild(el("b", "", state.win === "hour" ? clock(b.t) : dayClock(b.t)));
                tip.appendChild(el("div", "", tf("Busiest visitor: {0} requests in 1 s", num(b.peak))));
                var refused = dry ? b.dry : b.denied;
                if (refused) { tip.appendChild(el("div", "", dry ? tf("Would have been refused: {0}", num(refused)) : tf("Refused: {0}", num(refused)))); }
                tip.hidden = false;
                var tx = Math.min(Math.max(0, (ev.clientX - rect.left) - tip.offsetWidth / 2), Math.max(0, rect.width - tip.offsetWidth));
                tip.style.left = tx + "px"; tip.style.top = Math.max(0, y(b.peak) - tip.offsetHeight - 6) + "px";
            }
            function hide() { tip.hidden = true; if (cur) { cur.classList.remove("is-on"); cur = null; } }
            svg.addEventListener("pointermove", show); svg.addEventListener("pointerdown", show); svg.addEventListener("pointerleave", hide);
            lastW = W;
        }

        function destroy() {
            state.dead = true;
            if (state.timer) { clearTimeout(state.timer); state.timer = null; }
            if (ro) { ro.disconnect(); ro = null; }
        }

        if (window.ResizeObserver) {
            ro = new ResizeObserver(function () {
                var cb = root.querySelector(".zx-burst__chart");
                if (state.data && cb && cb.clientWidth && Math.abs(cb.clientWidth - lastW) > 4) { draw(); }
            });
            ro.observe(container);
        }
        draw();
        load();
        // fresh numbers: every 30 s, every 10 s while nothing was measured yet (the first slot of traffic closes after at most 10 s)
        (function tick() {
            state.timer = setTimeout(function () {
                if (state.dead) { return; }
                load();
                tick();
            }, state.data && (state.data.hourSummary.hasTraffic || state.data.daySummary.hasTraffic) ? REFRESH_MS : 10000);
        })();
        return {
            refresh: load, destroy: destroy,
            setBurst: function (n) { state.burst = n > 0 ? n : null; state.applied = false; if (state.data) { draw(); } }
        };
    }

    window.ZxBurst = { mount: mount, advise: advise };
})();
