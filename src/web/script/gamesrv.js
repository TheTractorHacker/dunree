/*
    Game servers on the Stream Proxy page. Self-contained: the page only gives this file a place to draw and a list of rules.

      GameSrv.render(el, configs, opts)      the "Game servers" tab: summary strip, list (or the empty state)
      GameSrv.openAdd(opener)                the three step drawer: game, server, done
      GameSrv.openEdit(entry, opener)        the second step again, for a server that exists
      GameSrv.openStats(entry, opener)       the statistics drawer (refreshes every 5 seconds while open)
      GameSrv.isGame(config)                 true for a rule made by the game flow

    A "server" is one or more rules: a game that needs several ports (Valheim) is one server made of three rules that share a
    GameGroup id. Start, stop, edit and remove act on all of them, the statistics are merged.

    Everything the server sends is put on the page with .text() or esc(): the message of the day of a Minecraft server, the
    names of rules and the addresses of players are not trusted.
*/
(function () {
    "use strict";
    var tr = function (s) { return typeof t === "function" ? t(s) : s; };
    var esc = function (s) { return (window.ZxUI && ZxUI.esc) ? ZxUI.esc(String(s)) : $("<div>").text(String(s)).html().split('"').join("&quot;").split("'").join("&#39;"); };
    var viewer = function () { return !!window.ZxIsViewer; };

    /* ------------------------------------------------------------------ small helpers */
    function humanBytes(n) {
        n = Number(n) || 0;
        if (n < 1024) { return n + " B"; }
        var u = ["KB", "MB", "GB", "TB"], i = -1;
        do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
        return (n >= 100 ? Math.round(n) : n.toFixed(1)) + " " + u[i];
    }
    function humanRate(n) { return humanBytes(n) + "/s"; }
    function num(n) { return (Number(n) || 0).toLocaleString(); }
    function two(n) { return (n < 10 ? "0" : "") + n; }
    function clock(unix) { var d = new Date(unix * 1000); return two(d.getHours()) + ":" + two(d.getMinutes()); }
    function ago(unix) {
        var s = Math.max(0, Math.round(Date.now() / 1000 - unix));
        if (s < 20) { return tr("now"); }
        if (s < 90) { return tr("{0} s ago").replace("{0}", s); }
        if (s < 5400) { return tr("{0} min ago").replace("{0}", Math.round(s / 60)); }
        if (s < 129600) { return tr("{0} h ago").replace("{0}", Math.round(s / 3600)); }
        return new Date(unix * 1000).toLocaleDateString();
    }
    function portOf(addr) { var i = String(addr || "").lastIndexOf(":"); return i < 0 ? "" : String(addr).slice(i + 1); }
    function hostOf(addr) {
        var a = String(addr || ""), i = a.lastIndexOf(":");
        a = i < 0 ? a : a.slice(0, i);
        return a.replace(/^\[|\]$/g, "");
    }
    function protoOf(c) { return c.UseTCP && c.UseUDP ? "TCP+UDP" : (c.UseTCP ? "TCP" : (c.UseUDP ? "UDP" : "")); }
    function flash(msg, ok) { if (typeof msgbox === "function") { msgbox(msg, ok !== false, ok === false ? 6000 : undefined); } }

    var MONO = { "minecraft-java": "MJ", "minecraft-bedrock": "MB", "valheim": "VH", "terraria": "TR", "rust": "RU", "cs2": "CS", "factorio": "FA",
        "generic-tcp": "TC", "generic-udp": "UD", "generic-both": "TU" };
    var GAMENAME = { "minecraft-java": "Minecraft: Java Edition", "minecraft-bedrock": "Minecraft: Bedrock Edition", "valheim": "Valheim", "terraria": "Terraria",
        "rust": "Rust", "cs2": "Counter-Strike 2 and other Source games", "factorio": "Factorio", "generic-tcp": "Another game or service (TCP)",
        "generic-udp": "Another game or service (UDP)", "generic-both": "Another game or service (TCP and UDP)" };
    function mono(id) { return MONO[id] || "GS"; }

    function isGame(c) { return !!(c && c.GameType); }

    /* the address players type: this host, and the port the rule listens on */
    function publicAddr(listen) {
        var h = hostOf(listen);
        if (!h || h === "0.0.0.0" || h === "::" || h === "*") { h = location.hostname; }
        return (h.indexOf(":") >= 0 ? "[" + h + "]" : h) + ":" + portOf(listen);
    }

    /* ------------------------------------------------------------------ servers: rules grouped into what the owner sees */
    function group(configs) {
        var map = {}, order = [];
        configs.filter(isGame).forEach(function (c) {
            var key = c.GameGroup || c.UUID;
            if (!map[key]) { map[key] = { key: key, grouped: !!c.GameGroup, type: c.GameType, members: [] }; order.push(key); }
            map[key].members.push(c);
        });
        return order.map(function (k) {
            var g = map[k];
            g.members.sort(function (a, b) { return Number(portOf(a.ListeningAddress)) - Number(portOf(b.ListeningAddress)); });
            var first = g.members[0];
            g.name = g.grouped ? String(first.Name).replace(/\s*\(\d+\)\s*$/, "") : first.Name;
            g.running = g.members.some(function (m) { return m.Running; });
            g.allRunning = g.members.every(function (m) { return m.Running; });
            g.proto = g.members.some(function (m) { return m.UseTCP; }) && g.members.some(function (m) { return m.UseUDP; }) ? "TCP+UDP" : protoOf(first);
            var ports = g.members.map(function (m) { return Number(portOf(m.ListeningAddress)); });
            var lo = Math.min.apply(null, ports), hi = Math.max.apply(null, ports);
            var contiguous = ports.length > 1 && hi - lo === ports.length - 1;
            var listenPort = ports.length === 1 ? String(lo) : (contiguous ? lo + "-" + hi : ports.join(", "));
            g.listenText = publicAddr(first.ListeningAddress).replace(/:\d+$/, ":" + listenPort);
            g.targetText = g.members.length === 1 ? first.ProxyTargetAddr : hostOf(first.ProxyTargetAddr);
            g.uuids = g.members.map(function (m) { return m.UUID; });
            return g;
        });
    }

    function postEach(url, uuids, extra) {
        return uuids.reduce(function (p, id) {
            return p.then(function () {
                return new Promise(function (resolve, reject) {
                    $.cjax({ type: "POST", url: url, data: $.extend({ uuid: id }, extra || {}), dataType: "json",
                        success: function (r) { if (r && r.error) { reject(new Error(r.error)); } else { resolve(r); } },
                        error: function () { reject(new Error(tr("The request failed: the server did not answer"))); } });
                });
            });
        }, Promise.resolve());
    }
    function stopQuietly(uuids) {
        return Promise.all(uuids.map(function (id) {
            return new Promise(function (resolve) { $.cjax({ type: "POST", url: "/api/streamprox/config/stop", data: { uuid: id }, dataType: "json", success: resolve, error: resolve }); });
        }));
    }
    function reload() { if (typeof initProxyConfigList === "function") { initProxyConfigList(); } }

    /* ------------------------------------------------------------------ the tab: strip, list, empty state */
    var current = { el: null, servers: [], brief: null, timer: null };

    function spark(series, warn) {
        series = series || [];
        var max = 0, i;
        for (i = 0; i < series.length; i++) { max = Math.max(max, series[i]); }
        if (series.length < 2 || max === 0) { return "<span class='gs-nospark'>" + esc(tr("No traffic")) + "</span>"; }
        var pts = series.map(function (v, k) { return (k / (series.length - 1) * 96).toFixed(1) + "," + (26 - (v / max) * 22).toFixed(1); }).join(" ");
        return "<svg class='gs-spark-sm" + (warn ? " gs-spark-sm--warn" : "") + "' viewBox='0 0 96 28' width='96' height='28' role='img' aria-label='" +
            esc(tr("Traffic, last 5 minutes")) + "'><polyline points='" + pts + "'/></svg>";
    }

    function summaryOf(g, brief) {
        var out = { cur: 0, today: 0, todayIn: 0, todayOut: 0, backend: "unknown", spark: [], on: !!(brief && brief.Enabled), peak: 0 };
        if (!out.on) { return out; }
        g.members.forEach(function (m) {
            var b = (brief.Rules || {})[m.UUID];
            if (!b) { return; }
            out.cur += b.Current; out.todayIn += b.TodayIn; out.todayOut += b.TodayOut; out.peak = Math.max(out.peak, b.Peak);
            if (b.Backend === "down") { out.backend = "down"; } else if (b.Backend === "up" && out.backend === "unknown") { out.backend = "up"; }
            (b.Spark || []).forEach(function (v, i) { out.spark[i] = (out.spark[i] || 0) + v; });
        });
        out.today = out.todayIn + out.todayOut;
        return out;
    }

    function stateOf(g, sm) {
        if (!g.running) { return { cls: "", text: tr("Stopped"), dot: "off" }; }
        if (g.grouped && !g.allRunning) { return { cls: "zx-badge--warn", text: tr("Partly running"), dot: "warn" }; }
        if (sm.backend === "down") { return { cls: "zx-badge--warn", text: tr("Not answering"), dot: "warn" }; }
        return { cls: "zx-badge--ok", text: tr("Running"), dot: "ok" };
    }

    function render(el, configs, opts) {
        opts = opts || {};
        current.el = el;
        var $el = $(el);
        var servers = group(configs);
        current.servers = servers;
        var canEdit = !viewer();
        $el.empty();
        if (!servers.length) {
            var $e = $("<section class='zx-card gs-empty'>");
            $e.append($("<div class='gs-empty__head'>").append($("<h3 class='gs-empty__title'>").text(tr("No game servers yet")),
                $("<p class='gs-empty__text'>").text(tr("Put a game server behind Dunree and your players connect to this host. Dunree knows the ports of the popular games, so you only say where the server is."))));
            var $steps = $("<ol class='gs-steps'>");
            [tr("Pick the game."), tr("Say where the server is."), tr("Send the address to your players.")].forEach(function (x) { $steps.append($("<li>").text(x)); });
            $e.append($steps);
            $e.append($("<p class='gs-empty__games'>").text(tr("Ready for: Minecraft Java and Bedrock, Valheim, Terraria, Rust, Counter-Strike 2, Factorio, or any TCP or UDP port.")));
            if (canEdit) { $e.append($("<button type='button' class='zx-btn zx-btn--primary' id='gsEmptyAdd'>").html("<i class='plus icon' aria-hidden='true'></i> ").append($("<span>").text(tr("Add a game server"))).on("click", function () { openAdd(this); })); }
            $el.append($e);
            $.getJSON("/api/streamprox/stats/summary", function (res) { applyStatsChip(res && res.Enabled); });
            return;
        }
        // numbers from the last summary are drawn right away, then refreshed
        var $strip = $("<div class='zx-statrow gs-strip' id='gsStrip'>");
        ["up", "players", "traffic"].forEach(function (k) {
            $strip.append($("<div class='zx-stat'>").attr("data-k", k).append($("<span class='zx-stat__label'>"), $("<span class='zx-stat__value'>"), $("<span class='zx-stat__hint'>")));
        });
        $el.append($strip);
        var $list = $("<div class='gs-list zx-card' id='gsList' role='table' aria-label='" + esc(tr("Game servers")) + "'>");
        var $head = $("<div class='gs-row gs-row--head' role='row'>");
        [tr("Server"), tr("Protocol"), tr("Players"), tr("State"), tr("Last 5 min"), ""].forEach(function (h) { $head.append($("<span role='columnheader'>").text(h)); });
        $list.append($head);
        servers.forEach(function (g) { $list.append(rowFor(g, canEdit)); });
        $el.append($list);
        $el.append($("<p class='gs-note'>").text(tr("Players type the first address in each row. If a server is behind a router or firewall, open its port there too.")));
        fill(current.brief);
        refresh();
        if (!current.timer) {
            current.timer = setInterval(function () {
                if (!current.el || !document.body.contains(current.el)) { clearInterval(current.timer); current.timer = null; return; }
                if ($(current.el).is(":visible") && !document.hidden) { refresh(); }
            }, 5000);
        }
    }

    function rowFor(g, canEdit) {
        var $r = $("<div class='gs-row' role='row'>").attr("data-key", g.key);
        var $main = $("<div class='gs-main' role='cell'>");
        $main.append($("<span class='gs-tag' aria-hidden='true'>").text(mono(g.type)));
        var $t = $("<div class='gs-main__text'>");
        $t.append($("<b class='gs-name'>").text(g.name));
        if (g.grouped) { $t.append($("<span class='gs-sub'>").text(" " + tr("{0} ports, one server").replace("{0}", g.members.length))); }
        $t.append($("<div class='gs-addr'>").append($("<span class='gs-mono'>").text(g.listenText), document.createTextNode(" → "), $("<span class='gs-mono'>").text(g.targetText)));
        $main.append($t);
        $r.append($main);
        $r.append($("<span class='gs-cell gs-cell--proto' role='cell' data-label='" + esc(tr("Protocol")) + "'>").append($("<span class='zx-badge'>").text(g.proto)));
        $r.append($("<span class='gs-cell gs-cell--players n' role='cell' data-label='" + esc(tr("Players")) + "'>").append($("<b class='gs-players'>").text("–")));
        $r.append($("<span class='gs-cell gs-cell--state' role='cell' data-label='" + esc(tr("State")) + "'>"));
        $r.append($("<span class='gs-cell gs-cell--spark' role='cell' data-label='" + esc(tr("Last 5 min")) + "'>"));
        var $a = $("<div class='gs-actions' role='cell'>");
        $a.append($("<button type='button' class='zx-btn zx-btn--secondary zx-btn--sm gs-act-stats'>").text(tr("Stats")).attr("aria-label", tr("Statistics of {0}").replace("{0}", g.name)).on("click", function () { openStats(g, this); }));
        if (canEdit) {
            $a.append($("<button type='button' class='zx-btn zx-btn--secondary zx-btn--sm gs-act-toggle'>").text(g.running ? tr("Stop") : tr("Start")).attr("aria-label", (g.running ? tr("Stop {0}") : tr("Start {0}")).replace("{0}", g.name)).on("click", function () { toggle(g, this); }));
            $a.append($("<button type='button' class='zx-btn zx-btn--secondary zx-btn--sm gs-act-edit'>").text(tr("Edit")).attr("aria-label", tr("Edit {0}").replace("{0}", g.name)).on("click", function () { openEdit(g, this); }));
            var $more = $("<details class='gs-more'>");
            $more.append($("<summary class='zx-btn zx-btn--secondary zx-btn--sm gs-more__btn' aria-label='" + esc(tr("More actions for {0}").replace("{0}", g.name)) + "'>").text("···"));
            var $menu = $("<div class='gs-more__menu'>");
            $menu.append($("<button type='button' class='gs-more__item'>").text(tr("Copy the address for players")).on("click", function () { copyText(g.listenText.split(",")[0].replace(/-\d+$/, ""), $more); }));
            $menu.append($("<button type='button' class='gs-more__item gs-more__item--danger gs-act-delete'>").text(tr("Remove this server")).on("click", function () { $more.removeAttr("open"); remove(g); }));
            $more.append($menu);
            $a.append($more);
        }
        $r.append($a);
        return $r;
    }

    function fill(brief) {
        if (!current.el) { return; }
        var $el = $(current.el), servers = current.servers;
        var up = 0, players = 0, playing = 0, inB = 0, outB = 0, on = !!(brief && brief.Enabled);
        servers.forEach(function (g) {
            var sm = summaryOf(g, brief), st = stateOf(g, sm);
            if (g.running && st.dot === "ok") { up++; }
            players += sm.cur; if (g.running && sm.cur > 0) { playing++; }
            inB += sm.todayIn; outB += sm.todayOut;
            var $r = $el.find(".gs-row[data-key='" + g.key.replace(/'/g, "") + "']");
            $r.find(".gs-players").empty().text(on ? num(sm.cur) : "–");
            var sparkHtml = on ? spark(sm.spark, st.dot === "warn") : "<span class='gs-nospark'>" + esc(tr("Statistics are off")) + "</span>";
            var $sp = $r.find(".gs-cell--spark");
            if ($sp.data("h") !== sparkHtml) { $sp.html(sparkHtml).data("h", sparkHtml); }
            var stateHtml = "<span class='zx-badge zx-badge--dot " + st.cls + "'>" + esc(st.text) + "</span>";
            var $stc = $r.find(".gs-cell--state");
            if ($stc.data("h") !== stateHtml) { $stc.html(stateHtml).data("h", stateHtml); }
            $r.toggleClass("is-warn", st.dot === "warn").toggleClass("is-off", st.dot === "off");
        });
        var $s = $el.find("#gsStrip");
        // the three tiles stay in place and only their words change, so the page does not flicker every five seconds
        function tile(k, label, valueHtml, hint, cls, ghost) {
            var $t = $s.find("[data-k='" + k + "']");
            $t.removeClass("zx-stat--warn gs-ghost").addClass(cls || "").toggleClass("gs-ghost", !!ghost);
            $t.find(".zx-stat__label").text(label);
            var $v = $t.find(".zx-stat__value");
            if ($v.html() !== valueHtml) { $v.html(valueHtml); }
            $t.find(".zx-stat__hint").text(hint);
        }
        var stopped = servers.filter(function (g) { return !g.running; }).length;
        var silent = servers.filter(function (g) { return g.running && stateOf(g, summaryOf(g, brief)).dot === "warn"; }).length;
        var hint = [];
        if (stopped) { hint.push(tr("{0} stopped").replace("{0}", stopped)); }
        if (silent) { hint.push(tr("{0} not answering").replace("{0}", silent)); }
        tile("up", tr("Servers up"), esc(String(up)) + " <span class='gs-of'>" + esc(tr("of {0}").replace("{0}", servers.length)) + "</span>", hint.length ? hint.join(", ") : tr("all running"), silent ? "zx-stat--warn" : "");
        if (on) {
            tile("players", tr("Players online now"), esc(num(players)), tr(playing === 1 ? "across {0} server" : "across {0} servers").replace("{0}", playing));
            tile("traffic", tr("Traffic today"), esc(humanBytes(inB + outB)), tr("from players {0}, to players {1}").replace("{0}", humanBytes(inB)).replace("{1}", humanBytes(outB)));
        } else {
            tile("players", tr("Players online now"), "\u2013", tr("Statistics are off"), "", true);
            tile("traffic", tr("Traffic today"), "\u2013", tr("Statistics are off"), "", true);
        }
    }

    function refresh() {
        $.getJSON("/api/streamprox/stats/summary", function (res) {
            current.brief = res || null;
            applyStatsChip(res && res.Enabled);
            fill(res);
        });
    }

    function applyStatsChip(on) {
        $("#gsStatsLink").toggle(!viewer());
        $("#gsStatsChip").toggleClass("is-on", !!on).find(".gs-chip__text").text(on ? tr("Statistics on") : tr("Statistics off"));
    }

    function toggle(g, btn) {
        var $b = $(btn).addClass("disabled").prop("disabled", true);
        postEach(g.running ? "/api/streamprox/config/stop" : "/api/streamprox/config/start", g.uuids).then(function () {
            flash(g.running ? tr("Game server stopped") : tr("Game server started"));
            reload();
        }, function (e) { flash(e.message, false); $b.removeClass("disabled").prop("disabled", false); reload(); });
    }

    function remove(g) {
        ZxUI.confirm({ title: tr("Remove this game server?"), message: tr("{0} is removed and its port is closed. Players can no longer connect through Dunree. The game server itself is not touched.").replace("{0}", g.name),
            confirmLabel: tr("Remove"), danger: true }).then(function (ok) {
            if (!ok) { return; }
            // a running rule is refused by the server, so stop first
            stopQuietly(g.uuids).then(function () { return postEach("/api/streamprox/config/delete", g.uuids); }).then(function () { flash(tr("Game server removed")); reload(); }, function (e) { flash(e.message, false); reload(); });
        });
    }

    function copyText(text, anchor) {
        function done() { flash(tr("Copied")); if (anchor && anchor.removeAttr) { anchor.removeAttr("open"); } }
        if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done, function () { fallback(); }); } else { fallback(); }
        function fallback() {
            var ta = $("<textarea readonly>").css({ position: "fixed", opacity: 0 }).val(text).appendTo("body");
            ta[0].select(); try { document.execCommand("copy"); done(); } catch (e) { flash(tr("Copy it by hand: {0}").replace("{0}", text), false); } ta.remove();
        }
    }
    // a menu closes when you click elsewhere
    $(document).on("click", function (e) { $(".gs-more[open]").each(function () { if (!this.contains(e.target)) { $(this).removeAttr("open"); } }); });
    $(document).on("keydown", function (e) { if (e.key === "Escape") { $(".gs-more[open]").removeAttr("open"); } });

    /* ------------------------------------------------------------------ add / edit drawer */
    var presets = null;
    function loadPresets(cb) {
        if (presets) { cb(presets); return; }
        $.getJSON("/api/streamprox/game/presets", function (list) { presets = list || []; cb(presets); })
            .fail(function () { flash(tr("Could not load the list of games"), false); });
    }
    function portsText(p) {
        return (p.Ports || []).map(function (gp) {
            var proto = gp.TCP && gp.UDP ? "TCP+UDP" : (gp.TCP ? "TCP" : "UDP");
            return gp.Port ? proto + " " + gp.Port : proto;
        });
    }
    function portsChip(p) {
        var ports = p.Ports || [];
        if (ports.length > 1 && ports.every(function (x) { return x.Port && !x.TCP === !ports[0].TCP; })) {
            var nums = ports.map(function (x) { return x.Port; });
            return [(ports[0].TCP ? "TCP " : "UDP ") + nums[0] + "-" + nums[nums.length - 1]];
        }
        return portsText(p);
    }

    function stepper(n) {
        var labels = [tr("Game"), tr("Server"), tr("Done")], $s = $("<ol class='gs-stepper' aria-label='" + esc(tr("Steps")) + "'>");
        labels.forEach(function (l, i) {
            var state = i + 1 < n ? "is-done" : (i + 1 === n ? "is-now" : "");
            $s.append($("<li class='" + state + "'" + (i + 1 === n ? " aria-current='step'" : "") + ">").append($("<span class='gs-stepper__dot' aria-hidden='true'>").text(i + 1 < n ? "✓" : String(i + 1)), $("<span class='gs-stepper__label'>").text(l)));
        });
        return $s;
    }

    function openAdd(opener) { openFlow(null, opener); }
    function openEdit(entry, opener) { openFlow(entry, opener); }

    function openFlow(entry, opener) {
        var editing = !!entry;
        var drw = ZxUI.drawer({ title: editing ? tr("Edit {0}").replace("{0}", entry.name) : tr("Add a game server"), returnFocus: opener });
        drw.el.classList.add("gs-drawer");
        var $body = $(drw.body), $foot = $(drw.foot);
        function setFoot() { $foot.empty(); for (var i = 0; i < arguments.length; i++) { $foot.append(arguments[i]); } }
        function btn(label, cls, fn) { return $("<button type='button' class='zx-btn " + cls + "'>").text(label).on("click", fn); }

        if (editing) {
            loadPresets(function (list) {
                var p = list.filter(function (x) { return x.ID === entry.type; })[0] || { ID: entry.type, Name: GAMENAME[entry.type] || tr("Game server"), Blurb: "", Ports: [], Generic: /^generic/.test(entry.type) };
                showForm(p, entry);
            });
        } else {
            loadPresets(function (list) { showPicker(list); });
        }

        function showPicker(list) {
            $body.empty().append(stepper(1));
            $body.append($("<p class='zx-help gs-lead'>").text(tr("Pick the game. Dunree knows which ports it needs, so you only say where the server is.")));
            var $ul = $("<ul class='gs-picks'>");
            var games = list.filter(function (p) { return !p.Generic; }), others = list.filter(function (p) { return p.Generic; });
            games.forEach(function (p) {
                var $b = $("<button type='button' class='gs-pick'>");
                $b.append($("<span class='gs-tag' aria-hidden='true'>").text(mono(p.ID)));
                var $t = $("<span class='gs-pick__text'>").append($("<span class='gs-pick__name'>").text(p.Name), $("<span class='gs-pick__blurb'>").text(p.Blurb));
                var $ports = $("<span class='gs-pick__ports'>");
                portsChip(p).forEach(function (x) { $ports.append($("<span class='gs-chip'>").text(x)); });
                $t.append($ports);
                $b.append($t);
                $b.on("click", function () { showForm(p); });
                $ul.append($("<li>").append($b));
            });
            $body.append($ul);
            $body.append($("<div class='gs-sep'>").text(tr("Something else")));
            $ul = $("<ul class='gs-picks gs-picks--plain'>");
            others.forEach(function (p) {
                var label = p.ID === "generic-tcp" ? tr("Other TCP game") : (p.ID === "generic-udp" ? tr("Other UDP game") : tr("TCP and UDP"));
                var $b = $("<button type='button' class='gs-pick'>").append($("<span class='gs-pick__text'>").append($("<span class='gs-pick__name'>").text(label), $("<span class='gs-pick__blurb'>").text(tr("You choose the port."))));
                $b.on("click", function () { showForm(p); });
                $ul.append($("<li>").append($b));
            });
            $body.append($ul);
            $body.append($("<p class='gs-click-note'>").text(tr("Click a game to continue. You can change it on the next step.")));
            setFoot(btn(tr("Cancel"), "zx-btn--secondary", function () { drw.close(); }));
        }

        function showForm(p, existing) {
            var single = (p.Ports || []).length <= 1;
            var first = (p.Ports || [])[0] || {};
            var m0 = existing ? existing.members[0] : null;
            var grouped = existing ? existing.grouped : !single;
            var $f = $("<form class='gs-form' novalidate>");
            $body.empty().append(editing ? $("<div class='gs-edit-note'>").text(GAMENAME[p.ID] || p.Name) : stepper(2), $f);
            var $pk = $("<div class='gs-picked'>");
            $pk.append($("<span class='gs-tag' aria-hidden='true'>").text(mono(p.ID)));
            var portsLine = grouped ? tr("{0} ports, made together").replace("{0}", (p.Ports || []).length || (existing ? existing.members.length : 0)) :
                (p.Generic ? tr("You choose the port") : tr("One {0} port, {1}").replace("{0}", protoOf({ UseTCP: first.TCP, UseUDP: first.UDP }) || "").replace("{1}", first.Port));
            $pk.append($("<div class='gs-picked__text'>").append($("<b class='gs-picked__name'>").text(p.Name), $("<div class='gs-picked__blurb'>").text(portsLine)));
            if (!editing) { $pk.append(btn(tr("Change game"), "zx-btn--secondary zx-btn--sm", function () { showPicker(presets); })); }
            $f.append($pk);

            function field(id, label, help, ph, opt, val) {
                var $w = $("<div class='field zx-field'>");
                $w.append($("<label class='zx-field__label'>").attr("for", id).text(label).append(opt ? $("<span class='zx-field__optional'>").text(" " + tr("optional")) : ""));
                var $i = $("<input type='text' class='zx-input' autocomplete='off' spellcheck='false'>").attr({ id: id, placeholder: ph || "" });
                if (val !== undefined && val !== null) { $i.val(val); }
                $w.append($i);
                if (help) { $w.append($("<p class='zx-help'>").text(help)); }
                return $w;
            }
            function toggleRow(id, title, desc, checked) {
                return $("<label class='zx-toggle-row'>").append($("<span class='zx-toggle-row__text'>").append($("<span class='zx-toggle-row__title'>").text(title), $("<span class='zx-toggle-row__desc'>").text(desc)),
                    $("<input type='checkbox' class='zx-switch' role='switch'>").attr("id", id).prop("checked", !!checked));
            }

            var targetVal = existing ? (grouped ? hostOf(m0.ProxyTargetAddr) : m0.ProxyTargetAddr) : "";
            $f.append(field("gsTarget", tr("Where is the game server?"),
                single ? tr("The address of the computer that runs the game. Add :port only if the server does not use {0}.").replace("{0}", first.Port || tr("the usual port")) :
                    tr("The address of the computer that runs the game, for example 192.168.1.50. The ports are added for you."), "192.168.1.50", false, targetVal));
            if (p.Generic && !editing) { $f.append(field("gsPort", tr("Port players connect to"), tr("A number from 1 to 65535."), "27015", false)); }

            // the address to give players, live
            var $say = $("<div class='gs-say'>").append($("<div class='gs-say__label'>").text(tr("Players connect to")),
                $("<div class='gs-say__row'>").append($("<span class='gs-say__addr gs-mono' id='gsSayAddr'>"), $("<button type='button' class='zx-btn zx-btn--secondary zx-btn--sm' id='gsSayCopy'>").text(tr("Copy"))),
                $("<p class='zx-help gs-say__help'>").text(tr("Send this to your players. It updates as you change the port below. If the server is behind a router or firewall, open this port there too.")));
            $f.append($say);
            function listenPort() {
                var v = $.trim($("#gsPort").val());
                if (v) { return v; }
                if (existing && !grouped) { return portOf(m0.ListeningAddress); }
                if (grouped) { return existing ? existing.listenText.replace(/^.*:/, "") : (portsChip(p)[0] || "").replace(/^\w+ /, ""); }
                return first.Port ? String(first.Port) : "…";
            }
            function sayUpdate() {
                var host = existing ? hostOf(publicAddr(m0.ListeningAddress)) : location.hostname;
                $("#gsSayAddr").text(host + ":" + listenPort());
            }
            $f.on("input", "#gsPort", sayUpdate);
            $f.on("click", "#gsSayCopy", function () { copyText($("#gsSayAddr").text(), null); });

            $f.append(field("gsName", tr("Name"), tr("Shown in the list. Leave empty to use the game's name."), p.Name, true, existing ? existing.name : ""));

            var mcOn = existing ? !!m0.MCStatusPing : false;
            if (p.McStatus || (existing && existing.type === "minecraft-java")) {
                $f.append(toggleRow("gsMc", tr("Show how many players are online"),
                    tr("Dunree asks the server for its player count, like the server list in the game does. It only reads. Needs Statistics for game servers to be on."), mcOn));
            }
            if (!editing) { $f.append(toggleRow("gsStart", tr("Start it now"), tr("Opens the port right away. Turn this off to start it later from the list."), true)); }

            var $adv = $("<details class='zx-disclosure gs-adv'>").append($("<summary>").html("<b>" + esc(tr("Advanced")) + "</b> <span class='gs-adv__what'>" + esc(tr("ports, real player addresses, timeout")) + "</span>"));
            var $ab = $("<div class='zx-disclosure__body gs-form'>");
            if (single && !p.Generic) {
                var $r = $("<div class='gs-row2'>");
                $r.append(field("gsPort", tr("Port players connect to"), tr("Change it if this port is already used on this server."), String(first.Port), true, existing ? (portOf(m0.ListeningAddress) !== String(first.Port) ? portOf(m0.ListeningAddress) : "") : ""));
                if (!editing) { $r.append(field("gsTPort", tr("Port on the game server"), tr("Change it if the game server listens on a different port."), String(first.Port), true)); }
                $ab.append($r);
            } else if (!single || grouped) {
                $ab.append($("<p class='zx-help'>").text(tr("This game uses fixed ports, one rule is made for each.")));
            }
            var ppv = existing ? String(m0.ProxyProtocolVersion || 0) : "0";
            var $pp = $("<div class='field zx-field'>").append($("<label class='zx-field__label' for='gsPP'>").text(tr("Let the game server see the players' real addresses")),
                $("<select id='gsPP' class='zx-select'>").append($("<option value='0'>").text(tr("No (default)")), $("<option value='2'>").text(tr("Yes, PROXY protocol v2 (recommended)")), $("<option value='1'>").text(tr("Yes, PROXY protocol v1 (TCP only)"))),
                $("<div class='zx-callout zx-callout--warn gs-ppwarn' role='note'>").append($("<div class='zx-callout__body'>").text(tr("Turn it on only if the game server is set up to expect it (for example Velocity or BungeeCord with proxy protocol on). A server that is not set up for it cannot be reached."))));
            $pp.find("select").val(ppv);
            $ab.append($pp);
            $ab.append(field("gsTimeout", tr("Timeout (seconds)"), tr("UDP: how long a quiet player stays connected. TCP: how long to wait before trying the server again."), String(p.IdleSeconds || 10), true, existing ? String(m0.Timeout || "") : ""));
            $ab.append($("<div class='field zx-field'>").append($("<label class='zx-field__label' for='gsAccess'>").text(tr("Who may connect")), $("<select id='gsAccess' class='zx-select'>").append($("<option value='default'>").text(tr("Everyone the default access rule allows"))),
                $("<p class='zx-help'>").text(tr("Pick an access rule to allow or block addresses for this server. Rules are made under Access Rules."))));
            $ab.append(toggleRow("gsLog", tr("Log connections"), tr("Write every player connection to the log. Off by default."), existing ? m0.EnableLogging : false));
            $adv.append($ab);
            $f.append($adv);
            if (existing && (ppv !== "0" || m0.EnableLogging || (m0.AccessRuleUUID && m0.AccessRuleUUID !== "default"))) { $adv.attr("open", true); }
            $.getJSON("/api/access/list", function (rules) {
                if (!Array.isArray(rules)) { return; }
                var $s = $("#gsAccess");
                rules.forEach(function (r) { if (r.ID !== "default") { $s.append($("<option>").val(r.ID).text(r.Name)); } });
                $s.val(existing && m0.AccessRuleUUID ? m0.AccessRuleUUID : "default");
                if ($s.val() == null) { $s.val("default"); }
            });

            var $err = $("<div class='zx-callout zx-callout--danger' role='alert' hidden>");
            $f.append($err);
            sayUpdate();

            var $go = btn(editing ? tr("Save changes") : tr("Add game server"), "zx-btn--primary", function () { $f.trigger("submit"); });
            var $back = editing ? null : btn(tr("Back"), "zx-btn--secondary", function () { showPicker(presets); });
            setFoot($back || "", $("<span class='gs-foot-gap'>"), btn(tr("Cancel"), "zx-btn--secondary", function () { drw.close(); }), $go);
            $f.on("submit", function (e) {
                e.preventDefault();
                $err.attr("hidden", true).text("");
                var target = $.trim($("#gsTarget").val());
                if (target === "") { $err.text(tr("Enter the address of the game server.")).attr("hidden", false); $("#gsTarget").trigger("focus"); return; }
                if (p.Generic && !editing && !/^\d+$/.test($.trim($("#gsPort").val()))) { $err.text(tr("Enter the port the game uses, a number from 1 to 65535.")).attr("hidden", false); $("#gsPort").trigger("focus"); return; }
                var common = { proxyProtocolVersion: $("#gsPP").val(), enableLogging: $("#gsLog").is(":checked"), timeout: $.trim($("#gsTimeout").val()), accessRuleUUID: $("#gsAccess").val() || "default" };
                $go.addClass("disabled").prop("disabled", true);
                function fail(msg) { $err.text(msg).attr("hidden", false); $go.removeClass("disabled").prop("disabled", false); }
                if (editing) { saveEdit(existing, target, common, fail); return; }
                var data = $.extend({ preset: p.ID, target: target, name: $.trim($("#gsName").val()), start: $("#gsStart").is(":checked") }, common);
                if ($("#gsPort").length) { data.listenPort = $.trim($("#gsPort").val()); }
                if ($("#gsTPort").length) { data.targetPort = $.trim($("#gsTPort").val()); }
                if ($("#gsMc").length) { data.mcStatusPing = $("#gsMc").is(":checked"); }
                if (data.listenPort === String(first.Port)) { delete data.listenPort; }
                if (data.targetPort === String(first.Port)) { delete data.targetPort; }
                $.cjax({ type: "POST", url: "/api/streamprox/game/add", data: data, dataType: "json",
                    success: function (res) { if (res && res.error) { fail(res.error); return; } showDone(p, res || [], data); },
                    error: function (x) { fail(tr("The game server could not be added (HTTP {0}).").replace("{0}", x.status)); } });
            });
            setTimeout(function () { $("#gsTarget").trigger("focus"); }, 30);
        }

        function saveEdit(entry, target, common, fail) {
            var name = $.trim($("#gsName").val()) || entry.name;
            var port = $.trim($("#gsPort").val());
            var mc = $("#gsMc").length ? { mcStatusPing: $("#gsMc").is(":checked") } : {};
            var jobs = entry.members.map(function (m) {
                var d = $.extend({ uuid: m.UUID, name: entry.grouped ? name + " (" + portOf(m.ListeningAddress) + ")" : name }, common, mc);
                var th = target;
                if (entry.grouped) { th = (target.indexOf(":") > -1 && target.split(":").length === 2 ? hostOf(target) : target) + ":" + portOf(m.ProxyTargetAddr); }
                else if (!/:\d+$/.test(target)) { th = target + ":" + portOf(m.ProxyTargetAddr); }
                d.proxyAddr = th;
                if (!entry.grouped && port && port !== portOf(m.ListeningAddress)) { d.listenAddr = hostOf(m.ListeningAddress) + ":" + port; }
                return d;
            });
            jobs.reduce(function (p, d) {
                return p.then(function () {
                    return new Promise(function (resolve, reject) {
                        $.cjax({ type: "POST", url: "/api/streamprox/config/edit", data: d, dataType: "json",
                            success: function (r) { if (r && r.error) { reject(new Error(r.error)); } else { resolve(); } },
                            error: function () { reject(new Error(tr("The request failed: the server did not answer"))); } });
                    });
                });
            }, Promise.resolve()).then(function () { flash(tr("Game server updated")); drw.close(); reload(); }, function (e) { fail(e.message); reload(); });
        }

        function showDone(p, created, data) {
            var firstPort = created.length ? portOf(created[0].Listen) : "";
            var addr = location.hostname + ":" + firstPort;
            $body.empty().append(stepper(3));
            var $d = $("<div class='gs-done'>");
            $d.append($("<div class='gs-done__hint'>").text((p.Hint || "").replace("{port}", firstPort).replace("<this server's address>", location.hostname)));
            $d.append($("<div class='gs-say'>").append($("<div class='gs-say__label'>").text(tr("Players connect to")),
                $("<div class='gs-say__row'>").append($("<span class='gs-say__addr gs-mono'>").text(addr), $("<button type='button' class='zx-btn zx-btn--secondary zx-btn--sm'>").text(tr("Copy")).on("click", function () { copyText(addr, null); }))));
            var $ul = $("<ul class='gs-done__list'>");
            created.forEach(function (c) { $ul.append($("<li>").append($("<span class='gs-mono'>").text(c.Listen), document.createTextNode(" → "), $("<span class='gs-mono'>").text(c.Target))); });
            $d.append($ul);
            $d.append($("<p class='zx-help'>").text(data.start ? tr("Started. Players can connect now. If this server is behind a router or firewall, open the port there too.") : tr("Saved but not started. Press Start in the list when you are ready.")));
            $body.append($d);
            setFoot($("<span class='gs-foot-gap'>"), btn(tr("Done"), "zx-btn--primary", function () { drw.close(); }));
            reload();
        }
    }

    /* ------------------------------------------------------------------ statistics drawer */
    function axisHours(hours) {
        var idx = [0, 6, 12, 18, hours.length - 1], out = [];
        idx.forEach(function (i, n) { out.push(n === idx.length - 1 ? tr("Now") : two(new Date(hours[i].Hour * 1000).getHours()) + ":00"); });
        return out;
    }
    function lineSvg(series, color, W, H, max, strokeW) {
        if (!series.length) { return ""; }
        var d = series.map(function (v, k) { return (k / Math.max(series.length - 1, 1) * W).toFixed(1) + "," + (H - 6 - (v / (max || 1)) * (H - 14)).toFixed(1); }).join(" ");
        return "<polyline fill='none' stroke='" + color + "' stroke-width='" + strokeW + "' stroke-linejoin='round' stroke-linecap='round' vector-effect='non-scaling-stroke' points='" + d + "'/>";
    }
    function chart(s, mode, name) {
        var W = 680, H = 170, i, grid = "";
        for (i = 0; i < 4; i++) { grid += "<line x1='0' y1='" + (30 + i * 40) + "' x2='" + W + "' y2='" + (30 + i * 40) + "' class='gs-grid'/>"; }
        var legend, svg, axis, label;
        if (mode === "24h") {
            var hrs = s.Hours || [], peaks = hrs.map(function (h) { return h.Peak; }), outs = hrs.map(function (h) { return h.BytesOut; });
            var pm = Math.max.apply(null, peaks.concat([1])), om = Math.max.apply(null, outs.concat([1]));
            var best = 0; peaks.forEach(function (v, k) { if (v > peaks[best]) { best = k; } });
            var cx = hrs.length > 1 ? best / (hrs.length - 1) * W : 0, cy = H - 6 - (peaks[best] / pm) * (H - 14);
            svg = grid + lineSvg(outs, "var(--zx-text-faint)", W, H, om, 2) + lineSvg(peaks, "var(--zx-primary)", W, H, pm, 2.5) + (peaks[best] > 0 ? "<circle cx='" + cx.toFixed(1) + "' cy='" + cy.toFixed(1) + "' r='4' fill='var(--zx-primary)'/>" : "");
            legend = "<span><i class='gs-dot gs-dot--in'></i>" + esc(tr("Players online (most in each hour)")) + "</span><span><i class='gs-dot gs-dot--out'></i>" + esc(tr("Traffic to players")) + "</span>";
            axis = axisHours(hrs);
            label = tr("Players online and traffic over the last 24 hours. Peak {0} players.").replace("{0}", peaks[best] || 0);
        } else {
            var a = s.RateInSeries || [], b = s.RateOutSeries || [], mx = Math.max.apply(null, a.concat(b).concat([1]));
            svg = grid + lineSvg(b, "var(--zx-text-faint)", W, H, mx, 2) + lineSvg(a, "var(--zx-primary)", W, H, mx, 2.5);
            legend = "<span><i class='gs-dot gs-dot--in'></i>" + esc(tr("Players to server")) + " " + esc(humanRate(s.RateIn)) + "</span><span><i class='gs-dot gs-dot--out'></i>" + esc(tr("Server to players")) + " " + esc(humanRate(s.RateOut)) + "</span>";
            axis = [tr("5 min ago"), "", "", "", tr("Now")];
            label = tr("Traffic over the last 5 minutes, highest point {0}").replace("{0}", humanRate(mx));
            if ((s.RateInSeries || []).length < 2) { svg = grid; }
        }
        return "<div class='gs-legend'>" + legend + "</div><svg class='gs-chart' viewBox='0 0 " + W + " " + H + "' preserveAspectRatio='none' role='img' aria-label='" + esc(label) + "'>" + svg + "</svg>" +
            "<div class='gs-axis'>" + axis.map(function (x) { return "<span>" + esc(x) + "</span>"; }).join("") + "</div>" +
            (mode === "5m" && (s.RateInSeries || []).length < 2 ? "<p class='zx-help'>" + esc(tr("The graph fills in as traffic flows. It shows the last 5 minutes.")) + "</p>" : "");
    }
    function tile(label, value, hint, extra) {
        return "<div class='gs-tile'><span class='gs-tile__label'>" + esc(label) + "</span><span class='gs-tile__value'>" + value + "</span>" +
            (hint ? "<span class='gs-tile__hint'>" + esc(hint) + "</span>" : "") + (extra || "") + "</div>";
    }

    function openStats(entry, opener) {
        var drw = ZxUI.drawer({ title: entry.name || tr("Statistics"), returnFocus: opener, onClose: function () { clearInterval(timer); refresh(); } });
        drw.el.classList.add("gs-drawer", "gs-drawer--wide");
        var $b = $(drw.body), $foot = $(drw.foot);
        var mode = "5m", last = null, lastSig = "", timer = null, busy = false, canEdit = !viewer();
        $b.html("<div class='gs-stats gs-loading'><div class='gs-tiles'>" + tile(tr("Playing now"), "–") + tile(tr("Peak today"), "–") + tile(tr("Different players"), "–") + tile(tr("Traffic today"), "–") + "</div></div>");

        function head() {
            var running = entry.members.some(function (m) { return m.Running; });
            var st = !running ? { cls: "", text: tr("Stopped") } : (last && last.Backend === "down" ? { cls: "zx-badge--warn", text: tr("Not answering") } : { cls: "zx-badge--ok", text: tr("Running") });
            var $h = $("<div class='gs-stathead'>");
            $h.append($("<div class='gs-stathead__text'>").append($("<span class='zx-badge zx-badge--dot " + st.cls + "'>").text(st.text),
                $("<div class='gs-stathead__sub gs-mono'>").text((GAMENAME[entry.type] || tr("Game server")) + " · " + entry.listenText + " → " + entry.targetText)));
            if (canEdit) {
                $h.append($("<div class='gs-stathead__act'>").append(
                    $("<button type='button' class='zx-btn zx-btn--secondary zx-btn--sm'>").text(running ? tr("Stop") : tr("Start")).on("click", function () { drw.close(); toggle(entry, this); }),
                    $("<button type='button' class='zx-btn zx-btn--secondary zx-btn--sm'>").text(tr("Edit")).on("click", function () { drw.close(); openEdit(entry, opener); })));
            }
            return $h;
        }
        function render() {
            var s = last;
            if (!s.Enabled) {
                $b.html("<div class='gs-stats'><div class='gs-tiles gs-ghost'>" + tile(tr("Playing now"), "–", tr("Statistics are off")) + tile(tr("Peak today"), "–", "") + tile(tr("Different players"), "–", "") + tile(tr("Traffic today"), "–", "") + "</div>" +
                    "<div class='gs-off'><p><b>" + esc(tr("Statistics for game servers are off")) + "</b><br>" + esc(tr("Nothing is counted while the switch is off, so there is nothing to show yet. Turn it on under Statistics > Settings > Show statistics for game servers.")) + "</p>" +
                    "<button type='button' class='zx-btn zx-btn--primary gsOpenSettings'>" + esc(tr("Open the statistics settings")) + "</button></div></div>");
                $b.find(".gsOpenSettings").on("click", function () {
                    drw.close(); // the drawer and its backdrop would sit on top of the panel it opens
                    if (typeof showSideWrapper === "function") { showSideWrapper("snippet/statsFilters.html?t=" + Date.now()); }
                });
                $foot.empty();
                return;
            }
            var mcCap = s.Minecraft && s.Minecraft.OK ? s.Minecraft : null;
            var h = "<div class='gs-stats'><div class='gs-head-slot'></div><div class='gs-tiles'>" +
                tile(tr("Playing now"), esc(num(s.CurrentConnections)) + (mcCap ? " <span class='gs-of'>/ " + esc(num(mcCap.Max)) + "</span>" : ""), tr(s.CurrentConnections === 1 ? "{0} connection open" : "{0} connections open").replace("{0}", num(s.CurrentConnections))) +
                tile(tr("Peak today"), esc(num(s.PeakConcurrent)), s.PeakAt ? tr("at {0}").replace("{0}", clock(s.PeakAt)) : tr("nobody yet")) +
                tile(tr("Different players"), esc(num(s.UniqueClientsToday)) + (s.UniqueCapped ? "+" : ""), tr("by address, today")) +
                tile(tr("Traffic today"), esc(humanBytes((s.TodayBytesIn || 0) + (s.TodayBytesOut || 0))), tr("in {0} · out {1}").replace("{0}", humanBytes(s.TodayBytesIn)).replace("{1}", humanBytes(s.TodayBytesOut))) + "</div>";
            h += "<section class='gs-card'><div class='gs-card__head'><h4 class='gs-card__title'>" + esc(tr("Players and traffic")) + "</h4><span class='gs-seg' role='group' aria-label='" + esc(tr("Time range")) + "'>" +
                "<button type='button' class='gs-seg__b' data-mode='5m' aria-pressed='" + (mode === "5m") + "'>" + esc(tr("5 min")) + "</button><button type='button' class='gs-seg__b' data-mode='24h' aria-pressed='" + (mode === "24h") + "'>" + esc(tr("24 hours")) + "</button></span></div>" +
                chart(s, mode, entry.name) + "</section>";
            h += "<div class='gs-two'>";
            if (entry.type === "minecraft-java") {
                var isOn = entry.members[0].MCStatusPing, mc = s.Minecraft;
                h += "<section class='gs-card gs-mc'><div class='gs-card__head'><h4 class='gs-card__title'>" + esc(tr("Minecraft status")) + "</h4>" +
                    (canEdit ? "<label class='gs-mc__sw'><span class='gs-sr'>" + esc(tr("Read the player count")) + "</span><input type='checkbox' class='zx-switch' role='switch' id='gsMcSw'" + (isOn ? " checked" : "") + "></label>" : "") + "</div>";
                if (!isOn) { h += "<p class='zx-help'>" + esc(tr("Off. Turn it on and Dunree reads the player count, version and message of the day the same way the server list in the game does. It only reads.")) + "</p>"; }
                else if (mc && mc.OK) {
                    h += "<div class='gs-kv'><div><span>" + esc(tr("Online")) + "</span><b class='n'>" + esc(num(mc.Online)) + " / " + esc(num(mc.Max)) + "</b></div><div><span>" + esc(tr("Version")) + "</span><b>" + esc(mc.Version || "–") + "</b></div><div><span>" + esc(tr("Answers in")) + "</span><b class='n'>" + esc(String(mc.LatencyMs)) + " ms</b></div></div>" +
                        (mc.Motd ? "<div class='gs-motd'></div><p class='zx-help'>" + esc(tr("The server's message, shown as plain text. Dunree only reads it.")) + "</p>" : "");
                } else { h += "<p class='zx-help'>" + esc(tr("The server did not give its player count:")) + " " + esc(mc && mc.Error ? mc.Error : tr("no answer yet")) + "</p>"; }
                h += "</section>";
            }
            var back = s.Backend, udpOnly = back === "unknown" && !entry.members.some(function (m) { return m.UseTCP; });
            h += "<section class='gs-card gs-health'><h4 class='gs-card__title'>" + esc(tr("Is the server answering?")) + "</h4>";
            if (udpOnly) { h += "<p class='zx-help'>" + esc(tr("Not checked. Dunree can only check TCP ports; a UDP game server has no way to be asked without joining it.")) + "</p>"; }
            else {
                var yes = back === "up";
                h += "<div class='gs-health__now'><span class='gs-dotl " + (yes ? "is-ok" : (back === "down" ? "is-bad" : "")) + "'></span><b>" + esc(yes ? tr("Yes") : (back === "down" ? tr("No") : tr("Not checked yet"))) + "</b>" +
                    (s.BackendCheckedAt ? "<span class='m'>" + esc(tr("checked {0}").replace("{0}", ago(s.BackendCheckedAt))) + "</span>" : "") + "</div>";
                h += "<div class='gs-kv gs-kv--rows'><div><span>" + esc(tr("Answering, last 24 hours")) + "</span><b class='n'>" + (s.AnsweringPct >= 0 ? esc(s.AnsweringPct + "%") : esc(tr("no check yet"))) + "</b></div>" +
                    "<div><span>" + esc(tr("Last time it was down")) + "</span><b>" + esc(s.LastDownAt ? new Date(s.LastDownAt * 1000).toLocaleString() : (s.HealthChecks ? tr("Not in the last 24 hours") : "–")) + "</b></div>" +
                    "<div><span>" + esc(tr("Players waiting to connect")) + "</span><b class='n'>" + esc(num(s.Waiting)) + "</b></div></div>";
            }
            h += "</section></div>";
            h += "<section class='gs-card'><div class='gs-card__head'><h4 class='gs-card__title'>" + esc(tr("Busiest players today")) + "</h4><span class='m gs-card__aside'>" + esc(tr("by address")) + "</span></div>";
            if ((s.TopClients || []).length) {
                h += "<table class='gs-clients'><thead><tr><th>" + esc(tr("Address")) + "</th><th class='gs-num'>" + esc(tr("Connections")) + "</th><th class='gs-num'>" + esc(tr("Last seen")) + "</th><th class='gs-num'>" + esc(tr("Traffic")) + "</th></tr></thead><tbody>";
                s.TopClients.forEach(function (c) {
                    h += "<tr><td class='gs-mono'>" + esc(c.IP) + "</td><td class='gs-num'>" + num(c.Connections) + "</td><td class='gs-num'>" + esc(c.LastSeen ? ago(c.LastSeen) : "–") + "</td><td class='gs-num'>" + esc(humanBytes((c.BytesIn || 0) + (c.BytesOut || 0))) + "</td></tr>";
                });
                h += "</tbody></table>";
            } else { h += "<p class='zx-help'>" + esc(tr("No one has connected yet today.")) + "</p>"; }
            h += "</section></div>";
            var scrollTop = drw.body.scrollTop;
            $b.html(h);
            drw.body.scrollTop = scrollTop;
            $b.find(".gs-head-slot").replaceWith(head());
            if (s.Minecraft && s.Minecraft.OK && s.Minecraft.Motd) { $b.find(".gs-motd").text(s.Minecraft.Motd); }
            $b.find(".gs-seg__b").on("click", function () { mode = $(this).attr("data-mode"); lastSig = ""; render(); });
            $b.find("#gsMcSw").on("change", function () {
                var on = this.checked, el = this;
                postEach("/api/streamprox/config/edit", [entry.members[0].UUID], { mcStatusPing: on }).then(function () { entry.members[0].MCStatusPing = on; load(); reload(); },
                    function (e) { flash(e.message, false); el.checked = !on; });
            });
            // the foot: what is kept, and the reset button
            $foot.empty().append($("<span class='gs-foot-note'>").text(tr("Totals, the 24-hour chart and the answering history are kept when Dunree restarts. The 5-minute graph and the player list start again.")));
            if (canEdit) {
                $foot.append($("<button type='button' class='zx-btn zx-btn--secondary'>").text(tr("Reset counters")).on("click", function () {
                    ZxUI.confirm({ title: tr("Reset the counters?"), message: tr("Totals, the 24-hour chart and the answering history of {0} start again from zero.").replace("{0}", entry.name), confirmLabel: tr("Reset"), danger: true }).then(function (ok) {
                        if (!ok) { return; }
                        $.cjax({ type: "POST", url: "/api/streamprox/stats/reset", data: entry.grouped ? { group: entry.key } : { uuid: entry.uuids[0] }, success: function () { load(); } });
                    });
                }));
            }
        }
        function load() {
            if (busy || !drw.isOpen()) { return; }
            busy = true;
            var q = entry.grouped ? { group: entry.key } : { uuid: entry.uuids[0] };
            $.getJSON("/api/streamprox/stats", q, function (s) {
                busy = false;
                if (s.error) { $b.html("<p class='zx-help'></p>").find("p").text(s.error); return; }
                var sig = JSON.stringify(s);
                if (sig === lastSig && last) { return; }   // nothing moved: leave the page (and the focus) alone
                lastSig = sig; last = s; render();
            }).fail(function () { busy = false; $b.html("<p class='zx-help'></p>").find("p").text(tr("The statistics could not be loaded.")); });
        }
        load();
        timer = setInterval(load, 5000);
    }

    // a plain stream rule shown in the same statistics drawer
    function single(c) {
        var kind = c.UseTCP && c.UseUDP ? "both" : (c.UseUDP ? "udp" : "tcp");
        return group([$.extend({}, c, { GameType: c.GameType || "generic-" + kind, GameGroup: "" })])[0];
    }

    window.GameSrv = { single: single, render: render, openAdd: openAdd, openEdit: openEdit, openStats: openStats, isGame: isGame, group: group, applyStatsChip: applyStatsChip, refresh: refresh, _humanBytes: humanBytes };
})();
