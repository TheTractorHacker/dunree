/*
    Game servers for the Stream Proxy page (self-contained so the page itself changes very little).

      GameSrv.openAdd()          the "Add a game server" drawer: pick a game, answer two questions, done
      GameSrv.openStats(uuid, name, mode)   the statistics drawer of one rule (refreshes every 5 seconds while open)

    Everything the server sends is shown with .text() or ZxUI.esc(): the message of the day of a Minecraft
    server and the names of rules are not trusted.
*/
(function () {
    "use strict";
    var tr = function (s) { return typeof t === "function" ? t(s) : s; };
    var esc = function (s) { return (window.ZxUI && ZxUI.esc) ? ZxUI.esc(String(s)) : $("<div>").text(String(s)).html(); };

    function humanBytes(n) {
        n = Number(n) || 0;
        if (n < 1024) { return n + " B"; }
        var u = ["KB", "MB", "GB", "TB"], i = -1;
        do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
        return (n >= 100 ? Math.round(n) : n.toFixed(1)) + " " + u[i];
    }
    function humanRate(n) { return humanBytes(n) + "/s"; }
    function num(n) { return (Number(n) || 0).toLocaleString(); }

    /* ------------------------------------------------------------------ add a game server */
    var presets = null;
    function loadPresets(cb) {
        if (presets) { cb(presets); return; }
        $.getJSON("/api/streamprox/game/presets", function (list) { presets = list || []; cb(presets); })
            .fail(function () { if (typeof msgbox === "function") { msgbox(tr("Could not load the list of games"), false); } });
    }

    function portsText(p) {
        return (p.Ports || []).map(function (gp) {
            var proto = gp.TCP && gp.UDP ? "TCP+UDP" : (gp.TCP ? "TCP" : "UDP");
            return gp.Port ? proto + " " + gp.Port : proto;
        });
    }

    function openAdd(opener) {
        var drw = ZxUI.drawer({ title: tr("Add a game server"), returnFocus: opener });
        var $body = $(drw.body);
        loadPresets(function (list) { showPicker(list); });

        function showPicker(list) {
            $body.empty();
            $body.append($("<p class='zx-help'>").text(tr("Pick the game. Dunree knows which ports it needs, so you only say where the server is.")));
            var $ul = $("<ul class='gs-picks'>");
            var games = list.filter(function (p) { return !p.Generic; }), others = list.filter(function (p) { return p.Generic; });
            function addPick(p) {
                var $b = $("<button type='button' class='gs-pick'>");
                $b.append($("<span class='gs-pick__name'>").text(p.Name));
                $b.append($("<span class='gs-pick__blurb'>").text(p.Blurb));
                var $ports = $("<span class='gs-pick__ports'>");
                portsText(p).forEach(function (x) { $ports.append($("<span class='gs-chip'>").text(x)); });
                $b.append($ports);
                $b.on("click", function () { showForm(p); });
                $ul.append($("<li>").append($b));
            }
            games.forEach(addPick);
            $body.append($ul);
            $body.append($("<div class='gs-sep'>").text(tr("Something else")));
            $ul = $("<ul class='gs-picks'>");
            others.forEach(addPick);
            $body.append($ul);
        }

        function showForm(p) {
            var single = (p.Ports || []).length === 1;
            var first = (p.Ports || [])[0] || {};
            var $f = $("<form class='gs-form' novalidate>");
            $f.append($("<button type='button' class='zx-btn zx-btn--secondary zx-btn--sm gs-back'>").html("<i class='arrow left icon' aria-hidden='true'></i> ").append($("<span>").text(tr("Choose another game"))).on("click", function () { showPicker(presets); }));
            $f.append($("<div class='gs-picked'>").append($("<div>").append($("<div class='gs-picked__name'>").text(p.Name), $("<div class='gs-picked__blurb'>").text(p.Blurb))));

            function field(id, label, help, ph, opt) {
                var $w = $("<div class='field zx-field'>");
                $w.append($("<label class='zx-field__label'>").attr("for", id).text(label).append(opt ? $("<span class='zx-field__optional'>").text(" " + tr("optional")) : ""));
                $w.append($("<input type='text' class='zx-input' autocomplete='off' spellcheck='false'>").attr({ id: id, placeholder: ph || "" }));
                if (help) { $w.append($("<p class='zx-help'>").text(help)); }
                return $w;
            }
            $f.append(field("gsTarget", tr("Where is the game server?"), tr("The address of the computer that runs the game, for example 192.168.1.50. Add a port only if the server uses a different one."), "192.168.1.50", false));
            if (p.Generic) {
                $f.append(field("gsPort", tr("Port players connect to"), tr("A number from 1 to 65535."), "27015", false));
            }
            $f.append(field("gsName", tr("Name"), tr("Shown in the list. Leave empty to use the game's name."), p.Name, true));

            if (p.McStatus) {
                var $t = $("<label class='zx-toggle-row'>");
                $t.append($("<span class='zx-toggle-row__text'>").append($("<span class='zx-toggle-row__title'>").text(tr("Show how many players are online")),
                    $("<span class='zx-toggle-row__desc'>").text(tr("Dunree asks the server for its player count, like the server list in the game does. It only reads; nothing is changed. Needs Statistics for game servers to be on. Off by default."))));
                $t.append($("<input type='checkbox' class='zx-switch' role='switch' id='gsMc'>"));
                $f.append($t);
            }
            var $start = $("<label class='zx-toggle-row'>").append($("<span class='zx-toggle-row__text'>").append($("<span class='zx-toggle-row__title'>").text(tr("Start it now")),
                $("<span class='zx-toggle-row__desc'>").text(tr("Opens the port right away. Turn this off to start it later from the list."))),
                $("<input type='checkbox' class='zx-switch' role='switch' id='gsStart' checked>"));
            $f.append($start);

            var $adv = $("<details class='zx-disclosure'>").append($("<summary>").text(tr("Advanced: ports, real player addresses, timeout")));
            var $ab = $("<div class='zx-disclosure__body gs-form'>");
            if (single && !p.Generic) {
                var $r = $("<div class='gs-row'>");
                $r.append(field("gsPort", tr("Port players connect to"), tr("Change it if this port is already used on this server."), String(first.Port), true));
                $r.append(field("gsTPort", tr("Port on the game server"), tr("Change it if the game server listens on a different port."), String(first.Port), true));
                $ab.append($r);
            } else if (!single) {
                $ab.append($("<p class='zx-help'>").text(tr("This game uses fixed ports, one rule is made for each.")));
            }
            var $pp = $("<div class='field zx-field'>").append($("<label class='zx-field__label' for='gsPP'>").text(tr("Let the game server see the players' real addresses")),
                $("<select id='gsPP' class='zx-select'>").append(
                    $("<option value='0'>").text(tr("No (default)")), $("<option value='2'>").text(tr("Yes, PROXY protocol v2 (recommended)")), $("<option value='1'>").text(tr("Yes, PROXY protocol v1 (TCP only)"))),
                $("<p class='zx-help'>").text(tr("Without this the game server sees every player coming from this proxy. Turn it on only if the game server is set up to expect it (for example Velocity or BungeeCord with the haproxy option), otherwise players cannot connect. UDP uses v2 only.")));
            $ab.append($pp);
            $ab.append(field("gsTimeout", tr("Timeout (seconds)"), tr("UDP: how long a quiet player stays connected. TCP: how long to wait before trying the server again."), String(p.IdleSeconds || 10), true));
            $ab.append($("<label class='zx-toggle-row'>").append($("<span class='zx-toggle-row__text'>").append($("<span class='zx-toggle-row__title'>").text(tr("Log connections")),
                $("<span class='zx-toggle-row__desc'>").text(tr("Write every player connection to the log. Off by default."))), $("<input type='checkbox' class='zx-switch' role='switch' id='gsLog'>")));
            $adv.append($ab);
            $f.append($adv);

            var $err = $("<div class='zx-callout zx-callout--danger' role='alert' hidden>");
            var $go = $("<button type='submit' class='zx-btn zx-btn--primary'>").html("<i class='plus icon' aria-hidden='true'></i> ").append($("<span>").text(tr("Add game server")));
            $f.append($err);
            $f.append($("<div>").append($go));
            $f.on("submit", function (e) {
                e.preventDefault();
                $err.attr("hidden", true).text("");
                var target = $.trim($("#gsTarget").val());
                if (target === "") { $err.text(tr("Enter the address of the game server.")).attr("hidden", false); $("#gsTarget").trigger("focus"); return; }
                if (p.Generic && !/^\d+$/.test($.trim($("#gsPort").val()))) { $err.text(tr("Enter the port the game uses, a number from 1 to 65535.")).attr("hidden", false); $("#gsPort").trigger("focus"); return; }
                var data = { preset: p.ID, target: target, name: $.trim($("#gsName").val()), start: $("#gsStart").is(":checked"),
                    proxyProtocolVersion: $("#gsPP").val(), enableLogging: $("#gsLog").is(":checked"), timeout: $.trim($("#gsTimeout").val()) };
                if ($("#gsPort").length) { data.listenPort = $.trim($("#gsPort").val()); }
                if ($("#gsTPort").length) { data.targetPort = $.trim($("#gsTPort").val()); }
                if ($("#gsMc").length) { data.mcStatusPing = $("#gsMc").is(":checked"); }
                if (data.listenPort === String(first.Port)) { delete data.listenPort; }
                if (data.targetPort === String(first.Port)) { delete data.targetPort; }
                $go.addClass("disabled").prop("disabled", true);
                $.cjax({
                    type: "POST", url: "/api/streamprox/game/add", data: data, dataType: "json",
                    success: function (res) {
                        if (res && res.error) { $err.text(res.error).attr("hidden", false); $go.removeClass("disabled").prop("disabled", false); return; }
                        showDone(p, res || [], data);
                    },
                    error: function (x) { $err.text(tr("The game server could not be added (HTTP {0}).").replace("{0}", x.status)).attr("hidden", false); $go.removeClass("disabled").prop("disabled", false); }
                });
            });
            $body.empty().append($f);
            setTimeout(function () { $("#gsTarget").trigger("focus"); }, 30);
        }

        function showDone(p, created, data) {
            var firstPort = created.length ? String(created[0].Listen).split(":").pop() : "";
            var $d = $("<div class='gs-done'>");
            $d.append($("<div class='gs-done__hint'>").text((p.Hint || "").replace("{port}", firstPort).replace("<this server's address>", location.hostname)));
            var $ul = $("<ul>");
            created.forEach(function (c) { $ul.append($("<li>").append($("<span class='gs-mono'>").text(c.Listen), document.createTextNode(" → "), $("<span class='gs-mono'>").text(c.Target))); });
            $d.append($("<p class='zx-help'>").text(data.start ? tr("Started. Players can connect now. If this server is behind a router or firewall, open the port there too.") : tr("Saved but not started. Press Start in the list when you are ready.")), $ul);
            $d.append($("<div>").append($("<button type='button' class='zx-btn zx-btn--primary'>").text(tr("Done")).on("click", function () { drw.close(); })));
            $body.empty().append($d);
            if (typeof initProxyConfigList === "function") { initProxyConfigList(); }
        }
    }

    /* ------------------------------------------------------------------ statistics of one rule */
    function spark(inS, outS, secs) {
        var n = Math.max(inS.length, outS.length);
        if (n < 2) { return "<p class='zx-help'>" + esc(tr("The graph fills in as traffic flows. It shows the last 5 minutes.")) + "</p>"; }
        var max = 1, i;
        for (i = 0; i < n; i++) { max = Math.max(max, inS[i] || 0, outS[i] || 0); }
        var W = 300, H = 60;
        function path(a) {
            var d = "";
            for (var k = 0; k < a.length; k++) {
                var x = (k / (Math.max(n, 2) - 1)) * W, y = H - ((a[k] || 0) / max) * (H - 4) - 2;
                d += (k ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
            }
            return d;
        }
        return "<svg class='gs-spark' viewBox='0 0 " + W + " " + H + "' preserveAspectRatio='none' role='img' aria-label='" +
            esc(tr("Traffic over the last 5 minutes, highest point {0}").replace("{0}", humanRate(max))) + "'>" +
            "<line class='gs-base' x1='0' y1='" + (H - 1) + "' x2='" + W + "' y2='" + (H - 1) + "'/>" +
            "<path class='gs-line--out' d='" + path(outS) + "'/><path class='gs-line--in' d='" + path(inS) + "'/></svg>" +
            "<div class='gs-spark__axis'><span>" + esc(tr("5 min ago")) + "</span><span>" + esc(tr("now")) + "</span></div>";
    }
    function tile(label, value, hint) {
        return "<div class='gs-tile'><span class='gs-tile__label'>" + esc(label) + "</span><span class='gs-tile__value'>" + esc(value) + "</span>" +
            (hint ? "<span class='gs-tile__hint'>" + esc(hint) + "</span>" : "") + "</div>";
    }

    function render($root, s, name, closeDrawer) {
        if (!s.Enabled) {
            $root.html("<div class='gs-off'><p><b>" + esc(tr("Statistics for game servers are off")) + "</b><br>" +
                esc(tr("Nothing is counted while the switch is off. Turn it on in Statistics > Settings.")) + "</p>" +
                "<button type='button' class='zx-btn zx-btn--primary gsOpenSettings'>" + esc(tr("Open the statistics settings")) + "</button></div>");
            $root.find(".gsOpenSettings").on("click", function () {
                // the drawer and its backdrop would sit on top of the settings panel: close it first
                if (closeDrawer) { closeDrawer(); }
                if (typeof showSideWrapper === "function") { showSideWrapper("snippet/statsFilters.html?t=" + Date.now()); }
            });
            return;
        }
        var backend = s.Backend === "up" ? ["gs-state--up", tr("Server answers")] : (s.Backend === "down" ? ["gs-state--down", tr("Server does not answer")] : ["", tr("Not checked (UDP only)")]);
        var h = "<div class='gs-statrow'>" +
            tile(tr("Playing now"), num(s.CurrentConnections), tr("peak {0}").replace("{0}", num(s.PeakConcurrent))) +
            tile(tr("Connections"), num(s.TotalConnections), tr("since the start")) +
            tile(tr("Different players today"), num(s.UniqueClientsToday) + (s.UniqueCapped ? "+" : ""), tr("by address")) +
            tile(tr("Traffic"), humanBytes((s.BytesIn || 0) + (s.BytesOut || 0)), "↑ " + humanBytes(s.BytesOut) + "  ↓ " + humanBytes(s.BytesIn)) + "</div>";
        h += "<div class='gs-card'><div class='gs-state " + backend[0] + "'>" + esc(backend[1]) + "</div>" +
            (s.Running ? "" : "<p class='zx-help'>" + esc(tr("This rule is stopped, so no one can connect.")) + "</p>") + "</div>";
        if (s.Minecraft) {
            var m = s.Minecraft;
            h += "<div class='gs-card'><h4 class='gs-card__title'>" + esc(tr("Minecraft server")) + "</h4>";
            if (m.OK) {
                h += "<div class='gs-statrow'>" + tile(tr("Players online"), num(m.Online) + " / " + num(m.Max), m.LatencyMs + " ms") + tile(tr("Version"), m.Version || "-", "") + "</div>" +
                    (m.Motd ? "<div class='gs-motd'></div>" : "");
            } else {
                h += "<p class='zx-help'>" + esc(tr("The server did not give its player count:")) + " " + esc(m.Error || "") + "</p>";
            }
            h += "</div>";
        }
        h += "<div class='gs-card'><h4 class='gs-card__title'>" + esc(tr("Traffic, last 5 minutes")) + "</h4><div class='gs-legend'><span><i class='gs-dot gs-dot--in'></i>" +
            esc(tr("Players to server")) + " " + esc(humanRate(s.RateIn)) + "</span><span><i class='gs-dot gs-dot--out'></i>" + esc(tr("Server to players")) + " " + esc(humanRate(s.RateOut)) + "</span></div>" +
            spark(s.RateInSeries || [], s.RateOutSeries || [], s.SampleSeconds) + "</div>";
        h += "<div class='gs-card'><h4 class='gs-card__title'>" + esc(tr("Busiest players today")) + "</h4>";
        if ((s.TopClients || []).length) {
            h += "<table class='gs-clients'><thead><tr><th>" + esc(tr("Address")) + "</th><th class='gs-num'>" + esc(tr("Connections")) + "</th><th class='gs-num'>" + esc(tr("Traffic")) + "</th></tr></thead><tbody>";
            s.TopClients.forEach(function (c) { h += "<tr><td class='gs-mono'>" + esc(c.IP) + "</td><td class='gs-num'>" + num(c.Connections) + "</td><td class='gs-num'>" + esc(humanBytes((c.BytesIn || 0) + (c.BytesOut || 0))) + "</td></tr>"; });
            h += "</tbody></table>";
        } else {
            h += "<p class='zx-help'>" + esc(tr("No one has connected yet today.")) + "</p>";
        }
        h += "</div><p class='gs-foot'>" + esc(tr("Counted in memory since {0}. They start again from zero when Dunree restarts.").replace("{0}", new Date((s.Since || 0) * 1000).toLocaleString())) + "</p>";
        $root.html("<div class='gs-stats'>" + h + "</div>");
        if (s.Minecraft && s.Minecraft.OK && s.Minecraft.Motd) { $root.find(".gs-motd").text(s.Minecraft.Motd); }
    }

    function openStats(uuid, name, opener, canEdit) {
        var drw = ZxUI.drawer({ title: name || tr("Statistics"), returnFocus: opener, onClose: function () { clearInterval(timer); var $t = $("#proxyTable"); if ($t.length) { decorateRows($t); } } });
        var $b = $(drw.body);
        $b.html("<div class='gs-stats gs-loading'><div class='gs-card'>" + esc(tr("Loading")) + "</div></div>");
        var timer = null, busy = false;
        function load() {
            if (busy || !drw.isOpen()) { return; }
            busy = true;
            $.getJSON("/api/streamprox/stats", { uuid: uuid }, function (s) {
                busy = false;
                if (s.error) { $b.html("<p class='zx-help'></p>").find("p").text(s.error); return; }
                render($b, s, name, function () { drw.close(); });
            }).fail(function () { busy = false; $b.html("<p class='zx-help'></p>").find("p").text(tr("The statistics could not be loaded.")); });
        }
        load();
        timer = setInterval(load, 5000);
        if (canEdit && drw.foot) {
            $(drw.foot).append($("<button type='button' class='zx-btn zx-btn--secondary'>").text(tr("Reset counters")).on("click", function () {
                $.cjax({ type: "POST", url: "/api/streamprox/stats/reset", data: { uuid: uuid }, success: function () { load(); } });
            }));
        }
    }

    /* a small "N playing" fact on each row of the list, only while the statistics switch is on */
    function decorateRows($table) {
        $.getJSON("/api/streamprox/stats/summary", function (res) {
            if (!res || !res.Enabled) { return; }
            $table.find("tr.streamproxConfig").each(function () {
                var uuid = $(this).attr("uuid"), r = (res.Rules || {})[uuid];
                if (!r) { return; }
                var $facts = $(this).find(".zxs-facts").first();
                $facts.find(".gs-fact").remove();
                $facts.append($("<span class='zxs-fact zxs-fact--on gs-fact'>").text(tr("{0} playing").replace("{0}", num(r.Current))));
            });
        });
    }

    window.GameSrv = { openAdd: openAdd, openStats: openStats, decorateRows: decorateRows, _humanBytes: humanBytes };
})();
