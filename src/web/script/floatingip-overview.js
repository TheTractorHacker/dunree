/*
    floatingip-overview.js - the board pages of Floating IP (tools/ui-audit/boards/FloatIp*.dc.html): the overview of a working address and the
    set-up view with one card per server. components/floatingip.html calls FloatIpOverview.render(ctx) after every read of the floating IP status;
    the page keeps all the logic (flow, scripts, test, start over) and this file only draws what it is given plus two reads of its own:
    GET /api/cluster/dashboard (since when the address is held, the server clock) and GET /api/cluster/events (when the address moved).
    Dunree changes nothing on the servers: the buttons here copy a command, download a script, or call the page's own actions.
    No regular expression literals with quotes in this file: the i18n extractor lexes it (tools/i18n/extract.py).
*/
(function(){
    "use strict";
    var B = window.ZxBoard, host = {}, dash = null, events = null, lastDash = 0, busy = false, lastKey = "", lastCtx = null;
    function t(s){ return typeof window.t === "function" ? window.t(s) : s; }
    function tf(s){ var a = Array.prototype.slice.call(arguments, 1); return typeof window.tf === "function" ? window.tf.apply(null, [s].concat(a)) : s.replace("{0}", a[0]).replace("{1}", a[1]).replace("{2}", a[2]); }
    var esc = B.esc;
    var HEAD = {title: null, sub: null};

    function load(force){
        if (busy || (!force && Date.now() - lastDash < 9000)) return;
        busy = true; lastDash = Date.now();
        var left = 2, done = function(){ if (--left == 0) { busy = false; lastKey = ""; if (lastCtx) render(lastCtx); } };
        $.ajax({url: "./api/cluster/dashboard", method: "GET", cache: false, global: false, success: function(d){ if (d && !d.error) dash = d; }, complete: done});
        $.ajax({url: "./api/cluster/events", method: "GET", data: {limit: 100}, cache: false, global: false, success: function(d){ if (d && d.events) events = d.events; }, complete: done});
    }
    function now(){ return dash && dash.now ? dash.now : Math.floor(Date.now() / 1000); }
    function vipEvents(){ return (events || []).filter(function(e){ return String(e.kind || "").indexOf("vip.") == 0 && e.kind != "vip.script"; }); }

    function holderOf(nodes){ return nodes.filter(function(n){ return n.state == "holding"; })[0] || nodes.filter(function(n){ return n.held && n.state != "unknown"; })[0]; }
    function nodePill(n){
        if (lastCtx && lastCtx.split && n.held && n.state != "unknown") return B.pill("bad", t("Answers too"));
        switch (n.state) {
        case "holding": return null;
        case "standby": return B.pill("", t("Standing by, ready to take over"), false);
        case "waiting": return B.pill("wr", t("Waiting for the script"));
        case "outdated": return B.pill("wr", t("Runs older settings"));
        case "stopped": return B.pill("bad", t("Keepalived is stopped"));
        case "fault": return B.pill("bad", t("Health check fails"));
        case "old-version": return B.pill("wr", t("Needs an update"));
        }
        return B.pill("", t("Cannot see it from here"), false);
    }
    // the three checks of one server: kind is ok, bad or un (not known)
    function checks(n, s){
        var seen = n.state != "unknown", rows = [];
        if (!seen) return [["un", tf("Cannot see {0} from here", n.name)], ["un", t("Settings not known")], ["un", t("Network card not known")]];
        var ka = !n.installed ? ["bad", t("Keepalived is not set up yet")] : n.keepalived == "yes" ? ["ok", t("Keepalived installed and running")] : n.keepalived == "no" ? ["bad", t("Keepalived installed, but not running")] : ["un", t("Keepalived installed, cannot tell whether it runs")];
        rows.push(ka);
        rows.push(n.settingsMatch ? ["ok", t("Settings match what Dunree made")] : n.installed ? ["bad", t("Runs older settings than Dunree made")] : ["un", t("The script has not run yet")]);
        rows.push(n.iface ? ["ok", tf("Network card {0}, address {1}/{2}", n.iface, s.vip, s.prefix)] : ["un", t("Network card not known yet")]);
        return rows;
    }
    function checkRows(rows){ return rows.map(function(r){ return "<div class='fp-chk" + (r[0] == "bad" ? " bad" : r[0] == "un" ? " un" : "") + "'>" + B.tick(r[0] == "un" ? "" : r[0]) + "<div><span data-i18n-skip>" + esc(r[1]) + "</span></div></div>"; }).join(""); }

    function serverCard(n, s, holder, first){
        var holds = holder && holder.address == n.address;
        var role = n.main ? t("Main server") : t("Backup server");
        var pill = holds ? B.pill("ok", tf("Holds {0}", s.vip)) : nodePill(n);
        var rows = checks(n, s), wrong = rows.filter(function(r){ return r[0] != "ok"; })[0];
        var phone = "<div class='fp-phone'><div style='display:flex;align-items:center;gap:12px'>" + B.mono(n.name) + "<div style='flex:1;min-width:0'><b style='overflow-wrap:anywhere' data-i18n-skip>" + esc(n.name) + "</b><div class='hint'>" + esc(role) + "</div></div>" +
            (holds ? B.pill("ok", t("Has the address")) : n.state == "standby" ? B.pill("", t("Standing by"), false) : nodePill(n) || "") + "</div><div class='hint' style='margin-top:10px' data-i18n-skip>" + esc(wrong ? wrong[1] : t("Keepalived running. Settings match.")) + "</div></div>";
        return "<div class='c" + (holds ? " hot" : "") + " fp-node' data-i='" + n.index + "' data-state='" + esc(n.state) + "'>" + phone + "<div class='fp-desk' style='padding:18px 20px 10px'><div style='display:flex;align-items:center;gap:12px'>" + B.mono(n.name) +
            "<div style='flex:1;min-width:0'><b style='font-size:16px;overflow-wrap:anywhere' data-i18n-skip>" + esc(n.name) + "</b>" + (n.self ? " <span class='chip a'>" + esc(t("This server")) + "</span>" : "") +
            "<div class='hint mono' style='font-size:12px' data-i18n-skip>" + esc(n.address) + "</div></div><span class='pill bl'>" + esc(role) + "</span></div><div style='margin-top:12px'>" + pill + "</div></div>" +
            "<div class='fp-desk' style='padding:6px 20px 14px;border-top:1px solid var(--hr);margin-top:6px'>" + checkRows(rows) + "</div></div>";
    }

    function verdict(c){
        var kinds = {ok: "ok", info: "bl", warn: "wr", danger: "bad"};
        return c.badge ? B.pill(kinds[c.badge.kind] || "", c.badge.word) : "";
    }

    function overviewHtml(c){
        var s = c.shared, nodes = c.nodes, holder = holderOf(nodes), N = now();
        var works = c.works, main = nodes.filter(function(n){ return n.main; })[0] || nodes[0], backups = nodes.filter(function(n){ return n !== main; });
        var since = dash && dash.vip && dash.vip.holderSince && holder && dash.vip.holder == holder.name ? dash.vip.holderSince : 0;
        var heldFor = since ? B.span(N - since) : "";
        var lead = holder ? (holder.main ? tf("{0}, the main server, has held this address for {1}.", holder.name, heldFor) : tf("{0}, the backup server, holds this address for {1}.", holder.name, heldFor)) : t("No server answers on this address right now.");
        if (holder && !heldFor) lead = holder.main ? tf("{0}, the main server, holds this address.", holder.name) : tf("{0}, the backup server, holds this address.", holder.name);
        var lo = s.health ? s.health.interval * s.health.fall : 0, hi = lo ? lo + (s.health.timeout || 0) : 0;
        var promise = backups.length && main ? (hi ? tf("If {0} stops answering, the address moves to {1} within about {2} seconds. Visitors do not notice.", main.name, backups[0].name, hi) : tf("If {0} stops answering, the address moves to {1}. Visitors do not notice.", main.name, backups[0].name)) : "";
        var mini = [main].concat(backups).slice(0, 4).map(function(n){
            var isH = holder && holder.address == n.address;
            return "<div class='c' style='padding:12px 14px" + (isH ? ";border-color:var(--bl)" : "") + "'><div class='lb'>" + esc(n.main ? t("MAIN") : t("BACKUP")) + "</div><b style='overflow-wrap:anywhere' data-i18n-skip>" + esc(n.name) + "</b><div class='hint'>" + esc(isH ? t("Has the address") : n.state == "standby" ? t("Standing by") : t("Not holding it")) + "</div></div>";
        }).join("");
        var hero = "<div class='c' style='margin-top:20px;overflow:hidden'><div class='fp-hero'><div style='padding:24px'><div style='display:flex;gap:8px' id='fpVerdict'>" + verdict(c) + "</div><div class='lb' style='margin-top:16px'>" + esc(t("ANSWERING NOW")) + "</div>" +
            "<div class='mono n fp-ip' id='fpIp' data-i18n-skip>" + esc(s.vip) + "</div><p class='m' style='margin:10px 0 0'>" + esc(lead) + " " + esc(t("Point your DNS here, not at one server.")) + "</p></div>" +
            "<div style='padding:24px;border-left:1px solid var(--hr);display:flex;flex-direction:column;justify-content:center;gap:14px'><div style='display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:12px'>" + mini + "</div>" + (promise ? "<div class='hint'>" + esc(promise) + "</div>" : "") + "</div></div></div>";

        // four numbers
        var took = vipEvents().filter(function(e){ return e.kind == "vip.took" && N - e.at <= 30 * 86400; }), lastTook = took[0];
        var ready = backups.length > 0 && backups.every(function(n){ return n.state == "standby" || (holder && holder.address == n.address); }) && !!holder;
        var iface = (main && main.iface) || (holder && holder.iface) || "";
        var strip = "<div class='fp-strip' style='margin-top:16px'><div class='c zb-strip'><div><div class='lb'>" + esc(t("Floating address")) + "</div><div class='num' data-i18n-skip>" + esc(s.vip) + "</div><div class='hint'>" + esc(iface ? tf("on card {0}", iface) : s.vip + "/" + s.prefix) + "</div></div>" +
            "<div><div class='lb'>" + esc(t("Held by")) + "</div><div class='num' data-i18n-skip style='font-size:" + (holder && holder.name.length > 14 ? 22 : 30) + "px'>" + esc(holder ? holder.name : "-") + "</div><div class='hint'>" + esc(holder ? (heldFor ? tf("for {0}", heldFor) : t("right now")) : t("nobody")) + "</div></div>" +
            "<div><div class='lb'>" + esc(t("Switches, 30 days")) + "</div><div class='num'>" + (events ? took.length : "-") + "</div><div class='hint'>" + esc(!events ? "" : lastTook ? tf("last one {0}", B.when(N, lastTook.at).toLowerCase()) : t("none recorded")) + "</div></div>" +
            "<div><div class='lb'>" + esc(t("Backup ready")) + "</div><div class='num'>" + esc(ready ? t("Yes") : t("No")) + "</div><div class='hint'>" + esc(ready ? t("scripts on both servers") : t("see the checks below")) + "</div></div></div></div>";

        var cards = "<div class='fp-two' style='display:grid;grid-template-columns:repeat(auto-fit,minmax(20rem,1fr));gap:16px;margin-top:16px;align-items:stretch'>" + nodes.map(function(n, i){ return serverCard(n, s, holder, i == 0); }).join("") + "</div>";

        // when the address moved
        var ev = vipEvents().slice(0, 6).map(function(e){
            var dot = e.sev == "error" ? "bd" : e.sev == "warn" ? "wn" : "ok";
            return "<div class='fp-ev'><span class='d " + dot + "'></span><div>" + esc(t(e.text)) + "</div><span class='hint n'>" + esc(B.when(N, e.at)) + "</span></div>";
        }).join("");
        if (!ev) ev = "<div class='fp-ev'><div class='hint'>" + esc(events ? t("The address has not moved since Dunree started recording.") : t("Looking at the history...")) + "</div></div>";
        var hist = "<div class='c' id='fpHistory' style='overflow:hidden'><div style='padding:16px 20px 12px;display:flex;align-items:center;gap:8px'><div class='h2' style='flex:1'>" + esc(t("When the address moved")) + "</div><button type='button' class='b bs' data-fp-act='refresh'>" + esc(t("Refresh")) + "</button></div>" + ev + "</div>";

        // set-up
        var items = [t("Check this server"), t("Choose the main server"), tf("Pick the address {0}", s.vip), t("Run each server's script"), t("Test it")];
        var done = [true, true, true, true, !!c.tested];
        var setup = "<div class='c'><div style='padding:16px 20px 8px'><div class='h2'>" + esc(t("Set-up")) + "</div><div class='hint'>" + esc(done.every(Boolean) ? t("Finished. Open a step to change it.") : t("The test is not recorded yet. Test it before you send visitors here.")) + "</div></div><div style='padding:4px 20px 12px'>" +
            items.map(function(x, i){ return "<div class='fp-set'>" + B.tick(done[i] ? "ok" : "") + "<span style='flex:1' data-i18n-skip>" + esc(x) + "</span></div>"; }).join("") + "</div><div style='padding:12px 20px 16px;border-top:1px solid var(--hr);display:flex;gap:8px;flex-wrap:wrap'>" +
            "<button type='button' class='b' data-fp-act='scripts'>" + esc(t("Show the scripts")) + "</button>" + (c.canSettings ? "<button type='button' class='b' data-fp-act='settings'>" + esc(t("Settings")) + "</button>" : "") + (c.canTurnOff ? "<button type='button' class='b' data-fp-act='turnoff'>" + esc(t("Turn off on this server")) + "</button>" : "") + (c.canStartOver ? "<button type='button' class='b bx' data-fp-act='startover'>" + esc(t("Start over")) + "</button>" : "") + (c.startOverHidden ? "<span class='hint'>" + esc(t("Start over on the primary server.")) + "</span>" : "") + "</div></div>";
        var low = "<div class='fp-two' style='display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:16px;margin-top:16px;align-items:start'>" + hist + setup + "</div>";
        return hero + strip + cards + low;
    }

    // ---- set up (board FloatIpSetup) ----
    function setupHtml(c){
        var s = c.shared, nodes = c.nodes, N = now();
        var labels = [t("Check this server"), t("Main server"), t("Address"), t("Run scripts"), t("Test it")];
        var done = [c.checksOk, c.saved, c.saved, c.scriptsDone, c.tested], cur = done.indexOf(false);
        var strip = "<div class='c' style='margin-top:20px'><div class='fp-steps' id='fpSteps'>" + labels.map(function(l, i){
            var cls = done[i] ? "dn" : i == cur ? "cur" : "";
            return "<div><span class='step " + cls + "'>" + (done[i] ? "&#10003;" : i + 1) + "</span><span style='font-weight:" + (i == cur ? 600 : 500) + ";color:" + (i > cur && cur >= 0 ? "var(--mu)" : "var(--ink)") + "'>" + esc(l) + "</span></div>";
        }).join("") + "</div></div>";
        var cards = "";
        if (c.saved && nodes.length) {
            cards = "<div id='fpScripts' style='display:grid;grid-template-columns:repeat(auto-fit,minmax(20rem,1fr));gap:16px;margin-top:16px'>" + nodes.map(function(n){
                var sc = c.scripts[n.index], ok = sc && !sc.error, file = "dunree-floating-ip-" + (String(n.name).replace(/[^A-Za-z0-9_-]/g, "-") || "node") + ".sh";
                var good = n.state == "holding" || n.state == "standby";
                var st = c.split && n.held && n.state != "unknown" ? B.pill("bad", t("Answers too")) : good ? B.pill("ok", t("Script ran")) : n.state == "outdated" ? B.pill("wr", t("Runs older settings")) : n.state == "unknown" ? B.pill("", t("Cannot see it from here"), false) : n.state == "stopped" ? B.pill("bad", t("Keepalived is stopped")) : n.state == "fault" ? B.pill("bad", t("Health check fails")) : B.pill("wr", t("Waiting for the script"));
                var intro = n.main ? tf("Run this once on {0}, as an administrator.", n.name) : tf("Then run this once on {0}. It links to the main server by itself.", n.name);
                var body = !sc ? "<p class='hint' style='margin:14px 0 0'>" + esc(t("Making the script...")) + "</p>" : !ok ? "<p class='m' style='margin:14px 0 0'>" + esc(tf("Dunree cannot make the script for {0} yet. Open the details below.", n.name)) + "</p>" :
                    "<p class='m' style='margin:14px 0 6px'>" + esc(intro) + "</p><div class='code' id='fpCmd" + n.index + "' data-i18n-skip>sudo sh " + esc(file) + "</div><div style='display:flex;gap:8px;margin-top:12px;flex-wrap:wrap'>" +
                    "<button type='button' class='b' data-fp-act='copycmd:" + n.index + "'>" + esc(t("Copy command")) + "</button><a class='b' href='./api/cluster/vip/script?member=" + n.index + "&link=1&download=1' download>" + esc(t("Download script")) + "</a>" +
                    "<button type='button' class='b bs' data-fp-act='copyscript:" + n.index + "' style='border-style:dashed'>" + esc(t("Copy the whole script instead")) + "</button></div>";
                return "<div class='c fp-node' data-i='" + n.index + "' data-state='" + esc(n.state) + "'><div style='padding:18px 20px'><div style='display:flex;align-items:center;gap:12px'>" + B.mono(n.name) + "<div style='flex:1;min-width:0'><b style='font-size:16px;overflow-wrap:anywhere' data-i18n-skip>" + esc(n.name) + "</b><div class='hint'>" + esc(n.main ? t("Main server") : t("Backup server")) + (n.self ? " - " + esc(t("this server")) : "") + "</div></div>" + st + "</div>" + body + "</div></div>";
            }).join("") + "</div>" +
            "<div class='c' style='margin-top:16px'><div style='padding:16px 20px;display:flex;gap:14px;align-items:center;flex-wrap:wrap'><div style='flex:1 1 20rem'><b>" + esc(t("Dunree changes nothing on your servers.")) + "</b><div class='hint'>" + esc(t("It writes the two scripts and then reads the state. This page updates by itself, so you will see each server turn green when its script has run.")) + "</div></div>" +
            (c.canSettings ? "<button type='button' class='b bs' data-fp-act='settings'>" + esc(t("Settings")) + "</button>" : "") + (c.canTurnOff ? "<button type='button' class='b bs' data-fp-act='turnoff'>" + esc(t("Turn off on this server")) + "</button>" : "") +
            (c.canStartOver ? "<button type='button' class='b bs bx' data-fp-act='startover'>" + esc(t("Start over")) + "</button>" : "") + (c.startOverHidden ? "<span class='hint'>" + esc(t("Start over on the primary server.")) + "</span>" : "") +
            (c.forcedSetup || c.canEdit ? "<button type='button' class='b' data-fp-act='" + (c.forcedSetup ? "overview" : "back") + "'>" + esc(t("Back")) + "</button>" : "") +
            "<button type='button' class='b bp' data-fp-act='test'>" + esc(t("Next: test it")) + "</button></div></div>";
        }
        var main = nodes.filter(function(n){ return n.main; })[0] || nodes[0] || {name: ""}, back = nodes.filter(function(n){ return n !== main; })[0] || {name: ""};
        var five = "";
        if (c.saved && nodes.length > 1) five = "<div class='c' style='margin-top:16px'><div style='padding:16px 20px'><div class='h2'>" + esc(t("Step 5: test it, when both scripts have run")) + "</div><div class='fp-3'>" +
            "<div><span class='step'>1</span><div>" + esc(tf("Open a site on {0} in a browser. It works.", s.vip)) + "</div></div>" +
            "<div><span class='step'>2</span><div>" + esc(tf("On {0} run", main.name)) + " <span class='mono'>sudo systemctl stop keepalived</span>. " + esc(t("Reload the site. It still works.")) + "</div></div>" +
            "<div><span class='step'>3</span><div>" + esc(s.preempt ? t("Start keepalived again. The address moves back and this page shows it.") : tf("Start keepalived again. The address stays on {0} until you move it back, and this page shows who holds it.", back.name)) + "</div></div></div></div></div>";
        return (c.badge ? "<div style='display:flex;margin-top:20px' id='fpVerdict'>" + verdict(c) + "</div>" : "") + strip + cards + five;
    }

    function setHead(mode, c){
        var h2 = document.querySelector("#floatingipPage .zx-page-header__title"), sub = document.querySelector("#floatingipPage .zx-page-header__sub"), act = document.getElementById("fpActions");
        if (!h2 || !act) return;
        if (HEAD.title === null) { HEAD.title = h2.textContent; HEAD.sub = sub ? sub.firstChild.textContent : ""; }
        var setup = mode == "setup";
        h2.textContent = setup ? t("Set up Floating IP") : t("Floating IP");
        if (sub && sub.firstChild && sub.firstChild.nodeType == 3) sub.firstChild.textContent = setup ? t("Two scripts, one for each server. Run each once, then test.") + " " : t("One address that always belongs to the server that is working.") + " ";
        var key = mode + "|" + (c && c.canCancel);
        if (act.getAttribute("data-k") == key) return;
        act.setAttribute("data-k", key);
        act.className = "zx-page-header__actions zxb";
        act.innerHTML = mode == "overview" ? "<button type='button' class='b' data-fp-act='scripts'>" + esc(t("Show the scripts")) + "</button><button type='button' class='b bp' data-fp-act='test'>" + esc(t("How to test it")) + "</button>" :
            setup && c.canCancel ? "<button type='button' class='b bx' data-fp-act='cancelsetup'>" + esc(t("Cancel set-up")) + "</button>" : "";
    }

    function lockHtml(l){
        return "<div class='c' id='fpLock' role='note' style='margin-top:20px'><div style='padding:14px 20px;display:flex;gap:14px;align-items:center;flex-wrap:wrap'><i class='info circle icon' aria-hidden='true'></i><div style='flex:1 1 16rem;min-width:0;overflow-wrap:anywhere' data-i18n-skip>" + esc(l.text) + "</div>" +
            (l.url ? "<a class='b' rel='noopener' href='" + esc(l.url) + "' data-i18n-skip>" + esc(l.label) + "</a>" : "") + "</div></div>";
    }

    function render(c){
        lastCtx = c;
        var el = document.getElementById("fpOverview");
        if (!el) return;
        var mode = c.mode;
        setHead(mode, c);
        var html = mode == "overview" ? overviewHtml(c) : mode == "setup" ? setupHtml(c) : "";
        if (html && c.lock) html = lockHtml(c.lock) + html;
        if (mode != "none") load(false);
        if (html !== lastKey) { lastKey = html; el.innerHTML = html; }
        el.setAttribute("aria-busy", "false");
        el.hidden = mode == "none";
    }

    $(document).on("click", "#floatingipPage [data-fp-act]", function(){
        var a = String($(this).attr("data-fp-act")).split(":"), btn = this;
        if (a[0] == "refresh") { load(true); return; }
        if (a[0] == "copycmd") {
            var cmd = document.getElementById("fpCmd" + a[1]);
            if (cmd && host.copy) host.copy(cmd.textContent, function(){ var o = btn.textContent; btn.textContent = t("Copied"); setTimeout(function(){ btn.textContent = o; }, 2500); });
            return;
        }
        if (host.act) host.act(a[0], a[1]);
    });

    window.FloatIpOverview = {init: function(h){ host = h || {}; }, render: render, refresh: function(){ load(true); }};
})();
