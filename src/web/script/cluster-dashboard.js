/*
    cluster-dashboard.js

    The Dashboard section of Cluster / HA (components/cluster.html): one verdict in plain words with at most one fix
    button, the servers, the sync tile, the floating IP tile and the recent events.

    Everything shown is decided on the server (GET /api/cluster/dashboard, mod/cluster/dashboard.go): the page renders
    the answer. It asks every 5 seconds while the Dashboard is on screen and the browser tab is visible, and takes the
    clock of the answer ("now") for every "x ago", so a wrong clock on this computer changes nothing.

    No regular expression literals with quotes in this file: the i18n extractor lexes it (tools/i18n/extract.py).
*/
(function(){
    "use strict";

    var POLL_MS = 5000;
    var EVENTS_PAGE = 25;
    var host = {};                    // callbacks from the page: openSection(name), openFleet(), syncNow(cb)
    var data = null, last = "", timer = null, busy = false, fails = 0, shown = false;
    var allEvents = null, allMore = false, allOpen = false, allShown = EVENTS_PAGE, allBusy = false;

    function t(s){ return typeof window.t === "function" ? window.t(s) : s; }
    function tr(s){ return t(s); }
    function trf(s){ var a = Array.prototype.slice.call(arguments, 1); return typeof window.tf === "function" ? window.tf.apply(null, [s].concat(a)) : s.replace("{0}", a[0]).replace("{1}", a[1]); }
    function esc(s){ return $("<div>").text(s == null ? "" : String(s)).html().split('"').join("&quot;").split("'").join("&#39;"); }
    function escAttr(s){ return esc(s).split("'").join("&#39;").split('"').join("&quot;"); }

    // "3 minutes ago" from two clocks of the SERVER, so this computer's clock does not matter
    function ago(now, at){
        if (!at) return tr("never");
        var d = Math.max(0, now - at);
        if (d < 10) return tr("just now");
        if (d < 90) return trf("{0} seconds ago", d);
        if (d < 5400) return trf("{0} minutes ago", Math.round(d / 60));
        if (d < 172800) return trf("{0} hours ago", Math.round(d / 3600));
        return trf("{0} days ago", Math.round(d / 86400));
    }
    function clock(at){
        try { return new Date(at * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"}); } catch (e) { return ""; }
    }

    // Titles and buttons come from the server in English; the known ones are translated here
    function title(level, goTitle){
        var m = {ok: tr("Everything is working"), attention: tr("Working, but one thing needs you"), problem: tr("Visitors may not be reaching your site"),
            off: tr("Not set up"), unknown: tr("Could not check just now")};
        if (goTitle == "Managed by Fleet") return tr("Managed by Fleet");
        return m[level] || goTitle;
    }
    // two servers, both answering, working as a pair: say so (the board's words) instead of the general "Everything is working"
    function pairTitle(d){
        var v = d.verdict || {}, nodes = d.nodes || [];
        if (v.level != "ok" || nodes.length != 2 || (d.sync && d.sync.mode == "fleet")) return "";
        for (var i = 0; i < 2; i++) { if (nodes[i].health != "healthy" || nodes[i].role == "standalone") return ""; }
        return tr("Both servers are working");
    }
    function btnLabel(s){
        var m = {"Sync now": tr("Sync now"), "Open Floating IP": tr("Open Floating IP"), "Continue setup": tr("Continue setup"), "Update that server": tr("Update that server"),
            "Open followers": tr("Open followers"), "Open Settings": tr("Open Settings"), "Set up a cluster": tr("Set up a cluster"), "Set up a floating IP": tr("Set up a floating IP"), "Open Fleet": tr("Open Fleet"), "Try again": tr("Try again")};
        return m[s] || s;
    }
    function reasonText(s){ return tr(s); }
    var ICON = {ok: "check circle", attention: "exclamation triangle", problem: "times circle", off: "power off", unknown: "question circle"};

    // ---- the page: verdict, four numbers, the two servers, what is copied, recent events, Fleet (board: Cluster.dc.html) ----
    var B = window.ZxBoard;
    var detailsOpen = false;

    // a settings version is the time the main server made it (milliseconds); show it as a date and time
    function verText(v){
        if (!v) return "";
        if (v < 1e11) return String(v);
        try { return new Date(v).toLocaleString([], {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false}); } catch (e) { return String(v); }
    }
    function vipOnNow(){ var v = data && data.vip; return !!(v && v.enabled && v.vip); }
    function shortVersion(v){ return String(v || "").replace(/^v/, "").replace(/^1\.0\.0-/, ""); }

    // main server first; the order is by the role the server reports
    function isMain(n){ return n.vipRole == "main" || n.role == "primary"; }
    function roleWord(n){
        if (n.vipRole == "main" || n.role == "primary") return t("Main server");
        if (n.vipRole == "backup" || n.role == "follower") return t("Backup server");
        if (n.role == "hub") return t("Fleet hub");
        if (n.role == "node") return t("Fleet node");
        return n.role == "member" ? "" : t("Standalone");
    }
    function adminUrl(n){
        if (!n.address || n.self) return "";
        var h = String(n.address); if (h.indexOf("://") >= 0) return h;
        if (h.indexOf(":") >= 0 && h.charAt(0) != "[" && h.split(":").length > 2) h = "[" + h + "]";
        else if (h.indexOf(":") < 0 && location.port) h += ":" + location.port;
        return location.protocol + "//" + h + "/";
    }

    function verdictHtml(d){
        var v = d.verdict || {}, btns = "";
        var kind = {ok: "ok", attention: "wr", problem: "bad"}[v.level] || "";
        var word = {ok: t("Healthy"), attention: t("Needs a look"), problem: t("Problem"), off: t("Not set up"), unknown: t("Unknown")}[v.level] || "";
        if (v.fixAction && v.fixAction != "none") btns += "<button type='button' class='b bp' data-cd-act='" + B.esc(v.fixAction) + "'>" + B.esc(btnLabel(v.fixLabel)) + "</button>";
        if (v.altAction) btns += "<button type='button' class='b' data-cd-act='" + B.esc(v.altAction) + "'>" + B.esc(btnLabel(v.altLabel)) + "</button>";
        var details = (d.details || []).map(function(x){ return "<li>" + B.esc(x) + "</li>"; }).join("");
        var self = (d.nodes || []).filter(function(n){ return n.self; })[0];
        var role = self && roleWord(self);
        return "<div class='c zb-verdict cd-verdict' id='cdVerdict' data-level='" + B.esc(v.level) + "' aria-labelledby='cdVerdictTitle'><div style='flex:1;min-width:0'>" +
            "<div role='status' aria-live='polite' aria-atomic='true' id='cdVerdictLive'><div style='display:flex;gap:8px'>" + B.pill(kind, word) + "</div>" +
            "<h3 class='cd-verdict__title' id='cdVerdictTitle'>" + B.esc(pairTitle(d) || title(v.level, v.title)) + "</h3>" +
            "<p class='m cd-verdict__reason' style='margin:6px 0 0;max-width:640px'>" + B.esc(reasonText(v.reason)) + "</p></div>" +
            (btns ? "<div class='cd-verdict__btns' style='display:flex;gap:8px;flex-wrap:wrap;margin-top:12px'>" + btns + "</div>" : "") +
            (details ? "<details id='cdDetails' style='margin-top:12px'" + (detailsOpen ? " open" : "") + "><summary class='hint' style='cursor:pointer'>" + B.esc(t("Show details")) + "</summary><ul class='cd-facts hint' data-i18n-skip style='margin-top:6px;list-style:disc;padding-left:18px'>" + details + "</ul></details>" : "") +
            "</div>" + (role ? "<div style='text-align:right'><div class='hint'>" + B.esc(t("This server is the")) + "</div><div style='font-weight:700;font-size:18px'>" + B.esc(role) + "</div></div>" : "") + "</div>";
    }

    // ---- the four numbers ----
    function cell(label, num, hint, id, act){
        var inner = "<div class='lb'>" + B.esc(label) + "</div><div class='num'" + (id == "cdVip" ? " data-i18n-skip" : "") + ">" + B.esc(num) + "</div><div class='hint'>" + B.esc(hint) + "</div>";
        return "<div" + (id ? " id='" + id + "'" : "") + (act ? " data-cd-act='" + act + "' role='button' tabindex='0' style='cursor:pointer'" : "") + ">" + inner + "</div>";
    }
    function stripHtml(d){
        var nodes = d.nodes || [], s = d.sync || {}, v = d.vip || {}, now = d.now;
        if (!nodes.length || s.mode == "fleet") return "";
        var up = nodes.filter(function(n){ return n.health == "healthy"; }).length, down = nodes.filter(function(n){ return n.health == "down"; }).length;
        var c1 = cell(t("Servers"), trf("{0} of {1}", up, nodes.length), down ? trf("{0} not answering", down) : up == nodes.length ? (nodes.length == 2 ? t("both answering") : t("all answering")) : t("checking"));
        var last = 0, every = s.interval || 0;
        if (s.mode == "follower") last = s.lastAt;
        else if (s.mode == "primary") nodes.forEach(function(n){ if (n.lastSync && (!last || n.lastSync < last)) last = n.lastSync; });
        var c2 = "<div id='cdSync' data-tone='" + (s.lastResult == "error" ? "warn" : "") + "'><div class='lb'>" + B.esc(t("Last copy")) + "</div><div class='num'>" + B.esc(last ? short(now - last) : "-") + "</div><div class='hint'>" +
            B.esc(every && (s.mode == "primary" || s.mode == "follower" && s.lastAt) ? trf("every {0} seconds", every) : t("not copied yet")) + "</div></div>";
        var c3 = vipCell(v);
        var skew = nodes.some(function(n){ return n.versionSkew; }), versions = nodes.filter(function(n){ return n.version; });
        var c4 = cell(t("Version"), shortVersion(d.version), skew ? t("differs between servers") : versions.length > 1 ? t("same on both servers") : t("this server"));
        return "<div class='c zb-strip' style='margin-top:16px'>" + c1 + c2 + c3 + c4 + "</div>";
    }
    // the floating IP number: what it is, and in one sentence what is true about it in every state of the flow
    function vipCell(v){
        var num = v.vip ? v.vip : (v.state == "off" ? t("Off") : t("Not set up")), hint = t("one address for both servers"), tone = "";
        if (v.state == "elsewhere") {
            //no saved settings here, but the installer's marker, keepalived and the link still say a lot
            var lvl = v.fallbackLevel;
            num = v.vip || (lvl == "ok" ? t("Running on this server") : lvl == "attention" ? t("Needs a look") : t("Could not read it just now"));
            hint = lvl ? t(v.fallback || "") : t("Dunree could not read this server's floating IP just now. Try again.");
            if (lvl == "attention") { tone = "warn"; hint = t("Needs a look") + ". " + hint; }
        } else if (v.state == "off") {
            hint = t("Dunree is not watching. The floating IP keeps working on the servers.");
        } else if (v.state == "first_server_pending" || v.state == "other_done_this_pending" || v.state == "this_done_other_pending") {
            tone = "warn";
            hint = v.pending ? trf("{0} still needs to be turned on", v.pending) : t("A server still needs to be turned on");
        } else if (v.vip) {
            if (v.holders > 1) { tone = "danger"; hint = t("more than one server holds it"); }
            else if (v.holder) hint = trf("held by {0}", v.holder);
            else if (v.unseen > 0) hint = t("The other server did not answer.");
            else { tone = "danger"; hint = t("nobody holds it"); }
        }
        var long = num.length > 16 ? " style='font-size:20px'" : "";
        return "<div id='cdVip' data-state='" + B.esc(v.state) + "' data-tone='" + tone + "' data-cd-act='open_vip' role='button' tabindex='0' style='cursor:pointer'><div class='lb'>" + B.esc(t("Floating IP")) + "</div><div class='num' data-i18n-skip" + long + ">" + B.esc(num) + "</div><div class='hint'>" + B.esc(hint) + "</div></div>";
    }
    function short(sec){ sec = Math.max(0, Math.round(sec)); return sec < 90 ? trf("{0} s", sec) : sec < 5400 ? trf("{0} min", Math.round(sec / 60)) : sec < 172800 ? trf("{0} h", Math.round(sec / 3600)) : trf("{0} d", Math.round(sec / 86400)); }

    // ---- the servers ----
    function serverCard(d, n){
        var rows = [], w = roleWord(n), pills = "";
        var healthy = n.health == "healthy";
        var hp = healthy ? B.pill("ok", t("Working")) : n.health == "down" ? B.pill("bad", t("Not answering")) : B.pill("", t("Unknown"));
        if (w) pills += "<span class='pill bl'>" + B.esc(w) + "</span>";
        if (n.holds) pills += B.pill("ok", trf("Holds {0}", (d.vip && d.vip.vip) || t("the floating IP")));
        else if (d.vip && d.vip.vip && n.vipRole) pills += B.pill("", t("Standing by"), false);
        if (n.versionSkew) pills += B.pill("wr", t("Other version"));
        var ver = n.appliedVersion ? (n.upToDate === false ? trf("{0}, behind", verText(n.appliedVersion)) : n.upToDate ? (n.self ? trf("{0}, current", verText(n.appliedVersion)) : trf("{0}, up to date", verText(n.appliedVersion))) : verText(n.appliedVersion)) : "";
        if (ver) rows.push([t("Settings version"), ver]);
        if (n.self) rows.push([t("Last seen"), t("now")]);
        else if (n.role == "follower" && n.lastSync) rows.push([t("Last copy"), B.when(d.now, n.lastSync)]);
        else rows.push([t("Last seen"), n.lastSeen ? B.when(d.now, n.lastSeen) : t("not seen yet")]);   //never call the last sign of life a copy
        if (n.version) rows.push([t("Dunree"), n.version.replace(/^v/, "")]);
        // phones: the rows above fold into one sentence
        var line = !n.appliedVersion ? "" : n.self ? (n.upToDate === false ? trf("Settings version {0}, behind. This server.", verText(n.appliedVersion)) : trf("Settings version {0}, current. This server.", verText(n.appliedVersion))) :
            n.lastSync ? trf("Version {0}, copied {1}.", verText(n.appliedVersion), B.when(d.now, n.lastSync).toLowerCase()) : trf("Settings version {0}", verText(n.appliedVersion));
        var url = adminUrl(n);
        var act = n.self ? "<button type='button' class='b' data-cd-act='open_home'>" + B.esc(t("Open this server")) + "</button>" :
            url ? "<a class='b' href='" + B.esc(url) + "' target='_blank' rel='noopener'>" + B.esc(t("Open admin page")) + "</a>" : "";
        return "<div class='c cd-server' data-health='" + B.esc(n.health) + "'" + (n.self ? " data-self='1'" : "") + "><div style='padding:18px 20px 10px'><div style='display:flex;align-items:center;gap:12px'>" + B.mono(n.name) +
            "<div style='flex:1;min-width:0'><div style='display:flex;gap:8px;align-items:center;flex-wrap:wrap'><b class='cd-server__name' style='font-size:16px;overflow-wrap:anywhere'>" + B.esc(n.name || t("Unnamed server")) + "</b>" + (n.self ? "<span class='chip a'>" + B.esc(t("This server")) + "</span>" : "") + "</div>" +
            (n.address ? "<div class='hint mono' data-i18n-skip style='font-size:12px'>" + B.esc(n.address) + "</div>" : "") + "</div>" + hp + "</div>" +
            (pills ? "<div style='display:flex;gap:6px;margin-top:12px;flex-wrap:wrap'>" + pills + "</div>" : "") + "</div>" +
            (line ? "<p class='hint cd-phone' data-i18n-skip>" + B.esc(line) + "</p>" : "") +
            "<div class='cd-rows' style='padding:0 20px'>" + rows.map(function(r){ return "<div class='zb-kv'><span class='m'>" + B.esc(r[0]) + "</span><span class='n' data-i18n-skip>" + B.esc(r[1]) + "</span></div>"; }).join("") + "</div>" +
            (act ? "<div style='padding:12px 20px 16px'>" + act + "</div>" : "<div style='height:16px'></div>") + "</div>";
    }
    function serversHtml(d){
        var s = d.sync || {};
        if (s.mode == "fleet") return "";
        var nodes = (d.nodes || []).slice().sort(function(a, b){ return (isMain(b) ? 1 : 0) - (isMain(a) ? 1 : 0) || (b.self ? 1 : 0) - (a.self ? 1 : 0); });
        if (!nodes.length) return "";
        var pairWith = nodes.length == 2 && (nodes[0].role != "standalone");
        if (pairWith) {
            var arrow = "<div class='zb-arrow'><svg viewBox='0 0 48 16' width='48' height='16' aria-hidden='true'><path d='M2 8H44M38 2l6 6-6 6' stroke='var(--bl)' stroke-width='2' fill='none' stroke-linecap='round' stroke-linejoin='round'/></svg><span class='hint' style='text-align:center;font-size:12px'>" + t("copies") + "<br>" + t("settings") + "</span></div>";
            return "<div class='zb-pair' id='cdServers'>" + serverCard(d, nodes[0]) + arrow + serverCard(d, nodes[1]) + "</div>";
        }
        return "<div id='cdServers' style='display:grid;grid-template-columns:repeat(auto-fit,minmax(18rem,1fr));gap:16px;margin-top:16px'>" + nodes.map(function(n){ return serverCard(d, n); }).join("") + "</div>";
    }

    // ---- what is copied ----
    // The group names and the reasons come from the server in English; the known ones are translated here.
    var GROUP = {proxy: "Sites", redirect: "Redirections", access: "Access rules", streamproxy: "Stream proxies", rules: "Path rules and security rules",
        trusted: "Trusted proxies", acme: "Certificate renewal settings", certs: "Certificates", settings: "Settings and sign-in users", ha: "Floating IP settings"};
    function itemPill(it){
        var m = {synced: ["ok", t("In sync")], different: ["bl", t("Changed here")], notsent: ["", t("Not shared")], waiting: ["", t("Waiting")]}[it.state] || ["", it.state];
        return B.pill(m[0], m[1], m[0] == "ok");
    }
    function itemDetail(it){
        if (it.state == "different") return it.differ == 1 ? t("1 item differs from the main server.") : trf("{0} items differ from the main server.", it.differ);
        return it.state == "synced" ? "" : t(it.reason || "");
    }
    function sharedHtml(d){
        var l = d.link || (d.sync && d.sync.mode == "primary" && d.sync.items && d.sync.items.length ? {items: d.sync.items, differ: 0} : null);
        if (!l) return "";
        var rows = (l.items || []).map(function(it){
            var detail = itemDetail(it);
            return "<div class='tr cd-item' style='grid-template-columns:minmax(0,1fr) 70px 120px;padding:10px 20px' data-state='" + B.esc(it.state) + "' data-group='" + B.esc(it.id) + "'><div style='min-width:0'><b class='cd-item__name'>" + B.esc(t(GROUP[it.id] || it.label)) + "</b>" +
                (detail ? "<div class='hint cd-item__why'>" + B.esc(detail) + "</div>" : "") + "</div><span class='n m'>" + (it.count ? it.count : "-") + "</span><span>" + itemPill(it) + "</span></div>";
        }).join("");
        var note = l.differ ? "<div class='hint cd-tile__sub' style='padding:12px 20px;border-top:1px solid var(--hr)'>" + B.esc(t("This will be put back to match the main server at the next copy. You don't need to do anything. To keep a change, make it on the main server.")) + "</div>" : "";
        return "<div class='c cd-shared' id='cdShared' style='overflow:hidden'><div style='padding:16px 20px 12px'><div class='h2'>" + B.esc(t("What is copied to the backup")) + "</div><div class='hint'>" +
            B.esc(t("Change things on the main server only. The backup follows.")) + "</div></div><div class='tr th' style='grid-template-columns:minmax(0,1fr) 70px 120px'><span>" + B.esc(t("Item")) + "</span><span>" + B.esc(t("Count")) + "</span><span>" + B.esc(t("State")) + "</span></div>" +
            rows + note + "<div class='hint' style='padding:12px 20px;border-top:1px solid var(--hr)'>" + B.esc(t("Each server keeps its own listening ports and network cards.")) + "</div></div>";
    }
    // the main server's view: what each backup has copied (there is no list of groups on this side)
    function followersHtml(d){
        var s = d.sync || {};
        if (s.mode != "primary") return "";
        var fol = (d.nodes || []).filter(function(n){ return n.role == "follower"; });
        var rows = fol.map(function(n){
            var st = n.syncFailed ? B.pill("bad", t("Copy failed")) : n.upToDate === false ? B.pill("wr", t("Behind")) : n.upToDate ? B.pill("ok", t("In sync")) : B.pill("", t("Waiting"), false);
            return "<div class='tr cd-item' style='grid-template-columns:minmax(0,1fr) 110px 130px;padding:10px 20px'><div style='min-width:0;overflow-wrap:anywhere'><b>" + B.esc(n.name) + "</b></div><span class='n m'>" + B.esc(n.appliedVersion ? trf("version {0}", verText(n.appliedVersion)) : "-") + "</span><span>" + st + "</span></div>";
        }).join("");
        return "<div class='c cd-shared' id='cdFollowers' style='overflow:hidden'><div style='padding:16px 20px 12px'><div class='h2'>" + B.esc(t("What is copied to the backup")) + "</div><div class='hint'>" + B.esc(t("Change things on the main server only. The backup follows.")) + "</div></div>" +
            (rows ? "<div class='tr th' style='grid-template-columns:minmax(0,1fr) 110px 130px'><span>" + B.esc(t("Server")) + "</span><span>" + B.esc(t("Settings")) + "</span><span>" + B.esc(t("State")) + "</span></div>" + rows :
                "<div class='hint' style='padding:12px 20px;border-top:1px solid var(--hr)'>" + B.esc(t("No follower has checked in yet. Followers check in on their own once they are linked to this server.")) + "</div>") +
            "<div class='hint' style='padding:12px 20px;border-top:1px solid var(--hr)'>" + B.esc(t("Each server keeps its own listening ports and network cards.")) + "</div></div>";
    }
    function fleetStateHtml(d){
        var s = d.sync || {}, f = d.fleet || {};
        if (s.mode != "fleet") return "";
        return "<div class='c' id='cdSync' style='margin-top:16px'><div style='padding:16px 20px;display:flex;gap:16px;align-items:center;flex-wrap:wrap'><div style='flex:1 1 18rem'><b>" + B.esc(t("Managed by Fleet hub")) + (s.managedBy ? " <span data-i18n-skip>" + B.esc(s.managedBy) + "</span>" : "") + "</b>" +
            (f.lastOk ? "<div class='hint'>" + B.esc(trf("Last contact {0}", ago(d.now, f.lastOk))) + "</div>" : "") + (f.rejected ? "<div class='hint'>" + B.esc(t("The hub did not accept this node at the last contact.")) + "</div>" : "") + "</div>" +
            "<button type='button' class='b' data-cd-act='open_fleet'>" + B.esc(t("Open Fleet")) + "</button></div></div>";
    }

    // ---- events ----
    function eventsHtml(d){
        var list = allOpen && allEvents ? allEvents.slice(0, allShown) : (d.events || []);
        var rows = list.map(function(e){
            var dot = e.sev == "error" ? "bd" : e.sev == "warn" ? "wn" : "ok";
            return "<div class='zb-ev cd-event' data-sev='" + B.esc(e.sev) + "'><span class='d " + dot + " cd-event__dot' aria-hidden='true'></span><div class='cd-event__text'>" + B.esc(t(e.text)) + (e.count > 1 ? " <span class='pill'>x" + e.count + "</span>" : "") +
                "<span class='zx-sr-only'> (" + B.esc(e.sev == "error" ? t("problem") : e.sev == "warn" ? t("warning") : t("information")) + ")</span></div><span class='hint n'>" + B.esc(B.when(d.now, e.at)) + "</span></div>";
        }).join("");
        var body = rows || "<p class='cd-events-empty hint' style='padding:12px 20px;border-top:1px solid var(--hr)'>" + B.esc(t("No events yet. Failovers and sync results show up here from now on.")) + "</p>";
        var head = !allOpen && d.moreEvents ? "<button type='button' class='b bs' data-cd-act='events_all'>" + B.esc(t("All events")) + "</button>" : "";
        var more = "";
        if (allOpen && allEvents && (allShown < allEvents.length || allMore)) more += "<button type='button' class='b bs' data-cd-act='events_more'>" + B.esc(t("Show more")) + "</button>";
        if (allOpen) more += "<button type='button' class='b bs' data-cd-act='events_less'>" + B.esc(t("Show fewer")) + "</button>";
        return "<div class='c' id='cdEvents' style='overflow:hidden'><div style='padding:16px 20px 12px;display:flex;align-items:center'><div class='h2' style='flex:1'>" + B.esc(t("Recent events")) + "</div>" + head + "</div>" + body + (more ? "<div class='zb-more cd-more'>" + more + "</div>" : "") + "</div>";
    }

    // ---- Fleet (a quiet card) ----
    function fleetCardHtml(d){
        var s = d.sync || {}, role = d.role;
        if (s.mode == "fleet") return "";
        var inPair = s.mode == "primary" || s.mode == "follower";
        return "<div class='c dash' id='cdFleet' style='margin-top:16px'><div class='zb-fleet'><div><b>" + B.esc(t("Need more than two servers?")) + "</b><div class='hint'>" + B.esc(t("Fleet lets one hub manage many servers. A server can be in a pair or in a fleet, not both.")) + "</div></div>" +
            "<button type='button' class='b' data-cd-act='open_fleet'>" + B.esc(t("Open Fleet")) + "</button>" +
            "<button type='button' class='b' data-cd-act='join_hub'>" + B.esc(t("Join a hub")) + "</button>" + "</div></div>";
    }

    function staleHtml(){
        return "<div class='c' role='alert' id='cdStale' style='padding:14px 20px;margin-bottom:16px;border-color:var(--wl);background:var(--wb);color:var(--wt)'><b>" + B.esc(t("This page lost contact with Dunree on this server.")) + "</b> " + B.esc(t("What you see may be old. Reload the page. If it stays like this, Dunree is not running on this server.")) + "</div>";
    }

    function render(){
        var d = data, el = document.getElementById("clDash");
        if (!el || !d) return;
        var openNow = el.querySelector("#cdDetails");
        if (openNow) detailsOpen = !!openNow.open;   //what the owner sees right now wins: a poll must not fold it
        var s = d.sync || {}, two = ((s.mode == "follower" || s.mode == "primary") ? "<div class='zb-two' style='grid-template-columns:minmax(0,1fr) minmax(0,1.15fr)'>" + (sharedHtml(d) || followersHtml(d)) + eventsHtml(d) + "</div>" : "<div style='margin-top:16px'>" + eventsHtml(d) + "</div>");
        var html = (fails >= 2 ? staleHtml() : "") + verdictHtml(d) + stripHtml(d) + fleetStateHtml(d) + serversHtml(d) + two + fleetCardHtml(d);
        // the header button: Sync now only where it does something (a follower)
        var hb = document.getElementById("clHeadSync");
        if (hb) { hb.hidden = !(s.mode == "follower" || s.mode == "primary"); hb.setAttribute("data-mode", s.mode || ""); }
        if (html === last) return;
        last = html;
        var focus = document.activeElement && document.activeElement.closest && document.activeElement.closest("#clDash") ? (document.activeElement.getAttribute("data-cd-act") || "") : "";
        el.innerHTML = html;
        el.setAttribute("aria-busy", "false");
        if (focus) { var again = el.querySelector("[data-cd-act='" + focus + "']"); if (again) again.focus(); }
    }

    function load(){
        if (busy || !shown) return;
        busy = true;
        $.ajax({url: "./api/cluster/dashboard", method: "GET", cache: false, global: false,
            success: function(d){ if (d && !d.error) { data = d; fails = 0; render(); if (host.onData) host.onData(d); } },
            error: function(){ fails++; if (fails >= 2) render(); },
            complete: function(){ busy = false; }});
    }

    // Pages by sequence number (many events can share one second). Asks again while the server says there are more.
    function loadAllEvents(done, append){
        if (allBusy) return;
        allBusy = true;
        var q = {limit: 100};
        if (append && allEvents && allEvents.length && allEvents[allEvents.length - 1].seq) q.beforeSeq = allEvents[allEvents.length - 1].seq;
        $.ajax({url: "./api/cluster/events", method: "GET", data: q, cache: false, global: false,
            success: function(d){ if (d && d.events) { allEvents = append && allEvents ? allEvents.concat(d.events) : d.events; allMore = !!d.more; } },
            complete: function(){ allBusy = false; last = ""; render(); if (done) done(); }});
    }

    function act(a){
        switch (a) {
        case "sync_now":
            var btn = document.getElementById("clHeadSync");
            if (btn && btn.getAttribute("data-mode") == "primary") {   // the backup pulls from this server on its own every few seconds: refresh what is shown
                if (window.msgbox) { msgbox(t("The backup server copies the latest settings every few seconds. The numbers below are refreshed."), true); }
                last = ""; load(); break;
            }
            if (btn) { btn.disabled = true; btn.textContent = t("Syncing..."); }
            if (host.syncNow) host.syncNow(function(){ var b = document.getElementById("clHeadSync"); if (b) { b.disabled = false; b.textContent = t("Sync now"); } last = ""; load(); });
            break;
        case "retry": last = ""; load(); break;
        case "open_vip":
            //a floating IP that is not set up opens on its form, not on a page with one more "Set up" button
            window.__vipStart = !!(data && data.vip && data.vip.state == "not_set_up");
            if (typeof openTabById == "function") openTabById("floatingip");
            break;
        case "open_home": if (typeof openTabById == "function") openTabById("status"); break;
        case "join_hub": if (host.openFleet) host.openFleet(true); break;
        case "open_settings": if (host.openSection) host.openSection("settings"); break;
        case "open_fleet": if (host.openFleet) host.openFleet(); break;
        case "events_all": allOpen = true; allShown = EVENTS_PAGE; loadAllEvents(); break;
        case "events_more":
            allShown += EVENTS_PAGE;
            if (allShown > allEvents.length && allMore) { loadAllEvents(null, true); break; }
            last = ""; render(); break;
        case "events_less": allOpen = false; allShown = EVENTS_PAGE; last = ""; render(); break;
        }
    }

    $(document).on("click", "#clDash [data-cd-act], #clHeadSync", function(){ act($(this).attr("data-cd-act")); });
    $(document).on("keydown", "#clDash [role=button][data-cd-act]", function(e){ if (e.key == "Enter" || e.key == " ") { e.preventDefault(); act($(this).attr("data-cd-act")); } });
    //"toggle" does not bubble, so it is caught in the capture phase
    document.addEventListener("toggle", function(e){ if (e.target && e.target.id == "cdDetails") detailsOpen = !!e.target.open; }, true);

    function start(){
        if (timer) return;
        timer = setInterval(function(){
            if (!document.getElementById("clDash")) { clearInterval(timer); timer = null; return; }
            if (shown && !document.hidden && $("#cluster").is(":visible")) load();
        }, POLL_MS);
    }

    window.ClusterDash = {
        init: function(h){ host = h || {}; start(); },
        show: function(){ shown = true; load(); },
        hide: function(){ shown = false; },
        refresh: function(){ last = ""; load(); },
        data: function(){ return data; },
        vipOn: vipOnNow,
        // for the UI smoke: age the "no contact" counter and reset the events view
        setFails: function(n){ fails = n; last = ""; render(); }
    };
})();
