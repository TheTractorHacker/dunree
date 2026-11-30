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

    function tr(s){ return typeof window.t === "function" ? window.t(s) : s; }
    function trf(s){ var a = Array.prototype.slice.call(arguments, 1); return typeof window.tf === "function" ? window.tf.apply(null, [s].concat(a)) : s.replace("{0}", a[0]).replace("{1}", a[1]); }
    function esc(s){ return $("<div>").text(s == null ? "" : String(s)).html(); }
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
    function btnLabel(s){
        var m = {"Sync now": tr("Sync now"), "Open Floating IP": tr("Open Floating IP"), "Continue setup": tr("Continue setup"), "Update that server": tr("Update that server"),
            "Open followers": tr("Open followers"), "Open Settings": tr("Open Settings"), "Set up a cluster": tr("Set up a cluster"), "Set up a floating IP": tr("Set up a floating IP"), "Open Fleet": tr("Open Fleet"), "Try again": tr("Try again")};
        return m[s] || s;
    }
    function reasonText(s){ return tr(s); }
    var ICON = {ok: "check circle", attention: "exclamation triangle", problem: "times circle", off: "power off", unknown: "question circle"};

    // ---- verdict ----
    function verdictHtml(d){
        var v = d.verdict || {}, btns = "";
        if (v.fixAction && v.fixAction != "none") btns += "<button type='button' class='zx-btn zx-btn--primary' data-cd-act='" + escAttr(v.fixAction) + "'>" + esc(btnLabel(v.fixLabel)) + "</button>";
        if (v.altAction) btns += "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='" + escAttr(v.altAction) + "'>" + esc(btnLabel(v.altLabel)) + "</button>";
        var details = (d.details || []).map(function(x){ return "<li>" + esc(x) + "</li>"; }).join("");
        return "<section class='cd-verdict' id='cdVerdict' data-level='" + escAttr(v.level) + "' aria-labelledby='cdVerdictTitle'>" +
            "<span class='cd-verdict__icon' aria-hidden='true'><i class='" + (ICON[v.level] || "question circle") + " icon'></i></span>" +
            "<div><div role='status' aria-live='polite' aria-atomic='true' id='cdVerdictLive'><h3 class='cd-verdict__title' id='cdVerdictTitle'>" + esc(title(v.level, v.title)) + "</h3>" +
            "<p class='cd-verdict__reason'>" + esc(reasonText(v.reason)) + "</p></div>" +
            (btns ? "<div class='cd-verdict__btns'>" + btns + "</div>" : "") +
            (details ? "<details class='zx-disclosure' id='cdDetails'" + (detailsOpen ? " open" : "") + "><summary>" + esc(tr("Show details")) + "</summary><div class='zx-disclosure__body'><ul class='cd-facts' data-i18n-skip>" + details + "</ul></div></details>" : "") +
            "</div></section>";
    }
    var detailsOpen = false;

    // ---- servers ----
    function roleChip(n){
        var w = n.vipRole == "main" ? tr("Main server") : n.vipRole == "backup" ? tr("Backup server")
            : n.role == "primary" ? tr("Primary") : n.role == "follower" ? tr("Follower") : n.role == "hub" ? tr("Fleet hub") : n.role == "node" ? tr("Fleet node") : n.role == "member" ? "" : tr("Standalone");
        return w ? "<span class='zx-badge" + (n.role == "primary" || n.vipRole == "main" ? " zx-badge--info" : "") + "'>" + esc(w) + "</span>" : "";
    }
    function healthChip(n){
        var kind = n.health == "healthy" ? "ok" : n.health == "down" ? "danger" : "", word = n.health == "healthy" ? tr("Healthy") : n.health == "down" ? tr("Not answering") : tr("Unknown");
        return "<span class='zx-badge zx-badge--dot" + (kind ? " zx-badge--" + kind : "") + "'>" + esc(word) + "</span>";
    }
    function serversHtml(d){
        var fleet = d.sync && d.sync.mode == "fleet";
        if (fleet) return "";
        var items = (d.nodes || []).map(function(n){
            var seen = n.self ? tr("this server") : n.lastSeen ? trf("last seen {0}", ago(d.now, n.lastSeen)) : tr("not seen yet");
            var meta = [seen];
            if (n.version) meta.push(trf("version {0}", n.version));
            return "<li class='cd-server' data-health='" + escAttr(n.health) + "'" + (n.self ? " data-self='1'" : "") + "><h4 class='cd-server__name'>" + esc(n.name || tr("Unnamed server")) + (n.self ? " <span class='zx-badge zx-badge--info'>" + esc(tr("This server")) + "</span>" : "") + "</h4>" +
                (n.address ? "<span class='cd-server__addr' data-i18n-skip>" + esc(n.address) + "</span>" : "") +
                "<div class='cd-server__chips'>" + roleChip(n) + healthChip(n) + (n.holds ? "<span class='zx-badge zx-badge--ok'>" + esc(tr("Holds the floating IP")) + "</span>" : "") +
                (n.versionSkew ? "<span class='zx-badge zx-badge--warn'>" + esc(tr("Other version")) + "</span>" : "") + "</div>" +
                "<p class='cd-server__meta'>" + esc(meta.join(" - ")) + "</p></li>";
        }).join("");
        return "<section aria-labelledby='cdServersH'><h4 class='cd-sec' id='cdServersH'>" + esc(tr("Servers")) + "</h4><ul class='cd-servers'>" + items + "</ul></section>";
    }

    // ---- sync tile ----
    function syncHtml(d){
        var s = d.sync || {}, now = d.now, body = "", tone = "", btns = "";
        if (s.mode == "fleet") {
            var f = d.fleet || {};
            body = "<p class='cd-tile__main'>" + esc(tr("Managed by Fleet hub")) + (s.managedBy ? " <span data-i18n-skip>" + esc(s.managedBy) + "</span>" : "") + "</p>" +
                (f.lastOk ? "<p class='cd-tile__sub'>" + esc(trf("Last contact {0}", ago(now, f.lastOk))) + "</p>" : "");
            if (f.rejected) { tone = "warn"; body += "<p class='cd-tile__sub'>" + esc(tr("The hub did not accept this node at the last contact.")) + "</p>"; }
            btns = "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='open_fleet'>" + esc(tr("Open Fleet")) + "</button>";
        } else if (s.mode == "follower") {
            if (s.lastResult == "error") {
                tone = "warn";
                body = "<p class='cd-tile__main'>" + esc(trf("Failed: {0}", s.failText || tr("something went wrong"))) + "</p>" + (s.fix ? "<p class='cd-tile__sub'>" + esc(s.fix) + "</p>" : "");
            } else if (s.lastResult == "applied") body = "<p class='cd-tile__main'>" + esc(trf("Updated {0}", ago(now, s.lastAt))) + "</p>";
            else if (s.lastResult == "unchanged") body = "<p class='cd-tile__main'>" + esc(trf("Up to date, checked {0}", ago(now, s.lastAt))) + "</p>";
            else body = "<p class='cd-tile__main'>" + esc(tr("Not synced yet")) + "</p>";
            if (s.appliedVersion) body += "<p class='cd-tile__sub' data-i18n-skip></p>";
            body += "<p class='cd-tile__sub'>" + esc(trf("This server asks the main server every {0} seconds.", s.interval)) + "</p>";
            btns = "<button type='button' class='zx-btn zx-btn--secondary' id='cdSyncBtn' data-cd-act='sync_now'>" + esc(tr("Sync now")) + "</button>";
        } else if (s.mode == "primary") {
            var total = s.followersTotal || 0;
            if (!total) body = "<p class='cd-tile__main'>" + esc(tr("No follower has checked in yet")) + "</p><p class='cd-tile__sub'>" + esc(tr("Followers check in on their own once they are linked to this server.")) + "</p>";
            else {
                tone = s.followersUpToDate == total ? "" : "warn";
                body = "<p class='cd-tile__main'>" + esc(trf("{0} of {1} followers up to date", s.followersUpToDate, total)) + "</p>" +
                    "<p class='cd-tile__sub'>" + esc(trf("Followers pull every {0} seconds.", s.interval)) + "</p>";
            }
            btns = "<button type='button' class='zx-btn zx-btn--secondary' disabled aria-describedby='cdSyncHint'>" + esc(tr("Sync now")) + "</button><span class='cd-tile__sub' id='cdSyncHint'>" + esc(tr("Followers pull from this server by themselves. Press Sync now on a follower to pull right away.")) + "</span>";
        } else return "";
        return "<section class='cd-tile' id='cdSync' data-tone='" + tone + "' aria-labelledby='cdSyncH'><h4 class='cd-tile__head' id='cdSyncH'>" + esc(tr("Sync")) + "</h4>" + body + "<div class='cd-tile__btns'>" + btns + "</div></section>";
    }

    // ---- follower: what is shared with the main server ----
    // The group names and the reasons come from the server in English; the known ones are translated here.
    var GROUP = {proxy: "Proxy rules", redirect: "Redirects", access: "Access rules", streamproxy: "Stream proxies", rules: "Path rules and security rules",
        trusted: "Trusted proxies", acme: "Certificate renewal settings", certs: "Certificates", settings: "Settings and sign-in users", ha: "Floating IP settings"};
    function itemBadge(it){
        var m = {synced: ["ok", tr("Synced")], different: ["info", tr("Changed here")], notsent: ["", tr("Not shared")], waiting: ["", tr("Waiting")]}[it.state] || ["", it.state];
        return "<span class='zx-badge zx-badge--dot" + (m[0] ? " zx-badge--" + m[0] : "") + "'>" + esc(m[1]) + "</span>";
    }
    function itemDetail(it){
        if (it.state == "different") return it.differ == 1 ? tr("1 item differs from the main server.") : trf("{0} items differ from the main server.", it.differ);
        if (it.state == "synced" && it.count > 0) return it.count == 1 ? tr("1 item, the same as on the main server.") : trf("{0} items, the same as on the main server.", it.count);
        return tr(it.reason || "");
    }
    function sharedHtml(d){
        var l = d.link;
        if (!l) return "";
        var items = l.items || [], same = items.filter(function(i){ return i.state == "synced"; }).length;
        var shared = items.filter(function(i){ return i.state == "synced" || i.state == "different"; }).length;
        var head = l.lastSync ? trf("Copied from {0}. Last copy {1}.", l.primary || tr("the main server"), ago(d.now, l.lastSync)) : trf("Copied from {0}. The first copy is on its way.", l.primary || tr("the main server"));
        var tone = ""; //a change made here is put back by itself: nothing for the owner to do, so no warning colour
        var notShared = items.filter(function(i){ return i.state == "notsent"; }).length;
        var rows = items.map(function(it){
            var detail = itemDetail(it);
            return "<li class='cd-item' data-state='" + escAttr(it.state) + "' data-group='" + escAttr(it.id) + "'><span class='cd-item__name'>" + esc(tr(GROUP[it.id] || it.label)) + "</span>" + itemBadge(it) +
                (detail ? "<span class='cd-item__why'>" + esc(detail) + "</span>" : "") + "</li>";
        }).join("");
        var note = l.differ ? "<p class='cd-tile__sub'>" + esc(tr("This will be put back to match the main server at the next copy. You don't need to do anything. To keep a change, make it on the main server.")) + "</p>" : "";
        return "<section class='cd-tile cd-shared' id='cdShared' data-tone='" + tone + "' aria-labelledby='cdSharedH'><h4 class='cd-tile__head' id='cdSharedH'>" + esc(tr("Shared with the main server")) + "</h4>" +
            "<p class='cd-tile__main'>" + esc(tr("Nothing to set up on this server")) + "</p><p class='cd-tile__sub'>" + esc(head) + "</p>" +
            (shared ? "<p class='cd-tile__sub'>" + esc(trf("{0} of {1} shared items are the same as on the main server.", same, shared) + (notShared ? " " + trf("{0} more are not shared.", notShared) : "")) + "</p>" : "") +
            "<ul class='cd-items'>" + rows + "</ul>" + note + "</section>";
    }

    // ---- floating IP tile ----
    function vipHtml(d){
        var v = d.vip || {}, tone = "", main = "", sub = "", btn = "";
        var open = function(label){ return "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='open_vip'>" + esc(label) + "</button>"; };
        switch (v.state) {
        case "not_set_up": case "drafting":
            main = tr("No floating IP yet"); sub = tr("One extra address that moves to the server that is healthy."); btn = "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='open_vip'>" + esc(tr("Set up")) + "</button>"; break;
        case "elsewhere":
            if (v.fallbackLevel) {
                //Dunree has no saved settings here, but the installer's marker, keepalived and the link still say a lot
                tone = v.fallbackLevel == "attention" ? "warn" : "";
                main = v.holders == 1 ? trf("{0} is on {1}", v.vip || tr("The floating IP"), v.holder) : v.fallbackLevel == "ok" ? tr("Running on this server") : v.fallbackLevel == "attention" ? tr("Needs a look") : tr("Could not read it just now");
                sub = tr(v.fallback || ""); btn = v.fallbackFix == "retry" ? "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='retry'>" + esc(tr("Try again")) + "</button>" : open(tr("Open Floating IP")); break;
            }
            main = tr("Could not read it just now"); sub = tr("Dunree could not read this server's floating IP just now. Try again."); btn = "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='retry'>" + esc(tr("Try again")) + "</button>"; break;
        case "off":
            main = trf("{0} is switched off in Dunree", v.vip || ""); sub = tr("Dunree is not watching. The floating IP keeps working on the servers."); btn = open(tr("Open Floating IP")); break;
        case "first_server_pending": case "other_done_this_pending": case "this_done_other_pending":
            tone = "warn"; main = trf("{0} is not finished", v.vip || ""); sub = v.pending ? trf("{0} still needs to be turned on", v.pending) : tr("A server still needs to be turned on");
            btn = "<button type='button' class='zx-btn zx-btn--primary' data-cd-act='open_vip'>" + esc(tr("Continue setup")) + "</button>"; break;
        default:
            if (v.holders > 1) { tone = "danger"; main = trf("More than one server holds {0}", v.vip); sub = tr("Check that the servers can reach each other."); btn = open(tr("Open Floating IP")); }
            else if (v.holders == 1) {
                main = trf("{0} is on {1}", v.vip, v.holder);
                sub = v.holderSince ? trf("since {0}", clock(v.holderSince)) : tr("since unknown");
                btn = open(tr("Open Floating IP"));
            } else if (v.unseen > 0) { main = trf("Cannot see who holds {0}", v.vip); sub = tr("The other server did not answer."); btn = open(tr("Open Floating IP")); }
            else { tone = "danger"; main = trf("Nobody holds {0}", v.vip); sub = tr("Visitors who use it get no answer."); btn = open(tr("Open Floating IP")); }
        }
        return "<section class='cd-tile' id='cdVip' data-tone='" + tone + "' data-state='" + escAttr(v.state) + "' aria-labelledby='cdVipH'><h4 class='cd-tile__head' id='cdVipH'>" + esc(tr("Floating IP")) + "</h4>" +
            "<p class='cd-tile__main'>" + esc(main) + "</p><p class='cd-tile__sub'>" + esc(sub) + "</p><div class='cd-tile__btns'>" + btn + "</div></section>";
    }

    // ---- events ----
    function eventsHtml(d){
        var list = allOpen && allEvents ? allEvents.slice(0, allShown) : (d.events || []);
        var items = list.map(function(e){
            return "<li class='cd-event' data-sev='" + escAttr(e.sev) + "'><span class='cd-event__dot' aria-hidden='true'></span><span class='cd-event__text'>" + esc(tr(e.text)) +
                (e.count > 1 ? " <span class='zx-badge'>x" + e.count + "</span>" : "") + "<span class='zx-sr-only'> (" + esc(e.sev == "error" ? tr("problem") : e.sev == "warn" ? tr("warning") : tr("information")) + ")</span></span><span class='cd-event__time'>" + esc(ago(d.now, e.at)) + "</span></li>";
        }).join("");
        var body = items ? "<ul class='cd-events'>" + items + "</ul>" : "<p class='cd-events-empty'>" + esc(tr("No events yet. Failovers and sync results show up here from now on.")) + "</p>";
        var more = "";
        if (!allOpen && d.moreEvents) more = "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='events_all'>" + esc(tr("Show all")) + "</button>";
        if (allOpen && allEvents && (allShown < allEvents.length || allMore)) more = "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='events_more'>" + esc(tr("Show more")) + "</button>";
        if (allOpen) more += "<button type='button' class='zx-btn zx-btn--secondary' data-cd-act='events_less'>" + esc(tr("Show fewer")) + "</button>";
        return "<section class='cd-tile' id='cdEvents' aria-labelledby='cdEventsH'><h4 class='cd-tile__head' id='cdEventsH'>" + esc(tr("Recent events")) + "</h4>" + body + (more ? "<div class='cd-more'>" + more + "</div>" : "") + "</section>";
    }

    function staleHtml(){
        return "<div class='zx-callout zx-callout--warn' role='alert' id='cdStale'><span class='zx-callout__icon' aria-hidden='true'><i class='plug icon'></i></span>" +
            "<div class='zx-callout__body'><span class='zx-callout__title'>" + esc(tr("This page lost contact with Dunree on this server.")) + "</span> " + esc(tr("What you see may be old. Reload the page. If it stays like this, Dunree is not running on this server.")) + "</div></div>";
    }

    function render(){
        var d = data, el = document.getElementById("clDash");
        if (!el || !d) return;
        var openNow = el.querySelector("#cdDetails");
        if (openNow) detailsOpen = !!openNow.open;   //what the owner sees right now wins: a poll must not fold it
        var fleet = d.sync && d.sync.mode == "fleet";
        var tiles = syncHtml(d) + vipHtml(d);
        var html = (fails >= 2 ? staleHtml() : "") + verdictHtml(d) + serversHtml(d) + "<div class='cd-grid'>" + tiles + "</div>" + sharedHtml(d) + eventsHtml(d);
        if (fleet) html = (fails >= 2 ? staleHtml() : "") + verdictHtml(d) + "<div class='cd-grid'>" + vipHtml(d) + syncHtml(d) + "</div>" + eventsHtml(d);
        if (html === last) return;
        last = html;
        var focus = document.activeElement && document.activeElement.closest && document.activeElement.closest("#clDash") ? (document.activeElement.getAttribute("data-cd-act") || "") : "";
        el.innerHTML = html;
        el.setAttribute("aria-busy", "false");
        // the version line of the sync tile holds a number only: set it as text
        var vs = el.querySelector("#cdSync .cd-tile__sub[data-i18n-skip]");
        if (vs && d.sync && d.sync.appliedVersion) vs.textContent = trf("Applied version {0}", d.sync.appliedVersion);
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
            var btn = document.getElementById("cdSyncBtn");
            if (btn) { btn.disabled = true; btn.textContent = tr("Syncing..."); }
            if (host.syncNow) host.syncNow(function(){ last = ""; load(); });
            break;
        case "retry": last = ""; load(); break;
        case "open_vip": if (host.openSection) host.openSection("floating-ip", true); break;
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

    $(document).on("click", "#clDash [data-cd-act]", function(){ act($(this).attr("data-cd-act")); });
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
        // for the UI smoke: age the "no contact" counter and reset the events view
        setFails: function(n){ fails = n; last = ""; render(); }
    };
})();
