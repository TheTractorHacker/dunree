/*
    zxboard.js - the small parts of the Cluster / HA, Floating IP and Join a hub pages (markup of the approved boards, ui/clusterpages.css).
    window.ZxBoard: esc, pill, mono, tick, when, span. Every page script builds its markup with these, so one board part is written once.
    No regular expression literals with quotes in this file: the i18n extractor lexes it (tools/i18n/extract.py).
*/
(function(){
    "use strict";
    if (window.ZxBoard) return;
    function t(s){ return typeof window.t === "function" ? window.t(s) : s; }
    function tf(s){ var a = Array.prototype.slice.call(arguments, 1); return typeof window.tf === "function" ? window.tf.apply(null, [s].concat(a)) : s.replace("{0}", a[0]).replace("{1}", a[1]); }
    function esc(s){ var d = document.createElement("div"); d.textContent = s == null ? "" : String(s); return d.innerHTML.split('"').join("&quot;").split("'").join("&#39;"); }

    // a pill with an optional dot: kind is "ok", "wr", "bad", "bl" or ""
    function pill(kind, text, dot){
        var dc = kind == "ok" ? "ok" : kind == "wr" ? "wn" : kind == "bad" ? "bd" : "";
        return "<span class='pill" + (kind ? " " + kind : "") + "'>" + (dot !== false && dc ? "<span class='d " + dc + "'></span>" : "") + esc(text) + "</span>";
    }
    // two letters for a server name: proxy-a.lan -> PA
    function mono(name){
        var parts = String(name || "?").split(/[-._ ]+/).filter(function(x){ return x; });
        var s = parts.length > 1 ? parts[0].charAt(0) + parts[1].charAt(0) : String(parts[0] || "?").slice(0, 2);
        return "<span class='tag' aria-hidden='true'>" + esc(s.toUpperCase()) + "</span>";
    }
    // round marks of the boards: ok (green tick), bad (red cross), none (grey ring)
    function tick(kind){
        if (kind == "ok") return "<svg viewBox='0 0 16 16' width='16' height='16' aria-hidden='true'><circle cx='8' cy='8' r='8' fill='var(--ok)'/><path d='M4.5 8.2l2.3 2.3 4.7-4.9' stroke='var(--bt)' stroke-width='1.8' fill='none' stroke-linecap='round' stroke-linejoin='round'/></svg>";
        if (kind == "bad") return "<svg viewBox='0 0 16 16' width='16' height='16' aria-hidden='true'><circle cx='8' cy='8' r='8' fill='var(--bd)'/><path d='M5.2 5.2l5.6 5.6M10.8 5.2l-5.6 5.6' stroke='var(--bt)' stroke-width='1.8' fill='none' stroke-linecap='round'/></svg>";
        return "<svg viewBox='0 0 16 16' width='16' height='16' aria-hidden='true'><circle cx='8' cy='8' r='7' fill='none' stroke='var(--b2)' stroke-width='1.5' stroke-dasharray='3 2'/></svg>";
    }
    // "6 s ago", "12 min ago", "Yesterday 02:14", "9 Dec 14:30". now and at are unix seconds of the SERVER, so this computer's clock does not matter.
    function when(now, at){
        if (!at) return t("never");
        var d = Math.max(0, now - at);
        if (d < 90) return d < 2 ? t("just now") : tf("{0} s ago", d);
        if (d < 3600) return tf("{0} min ago", Math.round(d / 60));
        var a = new Date(at * 1000), n = new Date(now * 1000), hm = "";
        try { hm = a.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", hour12: false}); } catch (e) { hm = ""; }
        var days = Math.round((new Date(n.getFullYear(), n.getMonth(), n.getDate()) - new Date(a.getFullYear(), a.getMonth(), a.getDate())) / 86400000);
        if (days == 0) return tf("Today {0}", hm);
        if (days == 1) return tf("Yesterday {0}", hm);
        var dm = "";
        try { dm = a.getDate() + " " + a.toLocaleDateString([], {month: "short"}); } catch (e) { dm = ""; }
        return dm + " " + hm;
    }
    // "3 days", "5 hours", "12 minutes" from seconds
    function span(sec){
        if (sec < 90) return tf("{0} seconds", Math.max(0, Math.round(sec)));
        if (sec < 5400) return tf("{0} minutes", Math.round(sec / 60));
        if (sec < 172800) return tf("{0} hours", Math.round(sec / 3600));
        return tf("{0} days", Math.round(sec / 86400));
    }
    window.ZxBoard = {esc: esc, pill: pill, mono: mono, tick: tick, when: when, span: span};
})();
