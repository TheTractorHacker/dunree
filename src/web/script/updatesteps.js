/*
    ZxUpdateSteps: the step circles of an update (window.ZxUpdateSteps).
    The Update page (components/updater.html) and the phone home update sheet (script/phonehome.js) both draw them
    from the answer of GET /api/updater/status, so they always show the same thing. Styles: ui/updatesteps.css.

      ZxUpdateSteps.stepsFor(status, backupFirst) -> {labels: [...], idx}
      ZxUpdateSteps.html(status, backupFirst)     -> HTML string of <li class="up-step ...">
      ZxUpdateSteps.render(listEl, status, backupFirst)  rebuilds the list only when something changed
          (replacing it on every poll would restart the turning ring each second)
*/
(function () {
    "use strict";
    if (window.ZxUpdateSteps) { return; }
    function T(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return "&#" + c.charCodeAt(0) + ";"; }); }

    // Plain steps for the stages the backend reports (Preflight / Backing up, Downloading signature files, Downloading <asset>, Smoke test / Installing, Restarting).
    function stepsFor(st, backupFirst) {
        var op = st.op || "app", s = (st.stage || "").toLowerCase(), rs = st.state === "restarting";
        if (op === "db") { return { labels: [T("Back up"), T("Migrate")], idx: s.indexOf("running migrations") === 0 ? 1 : 0 }; }
        if (op === "rollback") { return { labels: [T("Roll back"), T("Restart")], idx: rs || s.indexOf("restart") === 0 ? 1 : 0 }; }
        var idx = 0;
        if (rs || s.indexOf("restart") === 0) { idx = 4; }
        else if (s === "installing" || s === "smoke test") { idx = 3; }
        else if (s.indexOf("downloading signature") === 0) { idx = 1; }
        else if (s.indexOf("downloading ") === 0) { idx = 2; }
        return { labels: [backupFirst ? T("Back up") : T("Prepare"), T("Verify signature"), T("Download"), T("Install"), T("Restart")], idx: idx };
    }

    function html(st, backupFirst) {
        var sf = stepsFor(st, backupFirst), failed = st.state === "failed", done = st.state === "done", out = "";
        sf.labels.forEach(function (lb, i) {
            var cls = done || i < sf.idx ? "is-done" : i === sf.idx ? (failed ? "is-failed" : "is-current") : "";
            var dot = cls === "is-done" ? '<i class="check icon"></i>' : cls === "is-failed" ? '<i class="times icon"></i>' : String(i + 1);
            var sr = cls === "is-done" ? T("done") : cls === "is-failed" ? T("failed") : cls === "is-current" ? T("in progress") : T("waiting");
            out += '<li class="up-step ' + cls + '"' + (cls === "is-current" ? ' aria-current="step"' : '') + '><span class="up-step__dot" aria-hidden="true">' + dot + '</span>' + esc(lb) + '<span class="zx-sr-only"> (' + esc(sr) + ')</span></li>';
        });
        return out;
    }

    function render(el, st, backupFirst) {
        if (!el) { return; }
        var h = html(st, backupFirst);
        if (h !== el._zxStepsHtml) { el._zxStepsHtml = h; el.innerHTML = h; }
    }

    window.ZxUpdateSteps = { stepsFor: stepsFor, html: html, render: render };
})();
