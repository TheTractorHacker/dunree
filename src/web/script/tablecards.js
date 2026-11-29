/*
    Table cards (window.ZxTableCards): a phone shows every data table as cards, never as a table that scrolls sideways.
    The kit table (.zx-table) has its own data-label cells. This script gives the same to the older Fomantic tables
    (table.ui.table inside a page): it copies the text of each column heading (<th>) into data-label of the cells below it
    and marks the table with .zx-cards; ui/zxui.css turns .zx-cards tables into cards under the phone breakpoint.
    New tables and rows that a page adds later are handled (MutationObserver, once per animation frame).
*/
(function () {
    "use strict";
    if (window.ZxTableCards) { return; }
    var SEL = ".functiontab table.ui.table, .functiontab table.sortable";
    var queued = false;

    function labelsOf(table) {
        var heads = table.querySelectorAll("thead tr:last-child th");
        var out = [];
        Array.prototype.forEach.call(heads, function (th) {
            var span = parseInt(th.getAttribute("colspan") || "1", 10) || 1;
            var txt = (th.getAttribute("data-label") || th.textContent || "").replace(/\s+/g, " ").trim();
            for (var i = 0; i < span; i++) { out.push(txt); }
        });
        return out;
    }
    function fix(table) {
        if (table.classList.contains("zx-table") || table.classList.contains("zx-rows")) { return; }
        var labels = labelsOf(table);
        if (!labels.length) { return; }
        table.classList.add("zx-cards");
        Array.prototype.forEach.call(table.querySelectorAll("tbody tr"), function (tr) {
            var col = 0;
            Array.prototype.forEach.call(tr.children, function (td) {
                if (td.tagName !== "TD") { col++; return; }
                if (!td.hasAttribute("data-label") && labels[col]) { td.setAttribute("data-label", labels[col]); }
                col += parseInt(td.getAttribute("colspan") || "1", 10) || 1;
            });
        });
    }
    function run() {
        queued = false;
        Array.prototype.forEach.call(document.querySelectorAll(SEL), fix);
    }
    function schedule() { if (!queued) { queued = true; (window.requestAnimationFrame || setTimeout)(run); } }
    function boot() {
        schedule();
        var host = document.querySelector(".contentWindow") || document.body;
        new MutationObserver(function (list) {
            for (var i = 0; i < list.length; i++) { if (list[i].addedNodes && list[i].addedNodes.length) { schedule(); return; } }
        }).observe(host, { childList: true, subtree: true });
    }
    if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", boot); } else { boot(); }
    window.ZxTableCards = { run: run };
})();
