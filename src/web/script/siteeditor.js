/*
    siteeditor.js

    Logic of the proxy rule editor (markup: components/httprp.html, styles: ui/siteeditor.css,
    design notes and the old tab -> new section table: docs/ux/site-editor.md).

      * six tabs (Overview, Upstreams, Routing, Security, Limits, Advanced), one at a time; the Overview tab
        and the review screen are in script/siteoverview.js
      * one save model: a bar (ZxUI.saveBar) collects the edits of the whole editor and shows them for review
        before anything is applied; only the inherently live switches (logging) save at once, with a toast
      * focus management, Escape, Tab trap, aria for the section navigation

    httprp.html calls the hooks below (populating, populated, show, opened, closing, closed, edited,
    settled). Nothing here changes an API call: the Save bar calls the same functions and endpoints
    the controls used before (saveProxyInlineEdit, saveTlsConfigs, /api/waf/endpoint/set, /api/waf/set,
    /api/cert/setPreferredCertificate). The Overview fields use the upstream, tag and host name endpoints.
*/
(function () {
    "use strict";
    if (window.HrpEditor) { return; }
    var $ = window.jQuery;

    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function tf(s) {
        var a = Array.prototype.slice.call(arguments, 1);
        return typeof window.tf === "function" ? window.tf.apply(window, [s].concat(a)) :
            s.replace(/\{(\d+)\}/g, function (m, n) { return a[+n] !== undefined ? a[+n] : m; });
    }

    var SECTIONS = ["overview", "upstreams", "routing", "security", "limits", "advanced"];
    // old tab names (cfgpage / rpcfg) -> section
    var LEGACY = { general: "overview", downstream: "overview", upstream: "upstreams", alias: "routing", tags: "overview", vdirs: "routing", websocket: "advanced",
        headers: "advanced", accessrule: "security", security: "security", waf: "security", ssl: "security", routing: "advanced", tls: "security" };
    var st = { inited: false, bar: null, subd: null, section: "overview", touched: false, opener: null, pending: null,
        certSeq: 0, settleTimer: null };

    /*
        Fomantic turns a <select class="ui dropdown"> into a <div class="ui dropdown"> that carries the classes and holds
        the select; .val() on that div is a plain expando, not the choice. These helpers work on both forms (the WAF source,
        profile, mode and paranoia selects of the rule editor are such dropdowns).
    */
    var hrpSel = {
        el: function ($w) { $w = $($w); return $w.is("select") ? $w : ($w.find("select").first().length ? $w.find("select").first() : $w); },
        val: function ($w) { return hrpSel.el($w).val(); },
        set: function ($w, v) {
            $w = $($w);
            hrpSel.el($w).val(v);
            if (!$w.is("select") && $w.is(".ui.dropdown")) { try { $w.dropdown("set selected", v); } catch (e) { /* not initialised */ } }
        },
        options: function ($w, items) {
            $w = $($w);
            var $s = hrpSel.el($w);
            $s.empty();
            items.forEach(function (o) { $s.append($("<option>").val(o.value).text(o.text)); });
            if (!$w.is("select") && $w.is(".ui.dropdown")) {
                try { $w.dropdown("change values", items.map(function (o) { return { value: o.value, name: ZxUI.esc(o.text) }; })); } catch (e) { /* not initialised */ }
            }
        }
    };
    window.hrpSel = hrpSel;

    function $m() { return $("#httprpEditModal"); }
    function visible() { return $("#httprpEditModalWrapper").is(":visible"); }

    /* ------------------------------------------------------------------ init */
    // Controls without a name or id get a stable one so the dirty tracker keys do not depend on their position,
    // and a label for the Save bar ("3 unsaved changes: WebSocket, ...")
    function prepareControls() {
        var seen = {};
        $m().find(".hrp-main").find("input, select, textarea").each(function () {
            var el = this, $el = $(el), type = (el.type || "").toLowerCase();
            if (type === "file" || type === "button") { return; }
            var card = $el.closest("[data-hrp-card]").attr("data-hrp-card") || "x";
            if (!el.name && !el.id) {
                var cls = (el.className || "").split(/\s+/).filter(function (c) { return c && !/^(ui|hrp-|zx-)/.test(c); })[0] || el.getAttribute("data-cp") || type || el.tagName.toLowerCase();
                var base = "hrp:" + card + ":" + cls;
                seen[base] = (seen[base] || 0) + 1;
                el.name = base + (seen[base] > 1 ? ":" + seen[base] : "");
            }
            if (!el.getAttribute("data-zx-label") && !$el.attr("aria-label")) {
                var lbl = "";
                var sib = $el.siblings("label").first();
                if (!sib.length) { sib = $el.closest(".field, .zx-field").find("> label").first(); }
                if (sib.length) { lbl = $.trim(sib.clone().children().remove().end().text()); }
                if (!lbl) { lbl = $el.attr("placeholder") || ""; }
                if (!lbl) { lbl = $.trim($el.closest("[data-hrp-card]").find(".zx-card__title").first().text()); }
                if (lbl) { el.setAttribute("data-zx-label", lbl); }
            }
        });
    }

    function init() {
        if (st.inited || !$m().length) { return; }
        st.inited = true;
        var $root = $m();
        // controls that are actions on their own, not form state
        $root.find(".downstream_primary_hostname_edit_input, .new_listening_port_input").attr("data-zx-ignore", "");
        $root.find("[data-hrp-card='logging']").attr("data-hrp-live", "");
        // The "Apply" buttons of the WAF source, challenge override and custom settings are retired: the Save bar calls the same
        // functions. They stay in the DOM (and keep working when triggered) so existing references do not break.
        $root.find(".wafSourceSaveBtn, .wafChallengeSaveBtn, .wafSaveBtn").attr({ "data-hrp-retired": "", "aria-hidden": "true", tabindex: "-1" });
        prepareControls();

        $("#hrpTest").on("click", function () { HrpOverview.test(); });
        $("#hrpToggle").on("click", toggleSite);
        $root.on("click", ".hrp-prot__change", function () {
            var card = $(this).attr("data-card");
            showSection($(this).attr("data-sec"));
            var c = $m().find("[data-hrp-card='" + card + "']")[0];
            if (c) { c.scrollIntoView({ block: "start" }); $(c).find("input, select, button").filter(":visible").first().trigger("focus"); }
        });

        // section navigation (kept class name and cfgpage attribute of the old side menu)
        var $nav = $root.find(".hrpedit_menu_item");
        $nav.on("click", function () { showSection($(this).attr("cfgpage")); });
        $nav.on("keydown", function (e) {
            var i = $nav.index(this), n = $nav.length, j = -1;
            if (e.key === "ArrowDown" || e.key === "ArrowRight") { j = (i + 1) % n; }
            else if (e.key === "ArrowUp" || e.key === "ArrowLeft") { j = (i + n - 1) % n; }
            else if (e.key === "Home") { j = 0; }
            else if (e.key === "End") { j = n - 1; }
            if (j < 0) { return; }
            e.preventDefault();
            $nav.eq(j).trigger("focus").trigger("click");
        });
        $root.on("click", "#hrpPresetBtn", function () { if (window.ZxPresets) { ZxPresets.openForRule(st.subd, { dirty: isDirty() }); } });
        // a real user edit stops the automatic re-baselining after late loaded fields
        var main = $root.find(".hrp-main")[0];
        ["input", "change"].forEach(function (n) {   // a value typed or picked by the browser itself (autofill, voice input, a switch driven by assistive tech)
            main.addEventListener(n, function (e) { if (e.isTrusted && $(e.target).closest("input, select, textarea").length) { st.touched = true; } }, true);
        });
        ["pointerdown", "keydown"].forEach(function (n) {
            main.addEventListener(n, function (e) {
                if (e.key === "Tab") { return; }
                if ($(e.target).closest("input, select, textarea, .ui.dropdown, .ui.checkbox, label").length) { st.touched = true; }
            }, true);
        });
        $(document).on("ajaxStop.hrpeditor", function () {
            if (!visible() || st.touched) { return; }
            clearTimeout(st.settleTimer);
            st.settleTimer = setTimeout(function () { if (!st.touched && visible()) { rebase(); } }, 150);
        });

        document.addEventListener("keydown", onKey, false);
        // focus that ends up behind the dialog (for example after the last control of an embedded editor) comes back in
        document.addEventListener("focusin", function (e) {
            if (!visible() || otherDialogOpen() || $m()[0].contains(e.target)) { return; }
            var h = document.getElementById("hrpTitle");
            if (h) { h.focus({ preventScroll: true }); }
        }, false);

        st.bar = ZxUI.saveBar({
            id: "proxy-editor", form: $root.find(".hrp-main"), mount: $root.find(".hrp-main"), ignore: "[data-zx-ignore]",
            saveLabel: t("Review changes"), countFmt: t("{0} change not applied"), countFmtMany: t("{0} changes not applied"), review: function (ctx) { return HrpOverview.review(ctx.changes); }, onSave: save
        });
        window.HrpEditor.bar = st.bar;
        var $tools = $("<div class=\"hrp-advtools\"></div>").append($("<button type=\"button\" class=\"zx-btn zx-btn--secondary zx-btn--sm\" id=\"hrpPresetBtn\"><i class=\"magic icon\"></i> </button>").append(document.createTextNode(t("Apply preset"))));
        $("#hrpSec-advanced .hrp-sec__head").after($tools);
        $("#hrpRemove").on("click", function () {
            var host = st.subd && st.subd.RootOrMatchingDomain;
            if (host && window.ProxyTable) { ProxyTable.deleteRule(host); }
        });
        showSection(st.section, true);
    }

    /* ------------------------------------------------------------------ sections */
    function showSection(name, quiet) {
        if (!name) { return; }
        var sec = SECTIONS.indexOf(name) >= 0 ? name : (LEGACY[name] || "overview");
        st.section = sec;
        $m().find(".hrp-sec").each(function () { $(this).toggleClass("is-active", $(this).attr("data-hrp-sec") === sec); });
        $m().find(".hrpedit_menu_item").each(function () {
            var on = $(this).attr("cfgpage") === sec;
            $(this).toggleClass("active", on).attr({ "aria-selected": on ? "true" : "false", tabindex: on ? "0" : "-1" });
        });
        if (!quiet) {
            $m().find(".hrp-main").scrollTop(0);
            $m().find(".wrapper_frame").each(function () { try { $(this).contents().scrollTop(0); } catch (e) { /* cross origin */ } });
            if (typeof hideEditorSideWrapper === "function") { hideEditorSideWrapper(); } //a section change always closes the side editor
        }
    }

    // Open a settings area by its old tab name or a section name
    function show(name, opts) {
        init();
        var sec = SECTIONS.indexOf(name) >= 0 ? name : (LEGACY[name] || "overview");
        showSection(sec, !(opts && opts.reset === false) ? false : true);
    }

    /* ------------------------------------------------------------------ certificate status (shown by the Overview tab) */
    function loadCertStatus(subd) {
        var seq = ++st.certSeq;
        HrpOverview.certificate(null);
        function failed() { if (seq === st.certSeq) { HrpOverview.certificate({ kind: "failed" }); } }
        function render(name, list) {
            if (seq !== st.certSeq) { return; }
            var hit = null;
            (list || []).forEach(function (c) {
                if (c && ((c.Filename || "").replace(/\.[^.]+$/, "") === name || c.Domain === name)) { hit = c; }
            });
            if (!name || /fallback/i.test(name)) { HrpOverview.certificate({ kind: "fallback" }); }
            else if (hit && typeof hit.RemainingDays === "number") { HrpOverview.certificate({ kind: "days", name: name, days: hit.RemainingDays }); }
            else { HrpOverview.certificate({ kind: "used", name: name }); }
        }
        $.get("/api/cert/resolve", { domain: subd.RootOrMatchingDomain }).done(function (r) {
            var name = r && r.domain_key_pair ? r.domain_key_pair[r.domain] : "";
            $.get("/api/cert/list", { date: true }).done(function (list) { render(name, $.isArray(list) ? list : []); })
                .fail(function () { render(name, []); });
        }).fail(failed);
    }

    /* ------------------------------------------------------------------ dirty state and saving */
    function isDirty() { return !!(st.bar && st.bar.isDirty()); }
    function rebase() { if (st.bar) { st.bar.reset(); } }

    // A setting changed. Live switches (inside [data-hrp-live]) save at once when nothing else is pending.
    function edited(el) {
        if (!st.bar || !st.subd) { return; }
        var $el = $(el);
        if (!$el.closest("[data-hrp-live]").length) { return; }
        var ch = st.bar.tracker.changes();
        if (ch.length !== 1 || !$el.closest("[data-hrp-live]").has(ch[0].el).length) { return; }
        if (typeof saveProxyInlineEdit !== "function") { return; }
        Promise.resolve(saveProxyInlineEdit(st.subd.RootOrMatchingDomain, { silent: true })).then(function (r) {
            if (r && r.error !== undefined) { return; }
            ZxUI.toast(t("Saved. This switch takes effect at once."), { type: "success" });
            rebase();
        });
    }

    function groupOf(el) {
        var $e = $(el);
        var g = $e.closest("[data-hrp-save]").attr("data-hrp-save");
        if (g) { return g; }
        if ($e.closest(".certificateDropdown").length) { return "certs"; }
        if ($e.closest(".wafSourceForm").length) { return "wafsource"; }
        if ($e.closest(".wafCustomOnly").length) { return "wafcustom"; }
        return "proxy";
    }

    function chain(steps) {
        return steps.reduce(function (p, fn) {
            return p.then(function () {
                return Promise.resolve(fn()).then(function (r) {
                    if (r === null) { throw { error: t("Check the highlighted settings and try again.") }; }
                    if (r && r.error !== undefined && r.error !== null && r.error !== false) { throw r; }
                    return r;
                });
            });
        }, Promise.resolve());
    }

    function save(ctx) {
        var subd = st.subd, host = subd.RootOrMatchingDomain, editor = $("#httprpEditModalWrapper");
        var groups = {};
        var challengeTouched = false;
        ctx.changes.forEach(function (c) {
            groups[groupOf(c.el)] = true;
            if ($(c.el).is(".wafXChallenge, .wafXChallengeTTL")) { challengeTouched = true; }
        });
        var val = function (id) { return $.trim($("#" + id).val()); };
        var newName = groups.ovname ? val("hrpOvName") : "";
        if (groups.ovname && !newName) { return Promise.reject({ error: t("The site name cannot be empty.") }); }
        var steps = [];
        if (groups.proxy) { steps.push(function () { return saveProxyInlineEdit(host, { silent: true }); }); }
        if (groups.tlsopts) { steps.push(function () { return saveTlsConfigs(host, { silent: true }); }); }
        if (groups.certs) {
            steps.push(function () {
                var calls = [];
                ctx.changes.forEach(function (c) {
                    if (groupOf(c.el) !== "certs") { return; }
                    var domain = $(c.el).closest(".certificateDropdown").attr("domain");
                    if (!domain || !c.to) { return; }
                    calls.push($.cjax({ url: "/api/cert/setPreferredCertificate", method: "POST", data: { domain: domain, certname: c.to } }));
                });
                return Promise.all(calls).then(function (rs) {
                    var bad = rs.filter(function (r) { return r && r.error !== undefined; })[0];
                    if (bad) { throw bad; }
                });
            });
        }
        var customSource = hrpSel.val($m().find(".wafSource")) === "custom";
        if (groups.wafsource && !customSource) {
            steps.push(function () { return (challengeTouched ? editor.data("wafSaveChallenge") : editor.data("wafSaveSource"))(); });
        }
        if ((groups.wafcustom || (groups.wafsource && customSource)) && customSource) {
            steps.push(function () { return editor.data("wafSaveCustom")(); });
        }
        if (groups.appsignin) {
            steps.push(function () { return $.cjax({ url: "/api/proxy/appSignIn", method: "POST", data: { rootname: host, own: $("#hrpOwnSignIn")[0].checked } }); });
        }
        if (groups.ovbackend) { steps.push(function () { return saveBackend(host, val("hrpOvBackend")); }); }
        // after the settings save, which writes back the tags the list still knows
        if (groups.ovgroup) {
            var tags = val("hrpOvGroup").split(",").map($.trim).filter(Boolean);
            steps.push(function () {
                return $.cjax({ url: "/api/proxy/setTags", method: "POST", data: { rootname: host, tags: tags.join(",") } }).then(function (r) {
                    if (!(r && r.error !== undefined) && typeof renderTagsPreview === "function") { renderTagsPreview(host, tags); }
                    return r;
                });
            });
        }
        // last: the new name is the key every other call uses
        if (groups.ovname) {
            steps.push(function () {
                return $.cjax({ url: "/api/proxy/setHostname", method: "POST", data: { oldHostname: host, newHostname: newName } }).then(function (r) {
                    if (!(r && r.error !== undefined)) {
                        $m().attr("editing-host", encodeURIComponent(newName));
                        st.subd.RootOrMatchingDomain = newName;
                        setTimeout(function () { if (typeof resyncProxyEditorConfig === "function") { resyncProxyEditorConfig(); } }, 0);
                    }
                    return r;
                });
            });
        }
        return chain(steps).then(function () {
            ZxUI.toast(t("Changes saved"), { type: "success" });
            afterSave(groups);
            return true;
        });
    }

    // the address of the only backend: the upstream keeps its other settings
    function saveBackend(host, raw) {
        var m = /^(https?):\/\/([^\s]+)$/i.exec(raw), tls = m ? m[1].toLowerCase() === "https" : null;
        var addr = (m ? m[2] : raw).replace(/\/+$/, "");
        var old = ((st.subd.ActiveOrigins || [])[0] || {});
        if (!addr) { return { error: t("The backend address cannot be empty.") }; }
        var config = $.extend({}, old, { OriginIpOrDomain: addr });
        if (tls !== null) { config.RequireTLS = tls; }
        return $.cjax({ url: "/api/proxy/upstream/update", method: "POST", data: { ep: host, origin: old.OriginIpOrDomain, payload: JSON.stringify(config), active: true } });
    }

    function toggleSite() {
        var s = st.subd;
        if (!s) { return; }
        var host = s.RootOrMatchingDomain, enable = !!s.Disabled;
        function go() {
            $.cjax({ url: "/api/proxy/toggle", method: "POST", data: { ep: host, enable: enable } }).then(function (r) {
                if (r && r.error !== undefined) { ZxUI.toast(r.error, { type: "error" }); return; }
                s.Disabled = !enable;
                showState(s);
                if (window.ProxyTable) { ProxyTable.reload(); }
                ZxUI.toast(tf(enable ? "{0} enabled" : "{0} disabled", host), { type: "success" });
            });
        }
        if (enable) { go(); return; }
        ZxUI.confirm({ title: tf("Turn off {0}?", host), message: t("Visitors can not reach it until you turn it on again."), confirmLabel: t("Turn off"), danger: true }).then(function (ok) { if (ok) { go(); } });
    }

    // the pill, the "Forwards to" line and the on/off button
    function showState(subd) {
        var org = (subd.ActiveOrigins || [])[0];
        //the same judgement as the list, so a site the list shows as not answering is not "Running" here
        var rs = window.ProxyTable && ProxyTable.ruleState ? ProxyTable.ruleState(subd) : (subd.Disabled ? "off" : "on"), bad = rs === "err";
        $("#hrpState").text(rs === "off" ? t("Disabled") : !bad ? t("Running") : org && org.OriginIpOrDomain ? t("Not answering") : t("No upstream")).toggleClass("is-off", rs === "off").toggleClass("is-bad", bad);
        $("#hrpAddr").text(org && org.OriginIpOrDomain ? tf("Forwards to {0}", HrpOverview.originURL(org)) : "");
        $("#hrpToggle").text(subd.Disabled ? t("Turn on") : t("Turn off"));
    }

    // refresh what depends on the saved values: the cached rule, the notes and the sub editors that show the same data
    function afterSave(groups) {
        var host = st.subd && st.subd.RootOrMatchingDomain;
        $.get("/api/proxy/list?type=host", function (list) {
            var s = (list || []).filter(function (x) { return x.RootOrMatchingDomain === host; })[0];
            if (!s) { return; }
            st.subd = JSON.parse(JSON.stringify(s));
            showState(st.subd);
            HrpOverview.show(st.subd);
            HrpOverview.fill(st.subd);
            // the refilled fields are the saved values now (not a reset of the bar: it is still saying "Saved")
            if (st.bar) { st.bar.tracker.commit(["hrpOvName", "hrpOvBackend", "hrpOvGroup"]); }
            if (groups && (groups.certs || groups.tlsopts)) { loadCertStatus(st.subd); }
        });
    }

    /* ------------------------------------------------------------------ hooks called by httprp.html */
    function populating(subd) {
        init();
        st.pending = null;
        if (st.bar && visible() && st.subd && st.subd.RootOrMatchingDomain === subd.RootOrMatchingDomain && st.bar.isDirty()) {
            // the form is filled again while it holds unsaved edits (a side editor was closed): keep them
            st.pending = st.bar.tracker.changes().map(function (c) { return { el: c.el, to: c.to }; });
        } else {
            st.touched = false;
            var ae = document.activeElement;
            if (!visible()) { st.opener = ae && ae !== document.body && ae !== document.documentElement && !$.contains($m()[0], ae) ? ae : null; }
        }
    }

    function populated(subd) {
        init();
        st.subd = JSON.parse(JSON.stringify(subd));
        $("#hrpTitleHost").text(subd.RootOrMatchingDomain);
        showState(st.subd);
        HrpOverview.fill(st.subd);
        $("#hrpOwnSignIn")[0].checked = !!st.subd.AppHasOwnSignIn;
        HrpOverview.show(st.subd);
        loadCertStatus(st.subd);
        rebase();
        if (st.pending) {
            st.pending.forEach(function (p) {
                var $e = $(p.el), type = (p.el.type || "").toLowerCase();
                if (type === "checkbox") { p.el.checked = !!p.to; }
                else if (type === "radio") { p.el.checked = p.el.value === p.to; }
                else {
                    p.el.value = p.to;
                    var dd = $e.closest(".ui.dropdown");
                    if (dd.length) { try { dd.dropdown("set selected", p.to); } catch (e) { /* not a dropdown module */ } }
                }
            });
            st.pending = null;
            $m().find(".wafSource").trigger("change");
            $m().find(".hrp-main")[0].dispatchEvent(new Event("change", { bubbles: true }));
        }
    }

    // Phone Back button: closes the editor like the Close button does (which asks "Discard changes?" when something changed)
    var backTok = null;
    function armBack() {
        if (backTok || !window.ZxUI || !ZxUI.sheetBack) { return; }
        backTok = ZxUI.sheetBack.push(function () {
            backTok = null;
            var btn = $m().find(".httpProxyEditClosePC:visible, .httpProxyEditCloseMobile:visible")[0];
            if (btn) { btn.click(); }
            // the person may have chosen to keep editing: the editor is still there, so Back must work again
            setTimeout(function () { if (visible()) { armBack(); } }, 500);
        });
    }
    function opened() {
        armBack();
        init();
        var h = document.getElementById("hrpTitle");
        if (h) { h.focus({ preventScroll: true }); }
    }

    function closing() { $(".ui.modal.visible.active#hrpPresetModal").modal("hide"); }

    function closed() {
        if (backTok) { var tk = backTok; backTok = null; ZxUI.sheetBack.release(tk); }
        rebase();
        st.touched = false;
        st.pending = null;
        var o = st.opener;
        st.opener = null;
        setTimeout(function () {
            var target = o && document.contains(o) && o.offsetParent !== null ? o : document.getElementById("ptNewRule");
            if (target && target.focus) { target.focus({ preventScroll: true }); }
        }, 60);
    }

    /* ------------------------------------------------------------------ keyboard: Escape, Tab trap */
    function otherDialogOpen() {
        return $(".ui.modals.visible, .ui.dimmer.visible.active, #confirmBox:visible, .zx-confirm:visible, .zx-palette:visible").length > 0;
    }

    function onKey(e) {
        if (!visible()) { return; }
        var root = $m()[0];
        if (e.key === "Escape") {
            if (otherDialogOpen() || $(".ui.dropdown.active.visible, .ui.dropdown.active").length) { return; }
            e.preventDefault();
            if ($m().find(".editor_side_wrapper").is(":visible")) {
                if (typeof hideEditorSideWrapperViaBtn === "function") { hideEditorSideWrapperViaBtn(); }
                return;
            }
            var btn = $m().find(".httpProxyEditClosePC:visible, .httpProxyEditCloseMobile:visible")[0];
            if (btn) { btn.click(); }
            return;
        }
        if (e.key !== "Tab" || otherDialogOpen()) { return; }
        var items = $(root).find("a[href], button, input, select, textarea, iframe, [tabindex]").filter(function () {
            if (this.disabled || this.tabIndex < 0 || this.type === "hidden") { return false; }
            if ($(this).closest("[inert]").length) { return false; } //the editor behind an open side view
            if ($(this).closest(".editor_side_wrapper").length && !$(root).find(".editor_side_wrapper").is(":visible")) { return false; }
            return this.offsetParent !== null || this === document.activeElement;
        }).toArray();
        if (!items.length) { return; }
        var first = items[0], last = items[items.length - 1], active = document.activeElement;
        if (!root.contains(active)) { e.preventDefault(); first.focus(); }
        else if (e.shiftKey && (active === first || active === document.getElementById("hrpTitle"))) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && active === last) { e.preventDefault(); first.focus(); }
    }


    window.HrpEditor = {
        show: show,
        populating: populating,
        populated: populated,
        opened: opened,
        closing: closing,
        closed: closed,
        edited: edited,
        settled: function () { if (!st.touched && visible()) { rebase(); } },
        isDirty: isDirty,
        current: function () { return st.subd; },
        bar: null
    };
})();
