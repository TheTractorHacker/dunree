/*
    accountsecurity.js

    System > Utilities > Security: two-step sign-in of your own account, and HTTPS for this admin interface.
    Loaded by components/utils.html. Both are guided: one step at a time, in the card itself.
*/
(function () {
    "use strict";

    function esc(s) { return $("<div>").text(s == null ? "" : String(s)).html().split('"').join("&quot;").split("'").join("&#39;"); }
    function post(url, data) { return $.cjax({ type: "POST", url: url, data: data, dataType: "json" }); }
    function fail(box, x) {
        var msg = x && x.status === 403 ? t("Admin role required.") : (x && x.status === 401 ? t("You are no longer signed in. Reload the page.") : t("Request failed."));
        box.find(".as-err").text(msg).prop("hidden", false);
    }
    function error(box, msg) { box.find(".as-err").text(t(msg)).prop("hidden", false); }
    function send(box, btn, url, data, done) {
        box.find(".as-err").prop("hidden", true);
        btn.prop("disabled", true);
        post(url, data).done(function (d) {
            if (d && d.error) { error(box, d.error); } else { done(d); }
        }).fail(function (x) { fail(box, x); }).always(function () { btn.prop("disabled", false); });
    }
    function errLine() { return '<p class="sy-msg as-err" role="alert" hidden></p>'; }
    function passwordField(id) {
        return '<div class="zx-field"><label class="zx-field__label" for="' + id + '">' + esc(t("Your password")) + '</label>' +
            '<input class="zx-input as-pw" type="password" id="' + id + '" autocomplete="current-password"></div>';
    }
    function buttons(primary, label, extraClass) {
        return '<div class="as-buttons"><button type="submit" class="zx-btn ' + (extraClass || "zx-btn--primary") + '" data-go="' + primary + '">' + esc(label) + '</button> ' +
            '<button type="button" class="zx-btn zx-btn--secondary" data-cancel>' + esc(t("Cancel")) + "</button></div>";
    }

    /* ---------------- two-step sign-in ---------------- */
    var tf2 = $("#asTwoFactor");
    var tfBody = $("#asTfBody");
    var tfBadge = $("#asTfBadge");

    function tfLoad(note) {
        $.ajax({ url: "/api/auth/2fa/status", dataType: "json", cache: false }).done(function (s) {
            tf2.prop("hidden", false);
            var h = note ? '<div class="zx-callout zx-callout--success" role="status"><span class="zx-callout__icon" aria-hidden="true"><i class="circle checkmark icon"></i></span><div class="zx-callout__body">' + esc(note) + "</div></div>" : "";
            if (s.Enabled) {
                tfBadge.attr("class", "zx-badge zx-badge--dot zx-badge--ok").text(t("On"));
                h += "<p>" + esc(tf("Signing in as {0} asks for your password and then a code from your authenticator app.", s.Username)) + " " +
                    esc(tf("Unused recovery codes left: {0}.", s.RecoveryLeft)) + "</p>";
                if (s.RecoveryLeft <= 3) {
                    h += '<div class="zx-callout zx-callout--warning"><span class="zx-callout__icon" aria-hidden="true"><i class="exclamation triangle icon"></i></span><div class="zx-callout__body">' + esc(t("You are running out of recovery codes. Make new ones and save them.")) + "</div></div>";
                }
                h += '<div class="as-buttons"><button type="button" class="zx-btn zx-btn--secondary" data-start="recovery">' + esc(t("New recovery codes")) + '</button> <button type="button" class="zx-btn zx-btn--secondary" data-start="disable">' + esc(t("Turn off two-step sign-in")) + "</button></div>";
            } else {
                tfBadge.attr("class", "zx-badge zx-badge--dot zx-badge--warn").text(t("Off"));
                h += "<p>" + esc(t("Right now your password alone opens this control panel. With two-step sign-in you also type a short code from an app on your phone, so a stolen password is not enough.")) + "</p>" +
                    '<div class="as-buttons"><button type="button" class="zx-btn zx-btn--primary" data-start="setup"><i class="shield alternate icon" aria-hidden="true"></i> ' + esc(t("Set up two-step sign-in")) + "</button></div>";
            }
            tfBody.html(h);
        }).fail(function (x) {
            //no Dunree account behind this page (-noauth): nothing to protect here
            tf2.prop("hidden", x.status === 401);
            if (x.status !== 401) { tfBody.html("<p>" + esc(t("Could not be loaded.")) + "</p>"); }
        });
    }

    function tfForm(html, submit) {
        var form = $('<form novalidate autocomplete="off">' + html + "</form>");
        form.on("submit", function (e) { e.preventDefault(); submit(form, form.find("[data-go]")); });
        form.on("click", "[data-cancel]", function () { tfLoad(); });
        tfBody.empty().append(form);
        form.find("input:visible").first().trigger("focus");
        return form;
    }

    function tfSetup() {
        tfForm("<h4 class=\"zx-subhead\">" + esc(t("Step 1 of 3: get an authenticator app")) + "</h4>" +
            "<p>" + esc(t("Install an authenticator app on your phone if you do not have one, for example Google Authenticator, Microsoft Authenticator, Aegis or 2FAS. Then enter your password to continue.")) + "</p>" +
            passwordField("asTfPw") + errLine() + buttons("begin", t("Continue")), function (form, btn) {
                send(form, btn, "/api/auth/2fa/begin", { password: form.find(".as-pw").val() }, tfScan);
            });
    }

    function tfScan(d) {
        var key = String(d.secret).replace(/(.{4})/g, "$1 ").trim();
        var form = tfForm("<h4 class=\"zx-subhead\">" + esc(t("Step 2 of 3: scan and confirm")) + "</h4>" +
            "<p>" + esc(t("In the app, choose to add an account and scan this code with the phone camera.")) + "</p>" +
            '<img class="as-qr" alt="' + esc(t("QR code for the authenticator app")) + '" width="240" height="240">' +
            "<p>" + esc(t("Cannot scan it? Choose to enter a key by hand in the app and type this (time based):")) + "</p>" +
            '<p class="as-key" data-i18n-skip></p>' +
            '<div class="zx-field"><label class="zx-field__label" for="asTfCode">' + esc(t("The 6-digit code the app now shows")) + '</label><input class="zx-input as-code" id="asTfCode" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7"></div>' +
            errLine() + buttons("enable", t("Turn on")), function (form, btn) {
                send(form, btn, "/api/auth/2fa/enable", { code: form.find(".as-code").val() }, function (r) {
                    tfCodes(r.recovery, t("Step 3 of 3: save your recovery codes"), t("Two-step sign-in is on. Your other sign-ins were ended."));
                });
            });
        form.find(".as-qr").attr("src", d.qr);
        form.find(".as-key").text(key);
    }

    function tfCodes(codes, title, note) {
        var text = "Dunree " + t("recovery codes") + " (" + location.hostname + ")\n\n" + codes.join("\n") + "\n";
        var form = tfForm('<h4 class="zx-subhead">' + esc(title) + "</h4>" +
            "<p>" + esc(t("Each code works once instead of the app, for when your phone is lost or broken. They are shown only now. Keep them somewhere safe, not only on that phone.")) + "</p>" +
            '<ul class="as-codes" data-i18n-skip>' + codes.map(function (c) { return "<li>" + esc(c) + "</li>"; }).join("") + "</ul>" +
            '<div class="as-buttons"><button type="button" class="zx-btn zx-btn--secondary" data-copy><i class="copy icon" aria-hidden="true"></i> ' + esc(t("Copy")) + '</button> <button type="button" class="zx-btn zx-btn--secondary" data-download><i class="download icon" aria-hidden="true"></i> ' + esc(t("Download")) + "</button></div>" +
            '<p class="zx-help as-copied" role="status"></p>' +
            '<label class="as-check"><input type="checkbox" class="as-saved"> ' + esc(t("I saved these codes")) + "</label>" +
            '<div class="as-buttons"><button type="submit" class="zx-btn zx-btn--primary" data-go="done" disabled>' + esc(t("Done")) + "</button></div>", function () { tfLoad(note); });
        form.on("change", ".as-saved", function () { form.find("[data-go]").prop("disabled", !this.checked); });
        form.on("click", "[data-copy]", function () {
            var said = function (ok) { form.find(".as-copied").text(ok ? t("Copied.") : t("Copying did not work. Select the codes and copy them, or download them.")); };
            if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(function () { said(true); }, function () { said(false); }); return; }
            var area = $("<textarea>").val(text).appendTo("body").trigger("select"), ok = false;
            try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
            area.remove(); said(ok);
        });
        form.on("click", "[data-download]", function () {
            var a = document.createElement("a");
            a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
            a.download = "dunree-recovery-codes.txt";
            document.body.appendChild(a); a.click(); a.remove();
            setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
        });
    }

    function tfPasswordStep(title, text, label, cls, url, done) {
        tfForm('<h4 class="zx-subhead">' + esc(title) + "</h4><p>" + esc(text) + "</p>" + passwordField("asTfPw") + errLine() + buttons("ok", label, cls), function (form, btn) {
            send(form, btn, url, { password: form.find(".as-pw").val() }, done);
        });
    }

    tfBody.on("click", "[data-start]", function () {
        var what = this.getAttribute("data-start");
        if (what === "setup") { tfSetup(); }
        if (what === "recovery") {
            tfPasswordStep(t("New recovery codes"), t("The old recovery codes stop working."), t("Make new codes"), "zx-btn--primary", "/api/auth/2fa/recovery", function (r) {
                tfCodes(r.recovery, t("Your new recovery codes"), t("New recovery codes are in effect."));
            });
        }
        if (what === "disable") {
            tfPasswordStep(t("Turn off two-step sign-in"), t("After this your password alone signs you in. Your other sign-ins are ended."), t("Turn off"), "zx-btn--danger", "/api/auth/2fa/disable", function () {
                tfLoad(t("Two-step sign-in is off."));
            });
        }
    });

    /* ---------------- HTTPS for this interface ---------------- */
    var web = $("#asHttps"), webBody = $("#asWebBody"), webBadge = $("#asWebBadge"), webInfo = null, isViewer = false;

    function address(proto, port) {
        var host = location.hostname;
        return proto + "//" + host + (port && !(proto === "https:" && port === "443") && !(proto === "http:" && port === "80") ? ":" + port : "") + "/";
    }

    function webLoad() {
        $.ajax({ url: "/api/webui/https", dataType: "json", cache: false }).done(function (v) {
            webInfo = v;
            web.prop("hidden", false);
            var on = v.Mode !== "off";
            webBadge.attr("class", "zx-badge zx-badge--dot " + (on ? "zx-badge--ok" : "zx-badge--warn")).text(on ? t("On") : t("Off"));
            var h = "";
            if (on) {
                h += "<p>" + esc(t("This control panel is served over HTTPS: passwords and sessions are encrypted on the way.")) + "</p>";
            } else {
                h += '<div class="zx-callout zx-callout--warning"><span class="zx-callout__icon" aria-hidden="true"><i class="unlock icon"></i></span><div class="zx-callout__body">' +
                    esc(v.Loopback ? t("This control panel uses plain HTTP, but it only answers on the server itself.") : t("This control panel uses plain HTTP. Anyone on the network path can read your password and take over your session.")) + "</div></div>";
            }
            if (v.Source === "flag") {
                h += '<p class="zx-help">' + esc(tf("This is set by the start parameter -webui_tls={0}, which wins over this page. To change it, edit how Dunree is started (service file, Docker settings or command line).", v.Mode)) + "</p>";
            } else if (!isViewer && v.Mode !== "custom") {
                h += '<div class="as-buttons">' + (on ? '<button type="button" class="zx-btn zx-btn--secondary" data-web="off">' + esc(t("Turn HTTPS off")) + "</button>"
                    : '<button type="button" class="zx-btn zx-btn--primary" data-web="auto"><i class="lock icon" aria-hidden="true"></i> ' + esc(t("Turn on HTTPS")) + "</button>") + "</div>";
            }
            webBody.html(h);
        }).fail(function () { web.prop("hidden", true); });
    }

    function webWizard(mode) {
        var v = webInfo, on = mode === "auto", url = address(on ? "https:" : "http:", v.Port), list = [];
        list.push(tf("The address becomes {0}. Update your bookmarks and scripts.", url));
        if (on) {
            list.push(t("Dunree makes its own certificate, so the browser warns once that the connection is not private. That is expected: choose Advanced, then continue to the site. To get rid of the warning, install the Dunree certificate on your devices (see Help, install as an app)."));
        } else {
            list.push(t("Your password will cross the network unencrypted. If you cannot sign in afterwards, clear the cookies of this site in the browser."));
        }
        if (v.RulesToAdmin.length) {
            list.push(tf("These proxy rules lead to this control panel. Change their upstream to {0} (and for HTTPS tell the rule not to verify the certificate): {1}", on ? "https" : "http", v.RulesToAdmin.join(", ")));
        } else {
            list.push(t("Any proxy rule or other reverse proxy that leads to this control panel must be changed to the new address."));
        }
        if (v.ClusterRole) { list.push(t("This server is part of a cluster or Fleet. Change its address on the other servers too, otherwise they stop syncing.")); }
        if (v.FleetPort) { list.push(t("The separate Fleet port changes in the same way.")); }
        list.push(t("Uptime monitors and health checks that call this address need the new one."));
        if (v.Windows) { list.push(t("On Windows, Dunree comes back by itself only when it runs as a service. Otherwise start it again yourself.")); }
        if (location.port !== v.Port && !(location.port === "" && (v.Port === "80" || v.Port === "443"))) {
            list.push(t("You are reaching this page through another address (a proxy or a published port). Check that it can follow this change before you continue."));
        }
        var form = $('<form novalidate><h4 class="zx-subhead">' + esc(on ? t("Before you turn on HTTPS") : t("Before you turn HTTPS off")) + "</h4>" +
            '<ul class="as-list">' + list.map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + "</ul>" +
            "<p>" + esc(t("Dunree restarts to apply this. Sites are unavailable for a few seconds. You can undo it on this page.")) + "</p>" +
            '<label class="as-check"><input type="checkbox" class="as-read"> ' + esc(t("I have read this")) + "</label>" +
            (tf2.prop("hidden") ? "" : passwordField("asWebPw")) + errLine() +
            buttons("ok", on ? t("Turn on and restart") : t("Turn off and restart")) + "</form>");
        form.find("[data-go]").prop("disabled", true);
        form.on("change", ".as-read", function () { form.find("[data-go]").prop("disabled", !this.checked); });
        form.on("click", "[data-cancel]", webLoad);
        form.on("submit", function (e) {
            e.preventDefault();
            if (!form.find(".as-read").prop("checked")) { return; }
            send(form, form.find("[data-go]"), "/api/webui/https/set", { mode: mode, password: form.find(".as-pw").val() || "" }, function () {
                webBody.html('<div class="zx-callout zx-callout--info" role="status"><span class="zx-callout__icon" aria-hidden="true"><i class="sync icon"></i></span><div class="zx-callout__body">' +
                    "<p>" + esc(t("Saved. Dunree is restarting. Wait about 20 seconds, then open the new address:")) + "</p>" +
                    '<p><a class="as-newurl" data-i18n-skip></a></p>' + (on ? "<p>" + esc(t("The browser warns about the certificate the first time. Choose Advanced, then continue.")) + "</p>" : "") + "</div></div>");
                webBody.find(".as-newurl").attr("href", url).text(url);
            });
        });
        webBody.empty().append(form);
    }
    webBody.on("click", "[data-web]", function () { webWizard(this.getAttribute("data-web")); });

    window.ZxAccountSecurity = {
        refresh: function () {
            //a form half filled in is not thrown away by switching sections
            if (!tfBody.find("form").length) { tfLoad(); }
            if (!webBody.find("form, .as-newurl").length) {
                $.ajax({ url: "/api/auth/role", dataType: "json", cache: false }).always(function (role) { isViewer = role === "viewer"; webLoad(); });
            }
        }
    };
})();
