/*
    The rate limit new sites start with (window.ZxRateDefault): the dialog behind "Rate limit defaults" on
    the Sites page, and the value the new site forms start on. Sites that exist are never changed here.
*/
(function () {
    "use strict";
    if (window.ZxRateDefault) { return; }

    function load(done) {
        $.getJSON("./api/proxy/ratelimit/default").done(function (d) { if (d && !d.error) { done(d); } });
    }

    function open() {
        load(function (d) { $.getJSON("./api/proxy/ratelimit/local").done(function (own) { show(d, own || {}); }); });
    }

    function show(d, own) {
            var body = $('<div class="zx-ratedef"></div>');
            function field(label, control) {
                return $('<div class="zx-field"></div>').append($('<label class="zx-field__label"></label>').attr("for", control.attr("id")).text(label), control);
            }
            var on = $('<input type="checkbox" class="zx-switch" role="switch" id="zxRdOn">').prop("checked", d.Enabled);
            var rate = $('<input type="number" class="zx-input" id="zxRdRate" min="1" max="1000000">').val(d.Rate);
            var burst = $('<input type="number" class="zx-input" id="zxRdBurst" min="0" max="10000000">').val(d.Burst);
            var mode = $('<select class="zx-select" id="zxRdMode"></select>').append(
                $('<option value=""></option>').text(t("Refuse it (error 429)")),
                $('<option value="slow"></option>').text(t("Slow it down and let it through"))).val(d.Mode);
            function toggle(title, help, box) {
                var text = $('<span class="zx-toggle-row__text"></span>').append($('<span class="zx-toggle-row__title"></span>').text(title));
                if (help) { text.append($('<span class="zx-help"></span>').text(help)); }
                return $('<label class="zx-toggle-row"></label>').append(text, box);
            }
            var lan = $('<input type="checkbox" class="zx-switch" role="switch" id="zxRdLan">').prop("checked", !!own.enabled);
            var pub = $('<input type="checkbox" class="zx-switch" role="switch" id="zxRdPub">').prop("checked", !!own.publicip);
            body.append(toggle(t("Turn on for new sites"), "", on),
                field(t("Requests per second"), rate), field(t("Burst (0 = same as the rate)"), burst), field(t("When a visitor goes over the limit"), mode),
                toggle(t("My own network is never limited"), t("Applies to every site, at once."), lan),
                toggle(t("Also my own public address"), own.ownip ? tf("For computers at home that use a public site name. Your address is {0}.", own.ownip) : t("For computers at home that use a public site name."), pub),
                $('<p class="zx-help"></p>').text(t("Sites you already have do not change. To change them, tick them in the list, then choose Change and Rate limit.")));
            ZxUI.confirm({ title: t("Rate limit for new sites"), confirmLabel: t("Save"), body: body[0] }).then(function (yes) {
                if (!yes) { return; }
                $.cjax({
                    url: "/api/proxy/ratelimit/default", method: "POST",
                    data: { enabled: on.prop("checked"), rate: rate.val(), burst: burst.val() || 0, mode: mode.val() },
                    success: function (r) {
                        if (r && r.error) { msgbox(t(r.error), false, 6000); return; }
                        $.cjax({
                            url: "/api/proxy/ratelimit/local", method: "POST",
                            data: { enable: lan.prop("checked"), publicip: pub.prop("checked") },
                            success: function (r2) { if (r2 && r2.error) { msgbox(t(r2.error), false, 6000); } else { msgbox(t("Saved"), true); } },
                            error: function () { msgbox(t("The setting could not be saved"), false, 6000); }
                        });
                    },
                    error: function () { msgbox(t("The setting could not be saved"), false, 6000); }
                });
            });
    }

    window.ZxRateDefault = { open: open, load: load };
})();
