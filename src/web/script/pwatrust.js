/*
    Dunree "Make this app installable" (window.ZxPwaTrust).

    A phone or computer only runs the service worker (and so only installs Dunree as an app) when it trusts the
    certificate of the admin page. With -webui_tls auto that certificate is signed by the "Dunree local CA", and a device
    has to trust that CA once. This file builds the card that explains it in plain words:
      - why (one sentence), a Download certificate button for this device, a fingerprint to compare,
      - steps for Windows, Mac, Android, iPhone/iPad and Linux/Brave/Chrome (tabs),
      - "Check again", which tries to register the worker again and turns green when the device trusts Dunree,
      - what it means for two servers and the floating IP.
    The card is only shown when the page is NOT in a trusted secure context: the worker could not be registered (or the
    page is not a secure context) AND this server has a local CA. On first load, before the registration answered, nothing shows.
    Only the public certificate is downloaded (/api/webui/ca); the key never leaves the server.
*/
(function () {
    "use strict";
    var Z = window.ZxPwa;
    if (!Z || window.ZxPwaTrust) { return; }
    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function tf(s) { var a = Array.prototype.slice.call(arguments, 1); return t(s).replace(/\{(\d+)\}/g, function (m, n) { return a[+n] !== undefined ? a[+n] : m; }); }
    function N_(s) { return s; }
    function el(tag, cls, text) { var n = document.createElement(tag); if (cls) { n.className = cls; } if (text !== undefined) { n.textContent = text; } return n; }

    var info = null;          // GET /api/webui/trust
    var trusted = false;      // "Check again" registered the worker: this device trusts Dunree
    var checking = false;
    var lastCheckFailed = false;
    var ZT = window.ZxPwaTrust = {};

    /* ---------------------------------------------------------------- what is going on */
    function registrationAnswered() { return !!Z.regError || !!Z.registration || !window.isSecureContext || !("serviceWorker" in navigator); }
    ZT.info = function () { return info; };
    // true when the card is to be shown: this server has a local CA and the worker did not register
    ZT.needed = function () {
        if (trusted || Z.isStandalone() || !info || !info.hasCA || !Z.info || Z.info.WebUITLS !== "auto") { return false; }
        if (!registrationAnswered()) { return false; } // first load: nothing scary until the browser answered
        return !!Z.regError || !window.isSecureContext;
    };
    // true while the card has something to say (also the green "you can install" line right after a successful check)
    ZT.visible = function () { return ZT.needed() || trusted; };

    function platform() {
        var ua = navigator.userAgent || "";
        if (Z.isIOS()) { return "ios"; }
        if (/Android/i.test(ua)) { return "android"; }
        if (/Windows/i.test(ua)) { return "windows"; }
        if (/Mac/i.test(ua)) { return "mac"; }
        return "linux";
    }
    var FORMAT = { ios: "mobileconfig", android: "crt", windows: "cer", mac: "crt", linux: "pem" };
    var FILE = { mobileconfig: "dunree-local-ca.mobileconfig", crt: "dunree-local-ca.crt", cer: "dunree-local-ca.cer", pem: "dunree-local-ca.pem" };
    function dlUrl(fmt) { return "/api/webui/ca?format=" + fmt; }

    // Why an install is not offered even on a trusted address (one plain line), or "" when nothing is in the way
    ZT.reasonLine = function () {
        var ua = navigator.userAgent || "";
        if (Z.isIOS()) {
            return Z.isInAppBrowser() || /CriOS|FxiOS|EdgiOS|Brave/i.test(ua)
                ? t("iPhone: Safari is the most reliable. Open this page in Safari and use Share > Add to Home Screen. Chrome and Brave also work on iOS 16.4 and later (Share > Add to Home Screen).")
                : t("iPhone: use Share > Add to Home Screen. There is no Install button on an iPhone.");
        }
        if (!window.isSecureContext && location.protocol !== "https:") { return t("This address starts with http, which a browser never installs. Open Dunree through its https address."); }
        if (/Firefox/i.test(ua) && !/Android/i.test(ua)) { return t("Firefox on a computer cannot install web apps. Use Brave, Chrome or Edge, or add a shortcut."); }
        return "";
    };

    /* ---------------------------------------------------------------- re-test */
    ZT.recheck = function () {
        if (checking) { return Promise.resolve(trusted); }
        checking = true; lastCheckFailed = false; Z.notify();
        var done = function (ok) { checking = false; trusted = ok; lastCheckFailed = !ok; Z.notify(); return ok; };
        if (!("serviceWorker" in navigator) || !window.isSecureContext) { return Promise.resolve(done(false)); }
        return navigator.serviceWorker.register("/sw.js", { scope: "/", updateViaCache: "none" }).then(function (reg) {
            Z.registration = reg; Z.regError = null;
            return done(true);
        }, function (e) {
            Z.regError = String(e && e.message || e);
            return done(false);
        });
    };

    /* ---------------------------------------------------------------- the pieces of the card */
    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) { return navigator.clipboard.writeText(text); }
        return new Promise(function (resolve, reject) {
            var ta = el("textarea"); ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
            document.body.appendChild(ta); ta.select();
            try { document.execCommand("copy") ? resolve() : reject(new Error("copy")); } catch (e) { reject(e); }
            ta.remove();
        });
    }
    function downloadButton(fmt, label, primary) {
        var a = el("a", "zx-btn " + (primary ? "zx-btn--primary" : "zx-btn--secondary") + " zx-trust__dl", label);
        a.href = dlUrl(fmt);
        if (fmt !== "mobileconfig") { a.setAttribute("download", FILE[fmt]); } // a profile must be opened by Safari, not saved as a file
        a.setAttribute("data-format", fmt);
        return a;
    }
    function stepList(items) {
        var ol = el("ol", "zx-pwa-steps");
        items.forEach(function (s, i) {
            var li = el("li", "zx-pwa-steps__item");
            li.appendChild(el("span", "zx-pwa-steps__n", String(i + 1)));
            var tx = el("span", "zx-pwa-steps__t");
            if (typeof s === "string") { tx.textContent = s; } else { tx.appendChild(s); }
            li.appendChild(tx);
            ol.appendChild(li);
        });
        return ol;
    }
    function code(text) { var c = el("code", "zx-trust__code", text); return c; }

    // Steps per device. Menu names are the ones the systems use; the file name is always dunree-local-ca.*
    function stepsFor(id) {
        switch (id) {
            case "windows": return [
                t("Press the download button above. A file called dunree-local-ca.cer is saved."),
                t("Double-click the file and choose Open, then Install Certificate."),
                t("Choose Current User and press Next."),
                t("Choose Place all certificates in the following store, then press Browse."),
                t("Pick Trusted Root Certification Authorities and press OK, then Next and Finish."),
                t("Windows asks a security question about Dunree local CA. Press Yes."),
                t("Close every browser window, open Dunree again and press Check again below.")
            ];
            case "mac": return [
                t("Press the download button above. A file called dunree-local-ca.crt is saved."),
                t("Double-click the file. Keychain Access opens. Choose the keychain login and press Add."),
                t("In Keychain Access open Certificates, then double-click Dunree local CA and open the Trust section."),
                t("Next to When using this certificate choose Always Trust. Close the window and enter your Mac password."),
                t("Quit the browser completely (Command-Q), open Dunree again and press Check again below.")
            ];
            case "android": return [
                t("Tap the download button above. A file called dunree-local-ca.crt is saved in Downloads."),
                t("If Android asks you to set a screen lock first, do that. Android will not install a certificate without one."),
                t("Open Settings and search for CA certificate. It is under Security > Encryption & credentials > Install a certificate > CA certificate (on some phones: Security & privacy > More security & privacy). On a Samsung phone: Security and privacy > More security settings > Install from device storage > CA certificate."),
                t("Android warns that your data may be at risk. Tap Install anyway, then choose the file dunree-local-ca.crt."),
                t("Close Brave or Chrome from the list of recent apps, open Dunree again and tap Check again below.")
            ];
            case "ios": return [
                t("Open this page in Safari. Tap the download button above and tap Allow when asked to download a configuration profile."),
                t("Open Settings. At the top tap Profile Downloaded, then Install (top right), enter your passcode and tap Install twice more, then Done."),
                t("Open Settings > General > About > Certificate Trust Settings. Under Enable full trust for root certificates switch on Dunree local CA and tap Continue. Without this step the iPhone still does not trust it."),
                t("Go back to Safari and open Dunree again. Tap Share, then Add to Home Screen.")
            ];
            default: return [
                t("Press the download button above. A file called dunree-local-ca.pem is saved."),
                t("Open the browser Settings > Privacy and security > Security > Manage certificates (Brave: the same place). In the window that opens choose the Authorities tab and press Import. Menu names differ a little between versions."),
                t("Pick dunree-local-ca.pem, tick Trust this certificate for identifying websites and press OK. If your browser has no such window, use the terminal line below."),
                t("Close every browser window, open Dunree again and press Check again below.")
            ];
        }
    }
    var TABS = [
        ["windows", N_("Windows")], ["mac", N_("Mac")], ["android", N_("Android")], ["ios", N_("iPhone / iPad")], ["linux", N_("Linux / Brave / Chrome")]
    ];

    function twoServers() {
        if (!info) { return null; }
        var fip = info.floatingIP;
        if (!fip && info.role === "standalone") { return null; }
        var box = el("div", "zx-trust__servers");
        box.appendChild(el("h4", "zx-trust__h", t("Two servers and the floating IP")));
        var p;
        if (info.caShared) {
            p = tf("Both servers share one certificate authority, so you trust it once and it works for each server{0}. The fingerprint below is the same on both.", fip ? " " + tf("and for the floating IP {0}", fip) : "");
        } else if (info.role !== "standalone") {
            p = t("Each server keeps its own certificate authority (the main server is set to keep its own), so trust it on each server: open the other server's Dunree page and do these steps there too. The floating IP shows whichever server holds it at that moment, so trust both.");
        } else {
            p = fip ? tf("This certificate also covers the floating IP {0}. When you link a second server in Cluster / HA, it takes over this certificate authority, so one trust covers both.", fip) : "";
        }
        box.appendChild(el("p", "zx-trust__text", p));
        return box;
    }

    /* ---------------------------------------------------------------- the card */
    // Builds the card. The returned element updates itself when the state changes (it stops once it is taken out of the page).
    ZT.build = function () {
        var root = el("section", "zx-trust");
        root.setAttribute("aria-label", t("Make this app installable"));
        var status = el("div", "zx-trust__status"); status.setAttribute("role", "status"); status.setAttribute("aria-live", "polite");
        var body = el("div", "zx-trust__body");
        root.appendChild(status); root.appendChild(body);
        var expert = el("details", "zx-trust__expert");
        var built2 = false;
        function buildExpert() {
            if (built2 || !info) { return; }
            built2 = true;
            if (info.role === "follower" && info.caShared) { return; } // the main server owns the certificate
            expert.appendChild(el("summary", "zx-trust__hint", t("For experts: replace the trust certificate")));
            expert.appendChild(el("p", "zx-trust__hint", t("Do this only if the certificate may have been copied by someone else, or a server that had it was thrown away. It makes a new one and destroys the old key. Every device has to trust the new one again, with the steps above.")));
            var rb = el("button", "zx-btn zx-btn--secondary zx-btn--sm", t("Replace the trust certificate")); rb.type = "button";
            var msg = el("p", "zx-trust__hint"); msg.setAttribute("role", "status");
            rb.addEventListener("click", function () {
                var go = function () {
                    $.cjax({ method: "POST", url: "/api/webui/ca/replace", success: function (d) {
                        if (d && d.error) { msg.textContent = d.error; return; }
                        msg.textContent = t("Done. Reloading...");
                        setTimeout(function () { location.reload(); }, 1200);
                    }, error: function () { msg.textContent = t("It did not work. Try again."); } });
                };
                if (window.ZxUI && ZxUI.confirm) {
                    ZxUI.confirm({ title: t("Replace the trust certificate?"), message: t("Devices that trust the old one will stop trusting this server until you trust the new one."), confirmLabel: t("Replace"), danger: true }).then(function (r) { if (r) { go(); } });
                } else if (window.confirm(t("Replace the trust certificate? Devices have to trust the new one again."))) { go(); }
            });
            expert.appendChild(rb); expert.appendChild(msg);
        }
        root.appendChild(expert);
        var plat = platform();
        var activeTab = plat;

        function buildBody() {
            body.textContent = "";
            body.appendChild(el("p", "zx-trust__text", t("Your browser does not trust this server yet, so it will not install it as an app. Trust it once on each device. It takes about a minute.")));

            // 1. download
            var s1 = el("div", "zx-trust__step");
            s1.appendChild(el("h4", "zx-trust__h", t("1. Download the certificate")));
            var row = el("div", "zx-trust__row");
            var primaryFmt = FORMAT[plat];
            row.appendChild(downloadButton(primaryFmt, t("Download certificate"), true));
            s1.appendChild(row);
            s1.appendChild(el("p", "zx-trust__hint", t("It is only the public part. It cannot be used to log in to anything.")));
            var fp = el("div", "zx-trust__fp");
            fp.appendChild(el("span", "zx-trust__fp-label", t("For experts: the fingerprint (SHA-256) of this certificate. Your device usually shows no fingerprint to compare (Windows shows a different, SHA-1 one), so there is nothing to match.")));
            var fpRow = el("div", "zx-trust__row");
            var fpv = el("code", "zx-trust__fp-value", info.caFingerprint || ""); fpv.setAttribute("data-fingerprint", "");
            var cp = el("button", "zx-btn zx-btn--ghost zx-btn--sm zx-trust__copy", t("Copy")); cp.type = "button";
            cp.addEventListener("click", function () {
                copyText(info.caFingerprint || "").then(function () { cp.textContent = t("Copied"); }, function () { cp.textContent = t("Select and copy it by hand"); });
                setTimeout(function () { cp.textContent = t("Copy"); }, 2500);
            });
            fpRow.appendChild(fpv); fpRow.appendChild(cp);
            fp.appendChild(fpRow);
            s1.appendChild(fp);
            body.appendChild(s1);

            // 2. trust it (tabs)
            var s2 = el("div", "zx-trust__step");
            s2.appendChild(el("h4", "zx-trust__h", t("2. Trust it on this device")));
            var tabs = el("div", "zx-tabs zx-trust__tabs"); tabs.setAttribute("role", "tablist"); tabs.setAttribute("aria-label", t("Your device"));
            var panels = el("div", "zx-trust__panels");
            var btns = {}, pans = {};
            TABS.forEach(function (tb) {
                var b = el("button", "zx-tab zx-trust__tab", t(tb[1])); b.type = "button";
                b.setAttribute("role", "tab"); b.id = "zxTrustTab-" + tb[0]; b.setAttribute("aria-controls", "zxTrustPanel-" + tb[0]);
                var pn = el("div", "zx-trust__panel"); pn.setAttribute("role", "tabpanel"); pn.id = "zxTrustPanel-" + tb[0]; pn.setAttribute("aria-labelledby", b.id);
                var fmt = FORMAT[tb[0]];
                if (fmt !== primaryFmt || tb[0] !== plat) {
                    var drow = el("div", "zx-trust__row");
                    drow.appendChild(downloadButton(fmt, tf("Download the {1} file for {0}", t(tb[1]), "." + fmt), false));
                    pn.appendChild(drow);
                }
                pn.appendChild(stepList(stepsFor(tb[0])));
                if (tb[0] === "linux") {
                    var alt = el("p", "zx-trust__hint");
                    alt.appendChild(document.createTextNode(t("In a terminal instead (certutil comes with libnss3-tools). Newer Chrome and Brave keep their list in the first folder, older ones in the second; run the line for the folder that exists, and close the browser first:") + " "));
                    alt.appendChild(code('certutil -d sql:$HOME/.local/share/pki/nssdb -A -t "C,," -n "Dunree local CA" -i dunree-local-ca.pem'));
                    alt.appendChild(document.createTextNode(" "));
                    alt.appendChild(code('certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Dunree local CA" -i dunree-local-ca.pem'));
                    alt.appendChild(document.createTextNode(" " + t("A browser installed as a Snap or Flatpak keeps its own list, so use the Manage certificates window there.")));
                    pn.appendChild(alt);
                }
                if (tb[0] === "ios") { pn.appendChild(el("p", "zx-trust__hint", t("Safari is the most reliable on an iPhone. Chrome and Brave can also add Dunree to the Home Screen (Share > Add to Home Screen) on iOS 16.4 and later."))); }
                btns[tb[0]] = b; pans[tb[0]] = pn;
                b.addEventListener("click", function () { select(tb[0], true); });
                b.addEventListener("keydown", function (ev) {
                    var i = TABS.findIndex(function (x) { return x[0] === tb[0]; }), n = -1;
                    if (ev.key === "ArrowRight") { n = (i + 1) % TABS.length; } else if (ev.key === "ArrowLeft") { n = (i + TABS.length - 1) % TABS.length; } else if (ev.key === "Home") { n = 0; } else if (ev.key === "End") { n = TABS.length - 1; }
                    if (n >= 0) { ev.preventDefault(); select(TABS[n][0], true); }
                });
                tabs.appendChild(b); panels.appendChild(pn);
            });
            function select(id, focus) {
                activeTab = id;
                TABS.forEach(function (tb) {
                    var on = tb[0] === id;
                    btns[tb[0]].setAttribute("aria-selected", on ? "true" : "false");
                    btns[tb[0]].tabIndex = on ? 0 : -1;
                    btns[tb[0]].classList.toggle("is-active", on);
                    pans[tb[0]].hidden = !on;
                });
                if (focus) { btns[id].focus(); }
            }
            s2.appendChild(tabs); s2.appendChild(panels);
            body.appendChild(s2);
            select(activeTab, false);

            // 3. check
            var s3 = el("div", "zx-trust__step");
            s3.appendChild(el("h4", "zx-trust__h", t("3. Check again")));
            var crow = el("div", "zx-trust__row");
            var chk = el("button", "zx-btn zx-btn--primary zx-trust__check", t("Check again")); chk.type = "button";
            chk.addEventListener("click", function () { ZT.recheck(); });
            crow.appendChild(chk);
            s3.appendChild(crow);
            body.appendChild(s3);

            var two = twoServers();
            if (two) { body.appendChild(two); }
            if (info.addresses && info.addresses.length) {
                body.appendChild(el("p", "zx-trust__hint", tf("This server's certificate is valid for: {0}", info.addresses.join(", "))));
            }
        }

        function buildStatus() {
            status.textContent = "";
            status.className = "zx-trust__status";
            if (trusted) {
                status.classList.add("is-ok");
                status.appendChild(el("strong", "zx-trust__ok", t("This device trusts Dunree - you can install the app now.")));
                var acts = el("div", "zx-trust__row");
                if (Z.canPrompt()) {
                    var ib = el("button", "zx-btn zx-btn--primary", t("Install app")); ib.type = "button";
                    ib.addEventListener("click", function () { Z.promptInstall(); });
                    acts.appendChild(ib);
                }
                if (acts.children.length) { status.appendChild(acts); }
                var why = ZT.reasonLine();
                status.appendChild(el("p", "zx-trust__hint", why || t("If no Install button shows up, open the browser menu and choose Install app (or Add to Home screen).")));
                return;
            }
            if (checking) {
                status.classList.add("is-checking");
                status.appendChild(el("span", "zx-trust__checking", t("Checking...")));
                return;
            }
            if (lastCheckFailed) {
                status.classList.add("is-warn");
                status.appendChild(el("span", "zx-trust__fail", t("Not trusted yet. Close the browser completely, open Dunree again and press Check again. On an iPhone make sure full trust is switched on. On Linux, see the Linux tab: your browser may keep its certificate list in another place.")));
            }
            var why2 = ZT.reasonLine();
            if (why2) { status.appendChild(el("p", "zx-trust__reason", why2)); }
        }

        var built = false, everConnected = false;
        function update() {
            if (root.isConnected) { everConnected = true; }
            if (everConnected && !root.isConnected) { return false; } // taken out of the page: stop listening
            var show = ZT.visible();
            root.hidden = !show;
            if (!show) { return; }
            if (!built || !body.firstChild) { buildBody(); built = true; }
            buildExpert();
            body.hidden = trusted; // after a green check the long instructions are done
            buildStatus();
        }
        Z.onChange(update);
        update();
        return root;
    };

    // The card in a side sheet (from the install card)
    ZT.openSheet = function () {
        if (!window.ZxUI || !ZxUI.drawer) { return; }
        var drw = ZxUI.drawer({ title: t("Make this app installable") });
        drw.body.appendChild(ZT.build());
    };

    /* ---------------------------------------------------------------- start */
    function load() {
        fetch("/api/webui/trust", { credentials: "same-origin", cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
            info = j && j.hasCA !== undefined ? j : null;
            Z.notify();
        }).catch(function () { info = null; /* not logged in, or an older server: no card */ });
    }
    // after the page info answered (that is when the worker registration starts) and the person is logged in
    var started = false;
    Z.onChange(function () { if (!started && Z.info) { started = true; load(); } });
    if (Z.info) { started = true; load(); }
})();
