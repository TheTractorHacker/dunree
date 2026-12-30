/*
    Dunree admin UI - built-in help (window.ZxHelp)

    ONE SOURCE: the guides are the markdown files in web/help/*.md (copied word for word to docs/guides/ so GitHub
    readers see the same text; a Go test keeps both in step). This file reads them, shows them safely and offers:

      <button type="button" class="zx-helpbtn" data-help="rate-limiting#burst" aria-label="What does burst mean?">?</button>
          a small "?" button: a click opens the section marked  <!-- topic: burst -->  of that guide, as a popover on a
          computer and as a sheet at the bottom of a phone. "Read the full guide" opens the Help page there.
      ZxHelp.button("rate-limiting#burst", "What does burst mean?")      the same button, built in code
      ZxHelp.openGuide("rate-limiting", "burst")                         open the Help page (hash #help/rate-limiting.burst)
      ZxHelp.GUIDES, ZxHelp.guide(id) (Promise of {title, summary, blocks}), ZxHelp.search(q) (Promise of results)

    Safety: markdown is turned into DOM nodes with createElement / textContent only. There is no innerHTML, raw HTML in
    a guide is shown as text, and a link is followed only when it is http(s) or points at another guide.

    Translation: every heading, paragraph, list item, quote and table cell is looked up as a whole (raw markdown text,
    whitespace collapsed) with t(); tools/i18n/extract.py reads the same blocks, so en.json holds them.
    ZxHelp.keys(md) lists the keys of a guide (used by the smoke test to prove both sides agree).
*/
(function () {
    "use strict";
    if (window.ZxHelp) { return; }

    // The guides, in the order of the Help page. Title and summary come from the markdown (first heading, first paragraph).
    var GUIDES = [
        { id: "game-servers", icon: "gamepad", cat: "Network", kw: "game server minecraft bedrock java valheim terraria rust counter-strike factorio tcp udp port players statistics proxy protocol stream" },
        { id: "dns-cleanup", icon: "eraser", cat: "Network", kw: "dns cleanup delete remove records cloudflare trash restore archive unused cname zone token" },
        { id: "rate-limiting", icon: "tachometer alternate", cat: "Security", kw: "rate limit burst requests per second 429 too many requests token bucket dry run page load" },
        { id: "netbird-and-streaming-apps", icon: "random", cat: "Network", kw: "netbird vpn wireguard mesh streaming grpc websocket relay signal management phone mobile data exempt never rate limit roaming" },
        { id: "burst-traffic", icon: "chart bar outline", cat: "Security", kw: "burst analytics chart peak p95 busiest visitor refused 429 suggestion tune" },
        { id: "cluster-and-floating-ip", icon: "server", cat: "Network", kw: "cluster follower primary floating ip vip keepalived high availability failover backup" },
        { id: "install-as-an-app", icon: "download", cat: "Start here", kw: "install app pwa certificate trust phone home screen ca" },
        { id: "api-and-tokens", icon: "key", cat: "Automation", kw: "api token curl bearer rest automation script openapi" }
    ];

    function t(s) { return typeof window.t === "function" ? window.t(s) : s; }
    function norm(s) { return String(s).replace(/\s+/g, " ").trim(); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) { e.className = cls; } if (text !== undefined) { e.textContent = text; } return e; }
    function guideById(id) { for (var i = 0; i < GUIDES.length; i++) { if (GUIDES[i].id === id) { return GUIDES[i]; } } return null; }

    /* ------------------------------------------------------------------ markdown (the small subset the guides use) */
    // Blocks: {t:"h", level, text, topic}, {t:"p", text}, {t:"ul"|"ol", items:[text]}, {t:"quote", text},
    //         {t:"code", text}, {t:"table", head:[text], rows:[[text]]}, {t:"hr"}.  tools/i18n/extract.py does the same split.
    function splitRow(line) {
        var s = line.trim();
        if (s.charAt(0) === "|") { s = s.slice(1); }
        if (s.charAt(s.length - 1) === "|") { s = s.slice(0, -1); }
        return s.split("|").map(function (c) { return norm(c); });
    }
    function parse(md) {
        var lines = String(md).replace(/\r/g, "").split("\n"), blocks = [], i = 0;
        function startsBlock(l) {
            return /^(#{1,4}\s|!\[|\x60\x60\x60|>|\s*[-*]\s+|\s*\d+\.\s+|---+\s*$|<!--)/.test(l) || (/^\s*\|/.test(l));
        }
        while (i < lines.length) {
            var l = lines[i], m;
            if (!l.trim()) { i++; continue; }
            if (/^\x60\x60\x60/.test(l)) {
                var code = []; i++;
                while (i < lines.length && !/^\x60\x60\x60/.test(lines[i])) { code.push(lines[i]); i++; }
                i++;
                blocks.push({ t: "code", text: code.join("\n") });
                continue;
            }
            if ((m = /^<!--\s*topic:\s*([a-z0-9-]+)\s*-->\s*$/.exec(l))) {
                for (var k = blocks.length - 1; k >= 0; k--) { if (blocks[k].t === "h") { blocks[k].topic = m[1]; break; } }
                i++; continue;
            }
            if (/^<!--/.test(l)) { while (i < lines.length && lines[i].indexOf("-->") < 0) { i++; } i++; continue; }
            if ((m = /^(#{1,4})\s+(.*?)\s*#*\s*$/.exec(l))) { blocks.push({ t: "h", level: m[1].length, text: norm(m[2]) }); i++; continue; }
            // a screenshot on its own line. Only pictures that ship with the guides (help/img/) are shown
            if ((m = /^!\[([^\]]+)\]\((img\/[a-z0-9-]+\.png)\)\s*$/.exec(l))) { blocks.push({ t: "img", text: norm(m[1]), src: m[2] }); i++; continue; }
            if (/^---+\s*$/.test(l)) { blocks.push({ t: "hr" }); i++; continue; }
            if (/^\s*\|/.test(l) && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1])) {
                var head = splitRow(l), rows = []; i += 2;
                while (i < lines.length && /^\s*\|/.test(lines[i])) { rows.push(splitRow(lines[i])); i++; }
                blocks.push({ t: "table", head: head, rows: rows });
                continue;
            }
            if (/^>/.test(l)) {
                var q = [];
                while (i < lines.length && /^>/.test(lines[i])) { q.push(lines[i].replace(/^>\s?/, "")); i++; }
                blocks.push({ t: "quote", text: norm(q.join(" ")) });
                continue;
            }
            if ((m = /^(\s*)([-*]|\d+\.)\s+(.*)$/.exec(l))) {
                var ordered = /\d/.test(m[2]), items = [];
                while (i < lines.length) {
                    var mm = /^(\s*)([-*]|\d+\.)\s+(.*)$/.exec(lines[i]);
                    if (mm && /\d/.test(mm[2]) === ordered) { items.push(mm[3]); i++; continue; }
                    if (mm || !lines[i].trim() || startsBlock(lines[i])) { break; }
                    items[items.length - 1] += " " + lines[i].trim(); i++;   // a wrapped list line
                }
                blocks.push({ t: ordered ? "ol" : "ul", items: items.map(norm) });
                continue;
            }
            var para = [];
            while (i < lines.length && lines[i].trim() && !startsBlock(lines[i])) { para.push(lines[i].trim()); i++; }
            if (!para.length) { para.push(l.trim()); i++; }
            blocks.push({ t: "p", text: norm(para.join(" ")) });
        }
        return blocks;
    }

    // every translatable string of a guide (what extract.py puts in en.json)
    function keys(md) {
        var out = [];
        parse(md).forEach(function (b) {
            if (b.t === "h" || b.t === "p" || b.t === "quote" || b.t === "img") { out.push(b.text); }
            else if (b.t === "ul" || b.t === "ol") { b.items.forEach(function (x) { out.push(x); }); }
            else if (b.t === "table") { b.head.concat.apply(b.head, b.rows).forEach(function (c) { out.push(c); }); }
        });
        return out.filter(function (s) { return !!s; });
    }

    /* ------------------------------------------------------------------ inline: code, **bold**, *italic*, [link](url) */
    var INLINE = /(\x60[^\x60]+\x60)|(\*\*[^*]+\*\*)|(\*[^*\s][^*]*\*)|(\[[^\]]+\]\([^)\s]+\))/g;
    function linkTarget(url) {
        var m;
        if (/^https?:\/\//i.test(url)) { return { kind: "web", url: url }; }
        if ((m = /^([a-z0-9-]+)\.md(?:#([a-z0-9-]+))?$/.exec(url)) && guideById(m[1])) { return { kind: "guide", id: m[1], topic: m[2] || "" }; }
        return null;
    }
    function inline(parent, text) {
        var last = 0, m, re = new RegExp(INLINE.source, "g");   // its own regex: the nested calls (bold, links) must not move this one's position
        while ((m = re.exec(text))) {
            if (m.index > last) { parent.appendChild(document.createTextNode(text.slice(last, m.index))); }
            var tok = m[0];
            if (m[1]) { parent.appendChild(el("code", "", tok.slice(1, -1))); }
            else if (m[2]) { var b = el("strong"); inline(b, tok.slice(2, -2)); parent.appendChild(b); }
            else if (m[3]) { var em = el("em"); inline(em, tok.slice(1, -1)); parent.appendChild(em); }
            else {
                var lm = /^\[([^\]]+)\]\(([^)\s]+)\)$/.exec(tok), tg = linkTarget(lm[2]);
                if (tg && tg.kind === "web") {
                    var a = el("a"); a.href = tg.url; a.target = "_blank"; a.rel = "noopener noreferrer"; inline(a, lm[1]); parent.appendChild(a);
                } else if (tg) {
                    var g = el("a"); g.href = "#help/" + tg.id + (tg.topic ? "." + tg.topic : "");
                    g.setAttribute("data-help-guide", tg.id); g.setAttribute("data-help-topic", tg.topic); inline(g, lm[1]); parent.appendChild(g);
                } else { inline(parent, lm[1]); }   // a link that leads nowhere in the app: the words only
            }
            last = m.index + tok.length;
        }
        if (last < text.length) { parent.appendChild(document.createTextNode(text.slice(last))); }
    }
    function tin(parent, text) { inline(parent, t(text)); }

    function slug(s) { return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""); }

    // blocks -> nodes appended to container. opts: skipTitle (drop the first h1), idPrefix, headingLevelShift
    function render(blocks, container, opts) {
        opts = opts || {};
        var first = true;
        blocks.forEach(function (b) {
            var node = null;
            if (b.t === "h") {
                if (b.level === 1 && opts.skipTitle && first) { first = false; return; }
                var lv = Math.min(5, b.level + (opts.shift || 0));
                node = el("h" + lv, "zx-help-h");
                tin(node, b.text);
                var idv = (opts.idPrefix || "help") + "-" + (b.topic || slug(b.text));
                node.id = idv;
                if (b.topic) { node.setAttribute("data-topic", b.topic); }
            } else if (b.t === "p") { node = el("p"); tin(node, b.text); }
            else if (b.t === "quote") { node = el("blockquote"); tin(node, b.text); }
            else if (b.t === "ul" || b.t === "ol") {
                node = el(b.t);
                b.items.forEach(function (x) { var li = el("li"); tin(li, x); node.appendChild(li); });
            } else if (b.t === "code") { node = el("pre"); node.appendChild(el("code", "", b.text)); node.setAttribute("data-i18n-skip", ""); node.tabIndex = 0; }
            else if (b.t === "img") {
                node = el("figure", "zx-help-shot");
                var link = el("a"), img = el("img"), cap = el("figcaption");
                link.href = "help/" + b.src; link.target = "_blank"; link.rel = "noopener";
                img.src = "help/" + b.src; img.alt = t(b.text); img.loading = "lazy";
                cap.textContent = t(b.text);
                link.appendChild(img); node.appendChild(link); node.appendChild(cap);
            }
            else if (b.t === "hr") { node = el("hr"); }
            else if (b.t === "table") {
                var wrap = el("div", "zx-help-tablewrap"), tb = el("table", "zx-help-table"), th = el("thead"), tr = el("tr");
                b.head.forEach(function (c) { var h = el("th"); h.scope = "col"; tin(h, c); tr.appendChild(h); });
                th.appendChild(tr); tb.appendChild(th);
                var body = el("tbody");
                b.rows.forEach(function (r) { var row = el("tr"); r.forEach(function (c) { var d = el("td"); tin(d, c); row.appendChild(d); }); body.appendChild(row); });
                tb.appendChild(body); wrap.appendChild(tb); node = wrap;
            }
            first = false;
            if (node) { container.appendChild(node); }
        });
    }

    /* ------------------------------------------------------------------ loading */
    var cache = {};
    function guide(id) {
        var g = guideById(id);
        if (!g) { return Promise.reject(new Error("unknown guide")); }
        if (!cache[id]) {
            cache[id] = fetch("help/" + id + ".md", { credentials: "same-origin", cache: "no-cache" }).then(function (r) {
                if (!r.ok) { throw new Error("HTTP " + r.status); }
                return r.text();
            }).then(function (md) {
                var blocks = parse(md), title = id, summary = "";
                for (var i = 0; i < blocks.length; i++) {
                    if (blocks[i].t === "h" && blocks[i].level === 1 && title === id) { title = blocks[i].text; }
                    else if (blocks[i].t === "p" && !summary) { summary = blocks[i].text; }
                }
                return { id: id, icon: g.icon, cat: g.cat, minutes: Math.max(1, Math.round(md.split(/\s+/).length / 200)), kw: g.kw, md: md, title: title, summary: summary, blocks: blocks };
            }).catch(function (e) { delete cache[id]; throw e; });
        }
        return cache[id];
    }
    // the blocks of one topic: from its heading up to the next heading
    function section(gd, topic) {
        var out = [], on = false, lvl = 0;
        for (var i = 0; i < gd.blocks.length; i++) {
            var b = gd.blocks[i];
            if (b.t === "h") {
                if (on) { break; }
                if (b.topic === topic) { on = true; lvl = b.level; out.push(b); }
                continue;
            }
            if (on) { out.push(b); }
        }
        return out;
    }
    // all sections of a guide as {heading, topic, blocks}
    function sections(gd) {
        var out = [], cur = null;
        gd.blocks.forEach(function (b) {
            if (b.t === "h" && b.level >= 2) { cur = { heading: b.text, topic: b.topic || slug(b.text), blocks: [] }; out.push(cur); }
            else if (cur) { cur.blocks.push(b); }
        });
        return out;
    }
    function plain(b) {
        if (b.text) { return b.text; }
        if (b.items) { return b.items.join(" "); }
        if (b.t === "table") { return b.head.join(" ") + " " + b.rows.map(function (r) { return r.join(" "); }).join(" "); }
        return "";
    }
    function stripMd(s) { return s.replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").replace(/[\x60*]/g, ""); }

    // search: every word of the query must be in the section (title, text, guide keywords), English or translated
    function search(q) {
        var words = norm(q).toLowerCase().split(" ").filter(function (w) { return w.length > 0; });
        if (!words.length) { return Promise.resolve([]); }
        return Promise.all(GUIDES.map(function (g) { return guide(g.id).catch(function () { return null; }); })).then(function (all) {
            var res = [];
            all.forEach(function (gd) {
                if (!gd) { return; }
                sections(gd).forEach(function (sec) {
                    var en = stripMd(sec.heading + " " + sec.blocks.map(plain).join(" "));
                    var tr = stripMd(t(sec.heading) + " " + sec.blocks.map(function (b) { return plain(b) ? t(plain(b)) : ""; }).join(" "));
                    var hay = (en + " " + tr + " " + gd.title + " " + t(gd.title) + " " + gd.kw).toLowerCase();
                    var score = 0;
                    for (var i = 0; i < words.length; i++) {
                        if (hay.indexOf(words[i]) < 0) { return; }
                        if ((sec.heading + " " + t(sec.heading)).toLowerCase().indexOf(words[i]) >= 0) { score += 3; }
                        if (gd.title.toLowerCase().indexOf(words[i]) >= 0) { score += 1; }
                    }
                    var first = "";
                    for (var j = 0; j < sec.blocks.length && !first; j++) { first = plain(sec.blocks[j]); }
                    res.push({ guide: gd.id, guideTitle: gd.title, topic: sec.topic, heading: sec.heading, snippet: stripMd(first), score: score });
                });
            });
            res.sort(function (a, b) { return b.score - a.score; });
            return res.slice(0, 30);
        });
    }

    /* ------------------------------------------------------------------ opening the Help page */
    function openGuide(id, topic) {
        var sub = id + (topic ? "." + topic : "");
        closePop(false);
        window.__zxSubRoute = { tab: "help", sub: sub };
        if (typeof window.openTabById === "function") {
            var cur = window.location.hash.replace(/^#/, "").split("/")[0];
            if (cur === "help" && window.jQuery) { window.jQuery(document).trigger("zx:subroute", ["help", sub]); }
            window.openTabById("help");
            if (cur !== "help") { window.location.hash = "help/" + sub; }
        } else { window.location.hash = "help/" + sub; }
    }
    function openApi() { if (typeof window.openTabById === "function") { window.openTabById("helpapi"); } else { window.location.hash = "helpapi"; } }

    document.addEventListener("click", function (e) {
        var a = e.target.closest && e.target.closest("a[data-help-guide]");
        if (a) { e.preventDefault(); openGuide(a.getAttribute("data-help-guide"), a.getAttribute("data-help-topic")); }
    });

    /* ------------------------------------------------------------------ the "?" popover / sheet */
    var pop = null, popBtn = null, backdrop = null;
    function isPhone() { return window.matchMedia ? window.matchMedia("(max-width: 748px)").matches : window.innerWidth <= 748; }
    function closePop(refocus) {
        if (pop) { pop.remove(); pop = null; }
        if (backdrop) { backdrop.remove(); backdrop = null; }
        if (popBtn) {
            popBtn.setAttribute("aria-expanded", "false");
            if (refocus && document.body.contains(popBtn)) { try { popBtn.focus(); } catch (e) { /* gone */ } }
            popBtn = null;
        }
        document.removeEventListener("keydown", onKey, true);
    }
    function onKey(e) {
        if (e.key === "Escape") { e.stopPropagation(); closePop(true); return; }
        if (e.key === "Tab" && pop) {   // keep the focus inside the open help
            var f = pop.querySelectorAll("a[href], button:not([disabled])");
            if (!f.length) { return; }
            var first = f[0], last = f[f.length - 1];
            if (e.shiftKey && (document.activeElement === first || document.activeElement === pop)) { e.preventDefault(); last.focus(); }
            else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
        }
    }
    function place() {
        if (!pop || !popBtn || pop.classList.contains("is-sheet")) { return; }
        var r = popBtn.getBoundingClientRect(), pw = pop.offsetWidth, ph = pop.offsetHeight, vw = window.innerWidth, vh = window.innerHeight;
        var left = Math.max(8, Math.min(r.left + r.width / 2 - pw / 2, vw - pw - 8));
        var top = r.bottom + 8;
        if (top + ph > vh - 8 && r.top - ph - 8 > 8) { top = r.top - ph - 8; }
        pop.style.left = left + "px";
        pop.style.top = Math.max(8, top) + "px";
    }
    function openPop(btn) {
        var ref = btn.getAttribute("data-help") || "", p = ref.split("#"), gid = p[0], topic = p[1] || "";
        var wasSame = popBtn === btn;
        closePop(false);
        if (wasSame) { return; }
        popBtn = btn;
        btn.setAttribute("aria-expanded", "true");
        var sheet = isPhone();
        pop = el("div", "zx-helppop" + (sheet ? " is-sheet" : ""));
        pop.setAttribute("role", "dialog");
        pop.setAttribute("aria-modal", sheet ? "true" : "false");
        pop.tabIndex = -1;
        if (sheet) { backdrop = el("div", "zx-helppop-backdrop"); backdrop.addEventListener("click", function () { closePop(true); }); document.body.appendChild(backdrop); }
        var body = el("div", "zx-helppop__body"), head = el("div", "zx-helppop__head"), title = el("div", "zx-helppop__title");
        var x = el("button", "zx-helppop__close"); x.type = "button"; x.setAttribute("aria-label", t("Close")); x.textContent = "×";
        x.addEventListener("click", function () { closePop(true); });
        head.appendChild(title); head.appendChild(x);
        pop.appendChild(head); pop.appendChild(body);
        body.textContent = t("Loading...");
        document.body.appendChild(pop);
        document.addEventListener("keydown", onKey, true);
        place();
        x.focus();
        guide(gid).then(function (gd) {
            if (pop === null || popBtn !== btn) { return; }
            var sec = section(gd, topic);
            body.textContent = "";
            if (!sec.length) { throw new Error("no topic"); }
            title.textContent = t(sec[0].text);
            pop.setAttribute("aria-label", t(sec[0].text));
            render(sec.slice(1), body, { idPrefix: "hp" });
            var more = el("a", "zx-helppop__more", t("Read the full guide"));
            more.href = "#help/" + gid + "." + topic;
            more.setAttribute("data-help-guide", gid); more.setAttribute("data-help-topic", topic);
            body.appendChild(more);
            place();
        }).catch(function () {
            if (pop === null || popBtn !== btn) { return; }
            body.textContent = t("This help text could not be loaded.");
        });
    }
    document.addEventListener("click", function (e) {
        var b = e.target.closest && e.target.closest(".zx-helpbtn");
        if (b) { e.preventDefault(); e.stopPropagation(); openPop(b); return; }
        if (pop && !(e.target.closest && e.target.closest(".zx-helppop"))) { closePop(false); }
    }, true);
    window.addEventListener("resize", function () { if (pop) { if (isPhone() !== pop.classList.contains("is-sheet")) { closePop(false); } else { place(); } } });
    window.addEventListener("scroll", function (e) { if (pop && !pop.classList.contains("is-sheet") && !(e.target && e.target.nodeType === 1 && pop.contains(e.target))) { closePop(false); } }, true);

    function button(ref, label) {
        var b = el("button", "zx-helpbtn", "?");
        b.type = "button"; b.setAttribute("data-help", ref); b.setAttribute("aria-expanded", "false"); b.setAttribute("aria-haspopup", "dialog");
        b.setAttribute("aria-label", label || t("Help"));
        return b;
    }
    // static buttons get aria-haspopup / aria-expanded when the page is ready
    function prep(root) {
        (root || document).querySelectorAll(".zx-helpbtn:not([aria-haspopup])").forEach(function (b) { b.setAttribute("aria-haspopup", "dialog"); b.setAttribute("aria-expanded", "false"); });
    }
    if (window.MutationObserver) { new MutationObserver(function () { prep(document); }).observe(document.documentElement, { childList: true, subtree: true }); }

    window.ZxHelp = { GUIDES: GUIDES, parse: parse, keys: keys, render: render, inline: inline, guide: guide, section: section, sections: sections, search: search,
        openGuide: openGuide, openApi: openApi, button: button, close: closePop, slug: slug };
})();
