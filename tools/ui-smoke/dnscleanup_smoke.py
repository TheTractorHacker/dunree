#!/usr/bin/env python3
"""UI smoke for DNS Cleanup (Network > DNS Cleanup).

Runs against a throw-away -noauth Dunree and a fake Cloudflare API started here on 127.0.0.1 (--fake-port). The ACME DNS profile that
gives the page its access is created through the real API. Checks, at 1366, 820 and 390 wide, light and dark:
  - no access yet: the access card asks for it, no records card; an unsupported provider is listed as "not supported yet" and cannot be chosen
  - after choosing the Cloudflare profile: the zone list, the records, the hints (used by a site, duplicate, alias target missing, certificate leftover)
  - the default view lists only records that need review, "All records" lists everything; search and filters behind the domain button
  - email records and records used by a site are marked in the short line; the long reasons open per row by keyboard and touch
  - paging inside the page ("Show more"), search, filters, selecting (cap of 50), picks hidden by the view are named, no sideways scrolling,
    no nested scrollers
  - Move to trash: the review lists exactly the marked records, the typed sentence and the password gate the button, the site-in-use tick is
    required, the request carries the ids / mode / sentence / password (the answer of the apply call is a stub: -noauth has no session)
  - the trash tab: states, restore, remove for good gate, retention (shorter asks first), export links
  - no JavaScript errors
Usage: dnscleanup_smoke.py --url http://127.0.0.1:24991 --fake-port 24993 [--out dir]   (run it with tools/ui-smoke/dnscleanup_run.sh)
"""
import argparse
import json
import os
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:24991")
ap.add_argument("--fake-port", type=int, default=24993)
ap.add_argument("--out", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "dnscleanup-smoke"))
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
failures = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        failures.append(msg)


ZONE = "a" * 31 + "1"


def rid(n):
    return "b" * 28 + "%04d" % n


RECORDS = [
    {"id": rid(1), "type": "A", "name": "www.example.com", "content": "203.0.113.10", "ttl": 1, "proxied": False},
    {"id": rid(2), "type": "A", "name": "old.example.com", "content": "198.51.100.1", "ttl": 1},
    {"id": rid(3), "type": "A", "name": "old.example.com", "content": "198.51.100.1", "ttl": 1},
    {"id": rid(4), "type": "CNAME", "name": "gone.example.com", "content": "nothing.example.com", "ttl": 1},
    {"id": rid(5), "type": "TXT", "name": "_acme-challenge.example.com", "content": "abcdef", "ttl": 120},
    {"id": rid(6), "type": "MX", "name": "example.com", "content": "mail.example.com", "ttl": 300, "priority": 10},
]
for i in range(7, 7 + 130):
    RECORDS.append({"id": rid(i), "type": "A", "name": "host%03d.example.com" % i, "content": "10.9.%d.%d" % (i // 250, i % 250), "ttl": 1})
# a record nothing is wrong with: it is only in "All records"
RECORDS.append({"id": rid(200), "type": "TXT", "name": "note.example.com", "content": "hello", "ttl": 1})
SEEN = []


class FakeCF(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        SEEN.append("GET " + u.path)
        page, per = int(q.get("page", ["1"])[0]), int(q.get("per_page", ["20"])[0])
        if u.path == "/v4/zones":
            self._send(200, {"success": True, "result": [{"id": ZONE, "name": "example.com", "status": "active"}], "result_info": {"page": 1, "total_pages": 1}})
        elif u.path == "/v4/zones/%s/dns_records" % ZONE:
            pages = (len(RECORDS) + per - 1) // per
            self._send(200, {"success": True, "result": RECORDS[(page - 1) * per: page * per], "result_info": {"page": page, "total_pages": pages}})
        else:
            self._send(404, {"success": False, "errors": [{"code": 7003, "message": "no route"}]})

    def do_DELETE(self):
        SEEN.append("DELETE " + self.path)
        self._send(500, {"success": False, "errors": [{"code": 1, "message": "the smoke never deletes"}]})


srv = ThreadingHTTPServer(("127.0.0.1", args.fake_port), FakeCF)
threading.Thread(target=srv.serve_forever, daemon=True).start()

TRASH = {"entries": [
    {"id": "1" * 20, "state": "deleted", "provider": "cloudflare", "source": "Main", "zoneId": ZONE, "zoneName": "example.com",
     "record": {"id": rid(1), "type": "A", "name": "old.example.com", "content": "198.51.100.1", "ttl": 1}, "deletedAt": "2026-12-10T10:00:00Z", "deletedBy": "root", "expiresAt": "2027-01-09T10:00:00Z"},
    {"id": "2" * 20, "state": "restored", "provider": "cloudflare", "source": "Main", "zoneId": ZONE, "zoneName": "example.com",
     "record": {"id": rid(2), "type": "TXT", "name": "x.example.com", "content": "=SUM(1)", "ttl": 120}, "deletedAt": "2026-12-09T10:00:00Z", "deletedBy": "root", "restoredAt": "2026-12-09T11:00:00Z"},
    {"id": "3" * 20, "state": "pending", "provider": "cloudflare", "source": "Main", "zoneId": ZONE, "zoneName": "example.com",
     "record": {"id": rid(3), "type": "CNAME", "name": "p.example.com", "content": "q.example.com", "ttl": 1}, "deletedAt": "2026-12-14T09:00:00Z", "deletedBy": "root"},
], "retentionDays": 30}


def scenario(b, width, scheme):
    tag = f"{width}-{scheme}"
    print("scenario", tag)
    ctx = b.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme, is_mobile=width < 600, has_touch=width < 900)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.route("**/api/quickstart*", lambda r: r.fulfill(status=200, content_type="application/json", body='{"show":false,"dismissed":true}') if r.request.method == "GET" else r.continue_())
    posts = []

    def stub(route):
        req = route.request
        u = urllib.parse.urlparse(req.url).path
        if req.method == "POST":
            posts.append((u, urllib.parse.parse_qs(req.post_data or "")))
        if u == "/api/dnscleanup/apply":
            body = urllib.parse.parse_qs(req.post_data or "")
            ids = body.get("ids", [""])[0].split(",")
            route.fulfill(status=200, content_type="application/json", body=json.dumps({"mode": body.get("mode", [""])[0], "ok": len(ids) - 1, "failed": 1, "results": [
                {"id": i, "type": "A", "name": "n%d.example.com" % k, "ok": k > 0, "error": "" if k > 0 else "the provider answered HTTP 500", "trashId": "4" * 20 if k > 0 else ""} for k, i in enumerate(ids)]}))
        elif u == "/api/dnscleanup/trash" and req.method == "GET":
            route.fulfill(status=200, content_type="application/json", body=json.dumps(TRASH))
        elif u == "/api/dnscleanup/restore":
            route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": 1, "failed": 0, "results": [{"id": "1" * 20, "ok": True, "type": "A", "name": "old.example.com"}]}))
        elif u == "/api/dnscleanup/trash/remove":
            route.fulfill(status=200, content_type="application/json", body='{"ok":true,"removed":1}')
        else:
            route.continue_()

    pg.route("**/api/dnscleanup/**", stub)
    try:
        pg.goto(args.url + "/", wait_until="networkidle")
        # access: one supported and one unsupported ACME DNS profile, created through the real API
        if width == 1366 and scheme == "light":
            for name, prov, creds in (("Route53 profile", "route53", "{}"), ("Main Cloudflare", "cloudflare", json.dumps({"AuthToken": "smoke-token", "BaseURL": "http://127.0.0.1:%d/v4" % args.fake_port}))):
                r = pg.evaluate("""(d) => new Promise(res => $.cjax({url: '/api/acme/profiles/dns', method: 'POST', data: d, success: x => res(x), error: x => res('E' + x.status)}))""",
                                {"op": "save", "name": name, "provider": prov, "credentials": creds})
                check(isinstance(r, dict) and r.get("id"), f"{tag}: ACME DNS profile '{name}' saved: {r}")
            # a site of ours that uses www.example.com, so its record is flagged
            r = pg.evaluate("""() => new Promise(res => $.cjax({url: '/api/proxy/add', method: 'POST', data: {type: 'host', rootname: 'www.example.com', ep: '127.0.0.1:9', tls: 'false', tlsval: 'false', bypassGlobalTLS: 'false'}, success: x => res(x), error: x => res('E' + x.status)}))""")
            check(r == "OK" or (isinstance(r, dict) and not r.get("error")), f"{tag}: seeded site www.example.com: {r}")
        first = width == 1366 and scheme == "light"
        pg.goto(args.url + "/#dnscleanup", wait_until="networkidle")
        pg.wait_for_selector("#dnsPage #dcSources li", state="attached", timeout=15000)
        pg.wait_for_timeout(300)
        check(pg.evaluate("document.querySelector('#dnsPage .zx-page-header__title').textContent.trim()") == "DNS Cleanup", f"{tag}: page title")
        if first:
            check(not pg.is_visible("#dcRecords"), f"{tag}: no records card before access is chosen")
            srcs = pg.evaluate("[...document.querySelectorAll('#dcSources li')].map(li => ({t: li.innerText, off: li.querySelector('input').disabled}))")
            check(len(srcs) == 3, f"{tag}: three credential sets listed (own token, Cloudflare, Route53): {len(srcs)}")
            check(any("not supported by DNS Cleanup yet" in s["t"] and s["off"] for s in srcs), f"{tag}: unsupported provider is disabled with a plain reason")
            check(pg.is_visible("#dcTokenBox") is False, f"{tag}: token box stays closed while an ACME profile exists")
            pg.screenshot(path=os.path.join(args.out, f"dnscleanup-{tag}-access.png"), full_page=True)
            pg.locator("#dcSources li", has_text="Main Cloudflare").locator("input").check()
        else:
            # the board keeps the access card behind the provider chip of the step strip: open it the way a person does
            pg.click("#dcProvPill")
            check(pg.is_visible("#dcAccessSum") and "Main Cloudflare" in pg.inner_text("#dcAccessSumText"), f"{tag}: the chosen access is remembered and shown as one line")
            check(not pg.is_visible("#dcSources"), f"{tag}: the choice list is folded away once connected")
        pg.wait_for_selector("#dcZone option[value='%s']" % ZONE, state="attached", timeout=15000)
        check(pg.is_visible("#dcRecords"), f"{tag}: records card shown after access is chosen")
        check(not pg.is_visible("#dcTools"), f"{tag}: domain, search and filters are folded away by default")
        pg.wait_for_selector("#dcBody tr.dcRow", timeout=15000)
        check(pg.inner_text("#dcRecordsTitle").strip() == "136 records to look at", f"{tag}: the title counts the records to look at: {pg.inner_text('#dcRecordsTitle')}")
        check("example.com" in pg.inner_text("#dcZoneName"), f"{tag}: the chosen domain is named on the card")
        pg.click("#dcToolsBtn")
        check(pg.get_attribute("#dcToolsBtn", "aria-expanded") == "true" and pg.is_visible("#dcTools"), f"{tag}: the domain button opens search and filters")
        check(pg.inner_text("#dcAccessBadge").strip() == "Connected", f"{tag}: badge says Connected")
        # one domain only: the page must choose it by itself (a missing zone id broke this once)
        pg.wait_for_function("document.querySelector('#dcZone').value === '%s'" % ZONE, timeout=15000)
        rows = pg.locator("#dcBody tr.dcRow").count()
        check(rows == 100, f"{tag}: first page shows 100 rows (of 136 that need review): {rows}")
        pg.fill("#dcSearch", "note.example")
        check(pg.locator("#dcBody tr.dcRow").count() == 0 and pg.is_visible("#dcEmptyAll"), f"{tag}: a record with nothing to review is not in the default view, and the full list is offered")
        pg.click("#dcEmptyAll")
        check(pg.locator("#dcBody tr.dcRow").count() == 1 and pg.get_attribute("#dcTabs [data-value=all]", "aria-checked") == "true", f"{tag}: 'Show all records' lists it")
        check("Nothing stands out" in pg.inner_text("#dcBody tr.dcRow"), f"{tag}: it says nothing stands out")
        pg.fill("#dcSearch", "")
        check(pg.inner_text("#dcRecordsTitle").strip() == "All 137 records", f"{tag}: the full list says how many there are")
        check(pg.is_visible("#dcShowMore"), f"{tag}: Show more is offered")
        pg.click("#dcShowMore")
        check(pg.locator("#dcBody tr.dcRow").count() == 137, f"{tag}: Show more reveals the rest")
        check(any(h.startswith("GET /v4/zones/%s/dns_records" % ZONE) for h in SEEN), f"{tag}: records were read from the (fake) provider")

        def mark(name, typ=None, nth=0):
            pg.fill("#dcSearch", name)
            row(name, typ).nth(nth).locator("input[type=checkbox]").check()
            pg.fill("#dcSearch", "")

        def row(name, typ=None):
            return pg.locator("#dcBody tr.dcRow", has_text=name).filter(has_text=typ or "")

        check("Used by www.example.com" in row("www.example.com").locator(".dcMark").inner_text(), f"{tag}: www.example.com is visibly marked as used by a site")
        check("Duplicate" in row("old.example.com").nth(1).inner_text() and "Duplicate" not in row("old.example.com").nth(0).inner_text(), f"{tag}: only the second identical record is a duplicate")
        check("Target missing" in row("gone.example.com").inner_text(), f"{tag}: alias to a missing name is flagged")
        check("Certificate leftover" in row("_acme-challenge").inner_text(), f"{tag}: challenge leftover is flagged")
        check("Email record" in row("example.com", "MX").locator(".dcMark").inner_text(), f"{tag}: MX is visibly marked as email")
        check(pg.is_visible("#dcMissing") is False, f"{tag}: no 'sites without a record' note (the only site has a record)")

        # the long reason: closed by default, opened by keyboard (and by touch on a phone or tablet)
        pg.fill("#dcSearch", "www.example.com")
        why = row("www.example.com").locator(".dcWhyBtn")
        check(why.get_attribute("aria-expanded") == "false" and pg.locator("#dcBody .dcDetail").count() == 0, f"{tag}: the long reason is folded away")
        why.focus()
        pg.keyboard.press("Enter")
        check(why.get_attribute("aria-expanded") == "true" and "Removing the record can make the site unreachable" in pg.inner_text("#dcBody .dcDetail"), f"{tag}: Enter opens the long reason")
        check(why.locator("i.angle.up.icon").count() == 1, f"{tag}: the open row shows the arrow that closes it")
        pg.keyboard.press("Space")
        check(why.get_attribute("aria-expanded") == "false" and pg.locator("#dcBody .dcDetail").count() == 0, f"{tag}: Space closes it")
        if width < 900:
            why.tap()
            check(pg.locator("#dcBody .dcDetail").is_visible(), f"{tag}: a tap opens the long reason")
            pg.screenshot(path=os.path.join(args.out, f"dnscleanup-{tag}-reason.png"), full_page=True)
            why.tap()
        pg.fill("#dcSearch", "")

        # filters and search
        pg.click("#dcFilter [data-value=unused]")
        n = pg.locator("#dcBody tr.dcRow").count()
        check(n == 100 and pg.is_visible("#dcShowMore") and all("Used by a site" not in t for t in pg.locator("#dcBody tr.dcRow").all_inner_texts()), f"{tag}: 'Possibly unused' hides records of sites: {n} rows")
        pg.click("#dcFilter [data-value=all]")
        pg.fill("#dcSearch", "gone.example")
        check(pg.locator("#dcBody tr.dcRow").count() == 1, f"{tag}: search narrows to one row")
        pg.fill("#dcSearch", "")

        # marking
        check(pg.is_disabled("#dcToTrash") and pg.is_disabled("#dcForever"), f"{tag}: actions are off while nothing is selected")
        mark("www.example.com")
        mark("gone.example.com")
        check("2 selected" in pg.inner_text("#dcMarkedCount"), f"{tag}: the bar says 2 selected")
        pg.click("#dcFilter [data-value=marked]")
        check(pg.locator("#dcBody tr.dcRow").count() == 2, f"{tag}: 'Selected' filter lists the two")
        pg.click("#dcFilter [data-value=all]")
        pg.click("#dcClearMarks")
        pg.click("#dcMarkShown")
        check("50 selected" in pg.inner_text("#dcMarkedCount"), f"{tag}: Select all shown stops at the cap of 50: {pg.inner_text('#dcMarkedCount')}")
        check("Moved to the trash first. You can restore them for" in pg.inner_text("#dcSelBar"), f"{tag}: the bar says that the trash comes first")
        pg.click("#dcClearMarks")
        check(pg.is_disabled("#dcToTrash"), f"{tag}: Clear selection empties the picks")
        mark("www.example.com")
        mark("gone.example.com")
        pg.fill("#dcSearch", "gone.example")
        check("2 selected (1 not shown here)" in pg.inner_text("#dcSelBar"), f"{tag}: a pick that is out of sight is named: {pg.inner_text('#dcMarkedCount')}")
        pg.click("#dcToolsBtn")
        check(pg.locator("#dcBody tr.dcRow").count() == 100 and pg.input_value("#dcSearch") == "" and not pg.is_visible("#dcTools"), f"{tag}: closing search and filters clears them")
        pg.click("#dcToolsBtn")
        pg.screenshot(path=os.path.join(args.out, f"dnscleanup-{tag}-selected.png"), full_page=False)

        # review (plan is real: nothing changes)
        pg.click("#dcToTrash")
        pg.wait_for_selector("#dcReview:not([hidden])", timeout=15000)
        check(pg.locator("#dcReviewList li").count() == 2, f"{tag}: the review lists the two marked records")
        check(pg.inner_text("#dcPhraseShow").strip() == "trash 2 records", f"{tag}: the sentence to type: {pg.inner_text('#dcPhraseShow')}")
        check(pg.is_visible("#dcAckBox"), f"{tag}: a record of a site needs the 'I understand' tick")
        check("kept in the trash" in pg.inner_text("#dcReviewNote") and ("30 days" if first else "5 days") in pg.inner_text("#dcReviewNote"), f"{tag}: the note says how long a copy is kept")
        pg.screenshot(path=os.path.join(args.out, f"dnscleanup-{tag}-review.png"), full_page=True)
        n_apply = len([p for p in posts if p[0] == "/api/dnscleanup/apply"])
        pg.click("#dcGo")
        pg.wait_for_timeout(300)
        check(len([p for p in posts if p[0] == "/api/dnscleanup/apply"]) == n_apply, f"{tag}: nothing is sent without the sentence")
        pg.fill("#dcPhrase", "trash 2 records")
        pg.click("#dcGo")
        pg.wait_for_timeout(300)
        check(len([p for p in posts if p[0] == "/api/dnscleanup/apply"]) == n_apply, f"{tag}: nothing is sent without the password")
        pg.fill("#dcPw", "secret-pw")
        pg.click("#dcGo")
        pg.wait_for_timeout(300)
        check(len([p for p in posts if p[0] == "/api/dnscleanup/apply"]) == n_apply, f"{tag}: nothing is sent without the tick")
        pg.check("#dcAck")
        pg.click("#dcGo")
        pg.wait_for_selector("#dcResult:not([hidden])", timeout=15000)
        ap_posts = [p for p in posts if p[0] == "/api/dnscleanup/apply"]
        check(len(ap_posts) == n_apply + 1, f"{tag}: one apply request")
        body = ap_posts[-1][1]
        check(body.get("mode") == ["trash"] and body.get("confirmtext") == ["trash 2 records"] and body.get("password") == ["secret-pw"] and body.get("ackinuse") == ["true"]
              and set(body.get("ids", [""])[0].split(",")) == {rid(1), rid(4)} and body.get("zone") == [ZONE], f"{tag}: the request carries zone, mode, ids, sentence, password and the tick: {body}")
        check("1 records were removed and 1 could not be removed" in pg.inner_text("#dcResultNote"), f"{tag}: partial success is stated: {pg.inner_text('#dcResultNote')}")
        check("the provider answered HTTP 500" in pg.inner_text("#dcResultList") and "Not removed" in pg.inner_text("#dcResultList"), f"{tag}: the failed record shows its reason")
        check(pg.input_value("#dcPw") == "", f"{tag}: the password field is empty after sending")
        check(not any(s.startswith("DELETE") for s in SEEN), f"{tag}: the fake provider received no delete (the apply answer is a stub)")
        pg.screenshot(path=os.path.join(args.out, f"dnscleanup-{tag}-result.png"), full_page=True)

        # delete for good: a different sentence
        pg.click("#dcResultClose")
        pg.wait_for_selector("#dcBody tr.dcRow", timeout=15000)
        pg.click("#dcClearMarks")
        mark("old.example.com", None, 1)
        pg.click("#dcForever")
        pg.wait_for_selector("#dcReview:not([hidden])", timeout=15000)
        check(pg.inner_text("#dcPhraseShow").strip() == "delete 1 record forever" and not pg.is_visible("#dcAckBox"), f"{tag}: permanent delete has its own sentence and no site tick")
        check("keeps no copy" in pg.inner_text("#dcReviewNote"), f"{tag}: permanent delete says no copy is kept")
        pg.click("#dcCancel")
        check(not pg.is_visible("#dcReview"), f"{tag}: Cancel closes the review")

        # trash tab
        pg.click("#dcTabs [data-value=trash]")
        pg.wait_for_selector("#dcTrashBody tr", timeout=15000)
        check(pg.locator("#dcTrashBody tr").count() == 3, f"{tag}: trash lists three entries")
        txt = pg.inner_text("#dcTrashBody")
        check("In the trash" in txt and "Restored" in txt and "Not confirmed" in txt, f"{tag}: the three states are named")
        check("kept until" in txt, f"{tag}: the day an entry is removed is shown")
        check(pg.get_attribute("#dcExportCsv", "href") == "/api/dnscleanup/export?format=csv" and pg.get_attribute("#dcExportJson", "href") == "/api/dnscleanup/export?format=json", f"{tag}: export links")
        check(pg.is_disabled("#dcRestore") and pg.is_disabled("#dcTrashRemove"), f"{tag}: nothing selected, nothing to do")
        pg.locator("#dcTrashBody tr").nth(2).locator("input").check()
        check(pg.is_disabled("#dcRestore"), f"{tag}: an unconfirmed entry cannot be restored")
        pg.locator("#dcTrashBody tr").nth(2).locator("input").uncheck()
        pg.locator("#dcTrashBody tr").nth(0).locator("input").check()
        check(not pg.is_disabled("#dcRestore"), f"{tag}: a trashed entry can be restored")
        pg.click("#dcRestore")
        pg.wait_for_timeout(400)
        check(any(p[0] == "/api/dnscleanup/restore" and p[1].get("ids") == ["1" * 20] for p in posts), f"{tag}: restore sends the archive id")
        pg.locator("#dcTrashBody tr").nth(0).locator("input").check()
        pg.click("#dcTrashRemove")
        check(pg.is_visible("#dcTrashConfirm"), f"{tag}: removing for good asks for the sentence and the password")
        pg.fill("#dcTrashPhrase", "remove from trash")
        pg.fill("#dcTrashPw", "pw")
        pg.click("#dcTrashGo")
        pg.wait_for_timeout(400)
        rm = [p for p in posts if p[0] == "/api/dnscleanup/trash/remove"]
        check(len(rm) == 1 and rm[0][1].get("confirmtext") == ["remove from trash"] and rm[0][1].get("password") == ["pw"], f"{tag}: remove request carries the sentence and the password")
        pg.fill("#dcDays", "5")
        pg.click("#dcDaysSave")
        pg.wait_for_timeout(500)
        check(any(p[0] == "/api/dnscleanup/retention" and p[1].get("days") == ["5"] for p in posts), f"{tag}: retention request")
        pg.screenshot(path=os.path.join(args.out, f"dnscleanup-{tag}-trash.png"), full_page=True)

        # layout
        over = pg.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        check(over <= 1, f"{tag}: no sideways scrolling ({over}px)")
        nested = pg.evaluate("""() => [...document.querySelectorAll('#dnsPage *')].filter(e => { const s = getComputedStyle(e); return (s.overflowY === 'auto' || s.overflowY === 'scroll') && e.scrollHeight > e.clientHeight + 2; }).length""")
        check(nested == 0, f"{tag}: no scroller inside the page ({nested})")
        check(not errors, f"{tag}: no JavaScript errors {errors}")
    finally:
        ctx.close()


with sync_playwright() as p:
    b = p.chromium.launch()
    for width in (1366, 820, 390):
        for scheme in ("light", "dark"):
            scenario(b, width, scheme)
    b.close()
srv.shutdown()
if failures:
    print("\nFAILED:", len(failures))
    for f in failures:
        print(" -", f)
    raise SystemExit(1)
print("\nOK, screenshots in", args.out)
