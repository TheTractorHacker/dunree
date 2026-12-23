#!/usr/bin/env python3
"""Motion and navigation smoke: the motion system works, stops under prefers-reduced-motion and never breaks the layout.

Checks, on a computer (1366 px) and a phone (390 px), against a running instance (-noauth is fine):
  * the motion tokens exist and no duration is above 400 ms;
  * the side menu marker (#zxNavInd) sits exactly on the active item and follows when another page is opened;
  * a page that opens gets the enter animation; for 600 ms after every page change there is no sideways scroll and no nested scroll box;
  * a menu group opens and closes (and the chevron turns); the icon rail toggles with "[", keeps the marker on the item, survives a reload;
  * a number counts up to its value; a toast leaves with an animation; the phone page menu leaves with an animation and can be pulled down;
  * with prefers-reduced-motion: reduce nothing animates: no page-enter class, no running finite animation, all durations ~0.
Usage: motion_smoke.py --url http://127.0.0.1:PORT [--out DIR]     Exit 1 on any failure.
"""
import argparse, sys, os
from playwright.sync_api import sync_playwright

root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
NESTED_JS = open(os.path.join(root, "tools", "ui-smoke", "nested_scroll_smoke.py")).read().split('JS = r"""')[1].split('"""')[0]

fails = []
def check(ok, msg):
    print(("ok   " if ok else "FAIL ") + msg)
    if not ok: fails.append(msg)

LAYOUT_JS = """() => { const de = document.documentElement; return de.scrollWidth - de.clientWidth; }"""
MARK_JS = """() => {
  const i = document.getElementById('zxNavInd'), a = document.querySelector('#mainmenu a.item.active');
  if (!i || !a) return null;
  const r = i.getBoundingClientRect(), b = a.getBoundingClientRect();
  return {op: getComputedStyle(i).opacity, dx: Math.abs(r.left - b.left), dy: Math.abs(r.top - b.top), dw: Math.abs(r.width - b.width), dh: Math.abs(r.height - b.height)};
}"""
RUNNING_JS = """() => document.getAnimations().filter(a => { const t = a.effect && a.effect.getComputedTiming(); return t && t.iterations !== Infinity && a.playState === 'running'; }).map(a => (a.animationName || a.transitionProperty || '?') + ' ' + Math.round(a.effect.getComputedTiming().duration) + 'ms')"""

def sample_layout(pg, label, ms=600, step=60):
    worst, nested = 0, 0
    for _ in range(ms // step):
        worst = max(worst, pg.evaluate(LAYOUT_JS))
        pg.wait_for_timeout(step)
    nested = len(pg.evaluate(NESTED_JS))
    check(worst <= 1, f"{label}: no sideways scroll during the transition (worst {worst}px)")
    check(nested == 0, f"{label}: no nested scroll box after the transition ({nested})")

def desktop(b, url, out):
    ctx = b.new_context(viewport={"width": 1366, "height": 900})
    pg = ctx.new_page(); errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.on("console", lambda m: errs.append(m.text) if m.type == "error" and "429" not in m.text and "Failed to load resource" not in m.text else None)
    pg.goto(url + "/", wait_until="networkidle")
    pg.wait_for_selector("#mainmenu a.item[tag]", state="attached")
    pg.evaluate("zxStore.set('dunree_nav_rail','0')")
    check(pg.evaluate("typeof window.ZxMotion === 'object' && typeof window.zxSlide === 'function'"), "ZxMotion and zxSlide exist")
    toks = pg.evaluate("""() => { const s = getComputedStyle(document.documentElement); return ['--zx-dur-fast','--zx-dur-base','--zx-dur-slow','--zx-dur-count','--zx-ease-out','--zx-stagger'].map(k => s.getPropertyValue(k).trim()); }""")
    check(all(toks), f"motion tokens defined {toks}")
    check(all(int(t[:-2]) <= 400 for t in toks[:4]), "no token duration is above 400ms")
    # open a page in the first group: marker follows
    pg.evaluate("openTabById('httprp')"); pg.wait_for_timeout(500)
    m = pg.evaluate(MARK_JS)
    check(m is not None and m["op"] == "1" and max(m["dx"], m["dy"], m["dw"], m["dh"]) <= 2.5, f"menu marker sits on the active item {m}")
    check(pg.evaluate("document.getElementById('httprp').style.display !== 'none'"), "page opened")
    pg.evaluate("openTabById('errorpages')")
    pg.wait_for_timeout(40)
    check(pg.evaluate("document.getElementById('errorpages').classList.contains('zx-page-enter')"), "page enter animation starts")
    sample_layout(pg, "page change")
    m = pg.evaluate(MARK_JS)
    check(m is not None and max(m["dx"], m["dy"], m["dw"], m["dh"]) <= 2.5, f"marker followed to the new page {m}")
    # across groups
    pg.evaluate("openTabById('stats')"); pg.wait_for_timeout(120)
    sample_layout(pg, "page change across groups", 500)
    m = pg.evaluate(MARK_JS)
    check(m is not None and max(m["dx"], m["dy"], m["dw"], m["dh"]) <= 2.5, f"marker follows across groups {m}")
    # groups open and close
    pg.evaluate("toggleMenuGroup('traffic')"); pg.wait_for_timeout(40)
    n = pg.evaluate("document.getElementById('group-traffic').getAnimations().length")
    check(n >= 1, f"closing a group animates (height + opacity), {n} animation(s)")
    pg.wait_for_timeout(300)
    check(pg.evaluate("getComputedStyle(document.getElementById('group-traffic')).display") == "none", "closed group is hidden afterwards")
    check(pg.evaluate("document.getElementById('chevron-traffic').classList.contains('collapsed')"), "chevron shows closed")
    pg.evaluate("toggleMenuGroup('traffic')"); pg.wait_for_timeout(300)
    check(pg.evaluate("getComputedStyle(document.getElementById('group-traffic')).display") != "none", "reopened group is visible")
    m = pg.evaluate(MARK_JS)
    check(m is not None and max(m["dx"], m["dy"], m["dw"], m["dh"]) <= 2.5, f"marker stays on its item while a group slides {m}")
    # rail
    w0 = pg.evaluate("document.querySelector('.toolbar').getBoundingClientRect().width")
    pg.keyboard.press("[")
    sample_layout(pg, "rail collapse", 500)
    w1 = pg.evaluate("document.querySelector('.toolbar').getBoundingClientRect().width")
    check(w0 > 200 and w1 < 90, f"rail narrows the menu {w0:.0f} -> {w1:.0f}px")
    check(pg.evaluate("document.querySelector('.contentWindow').getBoundingClientRect().width") > 1000, "content grew into the space")
    # every entry of the rail is named: the top entries by a tooltip, a group tile by the flyout that lists its pages under its name
    check(pg.evaluate("[...document.querySelectorAll('#mainmenu #navTree > a.item')].every(a => a.title)"), "icons carry tooltips in the rail")
    pg.hover("#mainmenu .menugroup-header[data-group=sites]"); pg.wait_for_timeout(200)
    check(pg.evaluate("(() => { const g = document.getElementById('group-sites'); return g.offsetParent !== null || getComputedStyle(g).position === 'fixed' && getComputedStyle(g).display === 'flex'; })()")
          and pg.get_attribute("#group-sites", "aria-label") == "Sites", "a group tile names its pages in a flyout")
    pg.mouse.move(900, 500); pg.wait_for_timeout(400)
    # the group of the open page is marked on its tile (the pages themselves are in the flyout)
    check(pg.evaluate("(() => { const i = document.querySelector('.menugroup-container:has(a.item.active) > .menugroup-header > i.menugroup-icon-i'), o = document.querySelector('.menugroup-header[data-group=certs] > i.menugroup-icon-i'); return getComputedStyle(i).backgroundColor !== getComputedStyle(o).backgroundColor; })()"),
          "the tile of the open page's group is marked in the rail")
    if out: pg.screenshot(path=os.path.join(out, "motion-rail-1366.png"))
    pg.reload(wait_until="networkidle"); pg.wait_for_selector("#mainmenu a.item[tag]", state="attached"); pg.wait_for_timeout(500)
    check(pg.evaluate("document.body.classList.contains('zx-rail')"), "rail state survives a reload")
    pg.keyboard.press("["); sample_layout(pg, "rail expand", 500)
    check(pg.evaluate("document.querySelector('.toolbar').getBoundingClientRect().width") > 200, "rail expands again")
    # count up
    pg.evaluate("openTabById('httprp')"); pg.wait_for_timeout(500)
    pg.evaluate("""() => { const v = document.createElement('span'); v.className = 'zx-stat__value'; v.style.display = 'block'; document.querySelector('#httprp').prepend(v); window.__v = v; v.textContent = '0'; }""")
    pg.wait_for_timeout(60)
    pg.evaluate("window.__v.textContent = '250'")
    pg.wait_for_timeout(90)
    mid = pg.evaluate("window.__v.textContent")
    pg.wait_for_timeout(600)
    end = pg.evaluate("window.__v.textContent")
    check(end == "250" and mid not in ("250",), f"number counts up (mid {mid}, end {end})")
    # toast leaves with animation
    pg.evaluate("ZxUI.toast('Saved', {type: 'success'})"); pg.wait_for_timeout(300)
    pg.evaluate("document.querySelector('.zx-toast__close').click()"); pg.wait_for_timeout(40)
    check(pg.evaluate("!!document.querySelector('.zx-toast.zx-leaving')"), "toast leaves with an animation")
    pg.wait_for_timeout(400)
    check(pg.evaluate("document.querySelectorAll('.zx-toast').length") == 0, "toast is gone afterwards")
    check(not errs, f"no console errors {errs[:3]}")
    ctx.close()

def phone(b, url, out):
    ctx = b.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
    pg = ctx.new_page()
    pg.goto(url + "/", wait_until="networkidle"); pg.wait_for_selector("#mainmenu a.item[tag]", state="attached")
    pg.evaluate("ZxNav.openMore()"); pg.wait_for_timeout(300)
    check(pg.evaluate("document.body.classList.contains('zx-more-open')"), "phone page menu opens")
    sample_layout(pg, "phone sheet open", 300)
    pg.evaluate("ZxNav.closeMore()"); pg.wait_for_timeout(40)
    check(pg.evaluate("document.body.classList.contains('zx-more-leaving')"), "phone page menu leaves with an animation")
    pg.wait_for_timeout(350)
    check(pg.evaluate("!document.body.classList.contains('zx-more-open') && !document.body.classList.contains('zx-more-leaving')"), "phone page menu closed afterwards")
    pg.evaluate("openTabById('httprp')"); pg.wait_for_timeout(120)
    sample_layout(pg, "phone page change", 500)
    if out: pg.screenshot(path=os.path.join(out, "motion-phone-390.png"))
    ctx.close()

def reduced(b, url):
    ctx = b.new_context(viewport={"width": 1366, "height": 900}, reduced_motion="reduce")
    pg = ctx.new_page()
    pg.goto(url + "/", wait_until="networkidle"); pg.wait_for_selector("#mainmenu a.item[tag]", state="attached")
    check(pg.evaluate("ZxMotion.reduced()"), "reduced motion is detected")
    pg.evaluate("openTabById('errorpages')"); pg.wait_for_timeout(30)
    check(pg.evaluate("!document.getElementById('errorpages').classList.contains('zx-page-enter')"), "reduced: no page enter class")
    run = pg.evaluate(RUNNING_JS)
    run = [r for r in run if not r.startswith("0ms")]
    check(not run, f"reduced: no finite animation is running {run[:4]}")
    d = pg.evaluate("""() => { const b = document.querySelector('.zx-btn') || document.querySelector('.ui.button'); const cs = getComputedStyle(b); return [cs.transitionDuration, cs.animationDuration]; }""")
    check(all(float(x.split(',')[0].rstrip('s')) <= 0.001 for x in d), f"reduced: button durations are ~0 {d}")
    was = pg.evaluate("getComputedStyle(document.getElementById('group-traffic')).display")
    pg.evaluate("toggleMenuGroup('traffic')"); pg.wait_for_timeout(30)
    now = pg.evaluate("getComputedStyle(document.getElementById('group-traffic')).display")
    check((was == "none") != (now == "none") and pg.evaluate("document.getElementById('group-traffic').getAnimations().length") == 0, f"reduced: a menu group switches at once ({was} -> {now})")
    pg.evaluate("ZxUI.toast('Saved', {type: 'success'})"); pg.wait_for_timeout(30)
    pg.evaluate("document.querySelector('.zx-toast__close').click()"); pg.wait_for_timeout(30)
    check(pg.evaluate("document.querySelectorAll('.zx-toast').length") == 0, "reduced: a toast is removed at once")
    pg.evaluate("openTabById('stats')"); pg.wait_for_timeout(60)
    check(pg.evaluate(LAYOUT_JS) <= 1, "reduced: no sideways scroll")
    ctx.close()

def views(b, url, out):
    """Page views (Listeners): one view at a time, the switch is remembered, a palette result opens the view that holds the setting,
    nothing scrolls sideways, and the sections without a view stay visible."""
    ctx = b.new_context(viewport={"width": 1366, "height": 900}); pg = ctx.new_page(); errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(url + "/", wait_until="networkidle"); pg.wait_for_selector("#mainmenu .item", state="attached")
    pg.evaluate("openTabById('globalsettings')"); pg.wait_for_timeout(1500)
    VIS = "() => [...document.querySelectorAll('#listenersPage [data-zx-view]')].filter(e => e.offsetParent !== null).map(e => e.dataset.zxView)"
    first = pg.evaluate(VIS)
    check(len(first) > 0 and set(first) == {"ports"}, f"Listeners opens on its first view only ({sorted(set(first))})")
    for v in ("tls", "headers", "timeouts", "ip", "dev", "http", "ports"):
        pg.click(f"#listenersPage .zx-viewbar [data-zx-view-btn={v}]"); pg.wait_for_timeout(250)
        shown = set(pg.evaluate(VIS))
        check(shown == {v}, f"view {v}: only its sections are shown ({sorted(shown)})")
        check(pg.evaluate("document.querySelector('#listenersPage .zx-viewbar .active').dataset.zxViewBtn") == v, f"view {v}: its button is marked active")
        check(pg.evaluate(LAYOUT_JS) <= 1, f"view {v}: no sideways scroll")
        check(len(pg.evaluate(NESTED_JS)) == 0, f"view {v}: no nested scroll box")
    pg.click("#listenersPage .zx-viewbar [data-zx-view-btn=headers]"); pg.reload(wait_until="networkidle"); pg.evaluate("openTabById('globalsettings')"); pg.wait_for_timeout(1500)
    check(set(pg.evaluate(VIS)) == {"headers"}, "the view the page was left on is remembered in this browser")
    pg.evaluate("document.querySelector('#listenersPage .zx-viewbar [data-zx-view-btn=ports]').click()")
    # the palette opens the view that holds a setting
    pg.keyboard.press("Control+k"); pg.wait_for_timeout(300); pg.keyboard.type("tls version"); pg.wait_for_timeout(300); pg.keyboard.press("Enter"); pg.wait_for_timeout(1500)
    check(pg.evaluate("document.getElementById('tlsVersionSlider').offsetParent !== null"), "Ctrl K 'tls version' opens the view that holds the slider")
    check(not errs, f"no uncaught errors {errs[:3]}")
    ctx.close()

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--url", required=True); ap.add_argument("--out", default="")
    a = ap.parse_args()
    if a.out: os.makedirs(a.out, exist_ok=True)
    with sync_playwright() as p:
        b = p.chromium.launch()
        desktop(b, a.url, a.out); phone(b, a.url, a.out); reduced(b, a.url); views(b, a.url, a.out)
        b.close()
    print("OK, motion and navigation" if not fails else f"FAIL, {len(fails)} check(s)")
    sys.exit(1 if fails else 0)
main()
