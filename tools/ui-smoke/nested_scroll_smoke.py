#!/usr/bin/env python3
"""Nested scroll check: the page must be the only scroller (modals, drawers, menus and the phone More sheet are allowed).

Opens every page of the menu on a computer and on a phone, and lists every visible element inside the page that has
overflow auto/scroll and really scrolls (scrollHeight > clientHeight, or scrollWidth > clientWidth for sideways boxes).
Exit status 1 when one is found. Usage: nested_scroll_smoke.py --url http://127.0.0.1:PORT [--out DIR]
"""
import argparse, sys
from playwright.sync_api import sync_playwright

JS = r"""
() => {
  const skip = (el) => el.closest('.zx-drawer, .zx-drawer-backdrop, .zx-dialog, .zx-dialog-backdrop, .zx-menu, .toolbar, .zx-palette, .ui.modal, .modals, [role=dialog], [role=listbox], .zx-more-sheet, pre, textarea, code, .CodeMirror, .zx-code, .zx-scrollx, select, .zx-codebox');
  const out = [];
  document.querySelectorAll('.contentWindow *').forEach(el => {
    if (!(el.offsetParent !== null)) return;
    const cs = getComputedStyle(el);
    const oy = cs.overflowY, ox = cs.overflowX;
    const sy = (oy === 'auto' || oy === 'scroll') && el.scrollHeight > el.clientHeight + 2 && el.clientHeight > 0;
    const sx = (ox === 'auto' || ox === 'scroll') && el.scrollWidth > el.clientWidth + 2 && el.clientWidth > 0;
    // a box that CAN become a second scroller when it holds a lot (a height cap plus overflow) counts too: a fresh test instance has little data
    const cap = (oy === 'auto' || oy === 'scroll') && cs.maxHeight !== 'none' && cs.display !== 'none';
    if ((sy || sx || cap) && !skip(el)) {
      out.push((el.id ? '#' + el.id : el.tagName.toLowerCase()) + '.' + String(el.className).split(' ').slice(0, 3).join('.') + (sy ? ' [vertical ' + el.scrollHeight + '>' + el.clientHeight + ']' : '') + (cap ? ' [capped ' + cs.maxHeight + ']' : '') + (sx ? ' [sideways ' + el.scrollWidth + '>' + el.clientWidth + ']' : ''));
    }
  });
  return out;
}
"""

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--tags", default="")
    a = ap.parse_args()
    bad = 0
    with sync_playwright() as p:
        b = p.chromium.launch()
        for w, h, mobile in ((1366, 900, False), (390, 844, True)):
            ctx = b.new_context(viewport={"width": w, "height": h}, is_mobile=mobile, has_touch=mobile)
            pg = ctx.new_page()
            pg.goto(a.url + "/", wait_until="networkidle")
            pg.wait_for_selector("#mainmenu .item", state="attached")
            tags = a.tags.split(",") if a.tags else pg.evaluate("ZxNav.pages().map(p => p.tag)")
            for tag in tags:
                pg.evaluate("t => openTabById(t)", tag)
                pg.wait_for_timeout(900)
                found = pg.evaluate(JS)
                for f in found:
                    bad += 1
                    print(f"NESTED {w}px {tag}: {f}")
            ctx.close()
        b.close()
    print("OK, no nested scroll boxes" if not bad else f"FAIL, {bad} nested scroll boxes")
    sys.exit(1 if bad else 0)

main()
