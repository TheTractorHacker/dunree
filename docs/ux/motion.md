# Motion and navigation

Dunree moves a little, on purpose. Motion explains what changed (a page opened, a group closed, a number grew) and never gets in the way.

Files: `src/web/ui/zxmotion.css` (tokens and rules), `src/web/script/zxmotion.js` (`window.ZxMotion`), smoke `tools/ui-smoke/motion_run.sh`.

## Rules

- Durations: 120 ms (press, hover), 180 ms (menus, dialogs, page enter, groups), 280 ms (staggered reveal, the rail), 360 ms (count-up, line draw-in). Nothing is longer than 400 ms.
- Curves: `--zx-ease-out` for things arriving, `--zx-ease-in` for things leaving, `--zx-ease-inout` for things moving. No bounce, no overshoot.
- Only `transform` and `opacity` move. Three short exceptions: the height of a menu group opening, the width of the side menu in rail mode, and the text of a count-up.
- Nothing blocks a click: dialogs and drawers that are leaving ignore the pointer, everything else is never inert.
- `prefers-reduced-motion: reduce` turns every animation and transition off (one block at the end of `zxmotion.css`, plus `ZxMotion.reduced()` for the script). Spinners keep turning slowly because they carry information.

## What animates where

| Where | What | How |
|---|---|---|
| Opening a page | The page fades in and rises 8 px; cards, tiles and the first 8 rows of a table arrive one after the other (28 ms apart) | `ZxMotion.pageIn`, class `zx-page-enter`, `zx-rise` |
| Content that arrives later (a table filled after a fetch, a card added by an action) | The same arrival, once per page visit for a block that a timer re-renders, so a refresh does not flicker | MutationObserver in `zxmotion.js` |
| Numbers (`.zx-stat__value`, `.ph-tile__num`, `[data-zx-count]`) | Count up to the new value (whole numbers only) | `ZxMotion` text observer |
| Home 24 hour chart | The two lines draw themselves once per visit | `.zx-draw` on the polylines |
| Side menu | A marker slides to the page you are on; groups open and close with height and opacity (180 ms); the chevron turns; hover and press states | `#zxNavInd`, `ZxMotion.slide` |
| Side menu, desktop | Icon rail: button at the top of the menu or the `[` key. Icons stay, names become tooltips, the page grows into the space. Remembered per browser | `body.zx-rail` |
| Phone page menu | Slides up, the backdrop fades; pull the handle down to close; it slides away again | `zx-more-leaving`, touch handlers |
| Breadcrumb | Slides in 6 px when the page changes | `zx-crumb-in` |
| Buttons, tabs, top bar buttons | Colour change 120 ms, press scales to 97 % | `zxmotion.css` |
| Toasts | Slide in; slide out; a success toast draws a tick | `ZxUI.toast` |
| Dialogs, drawers, Ctrl K | Fade and scale in (6 px, 97 %), fade out faster | `zx-dialog-in`, `ZxMotion.leave` |
| Dropdowns and popovers | Fade and drop 4 px | `zx-pop-in` |
| Accordions (`details`) | The content fades in under its heading (no height animation, so nothing inside is ever clipped) | `zx-disclose` |
| Checkboxes and switches | The tick and the knob settle in | existing kit transitions |
| Loading | Skeleton bars instead of blank or a spinner: `.zx-skeleton`, `tr.zx-skeleton-row`, an empty `.zx-stat__value` | CSS shimmer (the only loop besides spinners) |

## Helpers

`ZxMotion.leave(el, done)`, `ZxMotion.removeRow(tr)`, `ZxMotion.tick(button)`, `ZxMotion.slide($el, open)`, `ZxMotion.reduced()`. Use them when you add a list that items are removed from, or a save button that should show a tick.

## Checked by `motion_smoke.py`

Tokens exist and none is above 400 ms; the marker sits on the active item and follows (also across groups and while a group slides); a page that opens gets the enter animation; for 600 ms after each page change, rail toggle and phone sheet there is no sideways scroll and no nested scroll box; the rail narrows and widens, keeps tooltips and survives a reload; numbers count up; toasts and the phone sheet leave with an animation; with reduced motion nothing animates and everything switches at once.
