# Home by window size: design notes

Home started as the phone page ([phone.md](phone.md)). On a computer it looked like a stretched phone page, so it now follows the **window width**. The script decides (`currentMode()` in `script/phonehome.js`) and writes it to `data-mode` on `#phPage`; the CSS in `ui/phonehome.css` keys off that attribute. Nothing looks at the user agent.

| Mode | When | Layout |
|---|---|---|
| `phone` | `window.zxIsPhone()`: 748px and narrower, or a phone held sideways | Unchanged: one column, cards, bottom sheets, 44px targets |
| `tablet` | 749 to 1100px | Two columns (`.ph-cols`): sites (cards) and blocked visitors. Side panels for details. |
| `desktop` | 1101px and wider | Health strip, update card with steps, sites table, blocked, traffic, quick links; the content stops at 84rem |

`matchMedia` change events (plus a debounced `resize` as a safety net) call `applyMode()`: it sets the mode, closes a popover, and redraws from the data in memory. No reload; the search box is a plain element that is never rebuilt, so its text and the "down only" filter stay. Phone sections that only exist on a computer (`.ph-desk`) are `display: none` elsewhere, and the wrappers `.ph-cols`, `.ph-main`, `.ph-aside` are `display: contents` on a phone so its single column is exactly as before.

## What is on a desktop window
- **Health strip**: the three phone tiles plus an **update** tile (Up to date / Update ready, opens the update panel or Settings > Update) and the **cluster tile**: `GET /api/cluster/dashboard` gives a verdict level (`ok`, `attention`, `problem`, `unknown`; `off` = not set up shows no tile). A failed call (a viewer account, no cluster) removes the tile quietly.
- **Update card**: the step circles of `ZxUpdateSteps` as a preview (nothing running), Update now, Check again. Update now opens the side panel with the facts, the confirm question and the progress, as on the phone.
- **Sites table** (`.ph-table`, `.zx-table`): site, state, where visitors go (hidden when the column is narrower than 42rem, container query), limit button, on/off switch. Turning off asks first. The default site is a last row without a switch. The table never scrolls sideways.
- **Quick rate limit**: a popover (`.ph-pop`, `position: fixed`, placed under the button, above it when there is no room, kept on screen while scrolling) when the window has a fine pointer; otherwise the same form in a sheet. One form builder (`buildLimitForm`) serves both, so the field ids and the Save request are identical.
- **Blocked**: up to 8 visitors (5 on a phone), with Block / Allow / Undo and the "this is you" guard (the text says "device" instead of "phone").
- **Traffic**: requests today and errors today (`GET /api/stats/summary?fast=true`, counters only), and from the already loaded glance data a 30 minute line, requests and blocked per minute and data today. No new heavy polling.
- **Quick links**: Sites, Blocked traffic, Access rules, Certificates, Status, Settings.
- Questions (`confirmSheet`) become the centred kit dialog `ZxUI.confirm` on tablet and desktop windows; the install card is not shown on a desktop window.

## Rules kept
Tokens only (`--zx-*`, light and dark), no scroll area inside the page, plain wording, a read-only account sees every control off, touch targets of 44px on the phone (and on any touch screen: coarse-pointer rules keep 44px in the table and popover).

## Start page
**Settings > General > Start page**: Automatic (Home on a phone, Status on a computer), Home, Status. Home is in the menu on every window size.

## Tests
`tools/ui-smoke/phone_smoke.py`, `phone_home_responsive()`: 390 / 820 / 1024 / 1366 / 1920 / 2560 in light and dark (mode, columns, table or cards, cap on the width, no horizontal or inner scroll, phone touch targets, screenshots `phone-home-*.png`), a live resize through five widths with the search kept and no reload, no desktop-only requests from a phone window, the popover (place, Esc, Save, outside click) and the dialogs. Run `PHONE_HOME_ONLY=1 tools/ui-smoke/phone_run.sh` for just that part.
