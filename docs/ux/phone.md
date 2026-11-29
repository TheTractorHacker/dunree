# Phone mode: design notes

Goal: from a phone on the VPN, change a rate limit, toggle a site or apply an update in under 30 seconds.
Use it from [Use Dunree on your phone](../guides/use-on-your-phone.md). This page is for people changing the code.

## What it is made of

| Part | Files |
|---|---|
| App manifest, service worker, offline page (public, exact paths) | `src/web/manifest.webmanifest`, `src/web/sw.js`, `src/web/offline.html`, `src/pwa.go` |
| Maskable icons | `brand/src/build.py` (`dunree-maskable-*`), copied to `src/web/img/public/brand/` |
| Install help, update prompt, theme colour | `src/web/script/pwa.js`, `src/web/ui/pwa.css` |
| Home (phone, tablet and desktop windows, see [home.md](home.md)) | `src/web/components/phonehome.html`, `script/phonehome.js`, `ui/phonehome.css` |
| Update steps shared with the Update page | `script/updatesteps.js`, `ui/updatesteps.css` |
| Bottom bar, More sheet, rail, safe areas | `script/nav.js`, `ui/phonenav.css` |
| Old tables as cards | `script/tablecards.js`, `ui/zxui.css` (`.zx-cards`) |
| Back button closes sheets | `ZxUI.sheetBack` in `script/zxui.js` |
| Own-address check | `GET /api/info/myaddress` (`src/phonehome_api.go`) |

## The phone layout

`(max-width: 748px), (max-height: 500px) and (pointer: coarse)`. A phone held sideways is a phone too, so the height rule is part of the query. `window.zxIsPhone()` answers the same question in script. Upright: a 56px bar at the bottom plus the home-gesture inset. Sideways: a 64px rail on the left, a 44px top bar, sheets at most 92dvh high.

- One menu: the bar. The burger at the top is hidden. **More** shows the existing menu (`.toolbar`) as a bottom sheet, so the filter, the Recent list and every page keep working.
- Everything that sat at the bottom (Save bar, toasts, session banner, the new-version banner) sits above the bar.
- The bar steps aside while the keyboard is open and while the site editor covers the screen.
- Tables are cards at this width (`.zx-table` and the older Fomantic tables, which `tablecards.js` labels from their headings). No table, tab strip or segmented control scrolls sideways inside the page.
- Safe areas: `--zx-safe-top/right/bottom/left` in `ui/pwa.css` (test hook: set them on `:root`). `viewport-fit=cover` is set; pinch zoom is allowed; inputs are 16px so iOS does not zoom on focus.
- Colours: only `--zx-*` tokens, so both themes follow. `pwa.js` keeps `<meta name="theme-color">` in step with the theme chosen in Dunree.

## What the service worker may and may not do

It keeps static program files only (`/script/`, `/img/`, `/locales/`, `/ui/`, `/main.css`, `/darktheme.css`) and shows `/offline.html` when a page navigation fails at the network. It never handles `/api/`, plugin and terminal paths, a non-GET request, a request with `Range` or `Authorization`, or an event stream. A page answer with any status (login redirect, 401, 500) is passed through, and a page is never stored because `index.html` holds a one-time security token. A response is stored only when it is OK, `basic`, not redirected, not `text/html` and not `no-store`: without that, the login page that `/main.css` answers without a session would be cached as a style sheet.

The build token in `sw.js` is the version plus 12 hex characters of a hash over the embedded `web/` folder (the newest file time with `-dev`), so every build gets its own cache even when the version number is the same. A new worker waits; the person taps Reload.

## Decisions

- Block uses the access rule blacklist (visible on the Access page) with an Undo toast. A timed ban (`/api/abuse/ban`) is not offered on the phone.
- Allow uses the same fix the Blocked page offers (`access-ip-allow`, with the server's preview text and an Undo token). When the server offers no such fix, the card shows "Open details".
- The aggregate `GET /api/phone/home` of the design is not built: Home makes four small requests in parallel, which was not measured as slow. Build it if a VPN round trip turns out to matter.
- WebKit is not available in the test environment, so iPhone runs use Chromium with the iPhone user agent.
