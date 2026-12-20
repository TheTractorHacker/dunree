# UI redesign status (feat/shell-match, towards 1.0.0-beta.19)

Rewritten honestly. Earlier versions of this file said pages "match the board" without a visual comparison; that was wrong. A page is
listed as matching only when its side-by-side image (board left, app right) was opened and the remaining differences are written down.

## How fidelity is checked

`tools/ui-audit/boardshot.py` renders each approved concept board (`tools/ui-audit/boards/*.dc.html`, the specification) and the real
page on a throw-away instance seeded with demo sites (`seed.py --domain .lan`), writes `sbs/<page>.png` (board left, app right) and a
score = 100 x (1 - mean grey difference / 255). The score is only a pointer (most pixels are white, so a bad layout still scores
about 90); the images are the review. Pages without a board are shot app-only ("NO BOARD" on the left).
Run: `PY=$HOME/ui-test-tools/py.sh; $PY tools/ui-audit/boardshot.py --url http://127.0.0.1:PORT --out DIR [--only http,waf]`.

## Shell (all pages): done and reviewed

Inter 400-700 variable, self-hosted (`web/fonts/inter.css`, SIL OFL in `web/fonts/inter/OFL.txt`), tabular numbers; board tokens
(light and dark); 52 px top bar (mark + "Dunree" 19 px bold, Online pill and attention pills, search field with Ctrl K, Recent button,
round avatar = account menu with theme, language, status and log out); plain 240 px navigation column (group labels, no icons or
chevrons, blue-tint active pill, sub-items indented 14 px). Relocated, not removed: menu filter -> search field / Ctrl K (the `/` key opens it),
Recent block -> top bar Recent button, theme and language buttons -> avatar menu, "blocked today" pill -> avatar menu (Status),
icon-rail collapse -> button at the foot of the column (and `[`). Phone keeps the bottom bar and More sheet. Page header 28 px,
stat strip is one card with dividers, shared buttons/tables/cards follow the board sizes (`web/ui/shell.css`).
Control borders in the top bar stay at the 3:1 token (the board's #cfd3da border fails the contrast gate of `topnav_smoke.py`).

## Pages

Scores are from the last full harness run (`scores.md` in the image folder). "Reviewed" = side-by-side image opened by the author.

| Page (board) | Reviewed | State and remaining differences |
|---|---|---|
| HTTP Proxy list (Main, HttpDark) | yes | Shell, stat strip, tabs match. The filter row and tags sit inside the table card (board: above it); states show real data (Down/idle when the demo upstream is off). |
| HTTP Proxy phone (HttpPhone) | yes | One card per site; "No limit" no longer lies outside the card. Filter segment still 3 px too wide at 390; bottom bar covers the first card in full-page shots. |
| Site editor (HttpEditor) | yes | Right-hand 504 px drawer, five tabs always visible, header with tag/host/address, Security tab = "N of 5 protections" bar + switch rows + danger zone. HTTPS, WAF and rate limit are live switches; Login and Security headers are "Set up/Change" buttons that jump to the Advanced card (they need provider settings). No "Running" pill and no sticky save footer text as drawn (the existing save bar is used). The Easy/Advanced switch and Apply preset sit under the title. |
| Update (Update) | yes | Hero, collapsible settings, history match in structure. The board's "ready" state (what is new, four steps) only appears when a release exists; on this demo instance there is none. Database and Preflight cards come before History (board: History then Roll back). |
| DNS Cleanup (DnsUptime, left part) | yes | Fixed per the owner's list: column widths, names break at dots/hyphens only, mono only for record values, long TXT values clamp with click to expand, missing-address callout is a collapsible chip list, Records/Trash is a tab bar, disabled buttons have a flat disabled style and show the marked count, header text no longer wraps early. Checked at 1785, 1366, 820, 390 and dark. |
| Listeners, WAF, Certificates, Visitors (+ dark) | yes (light + dark) | Structure was already per board; shell, type, buttons, tables now match. Differences remain in detail (button weight in rows, table header treatment, empty vs seeded data: the demo has no certificates, so the 90-day timeline is not drawn). |
| Listeners / WAF / Certificates / Visitors phone | image produced, only skimmed | Not reviewed in detail. |
| Lists, Rules, SSO/CAPTCHA, Network, DNS-Uptime (uptime half), Cards, Patterns | images produced, not reviewed line by line | Shell and shared components applied; page-level layout differences not yet addressed. |
| Home (Home, HomeDark) | yes (light + dark) | Verdict card ("N things need you today", one button per item, collapses to one calm line when nothing needs you), four numbers, 24 h traffic chart with amber blocked bars, sites table (state, N of 5), servers with CPU / memory / disk, blocked reasons, certificates. All from real endpoints. Differences: no "7 days" switch on the chart (no 7-day hourly data exists); the board's "Backup server in sync" and the servers card need a paired cluster, otherwise the card says "No backup server is paired" with a Set up button; a "Later" button appears on a row when hovered; the board's wording of the needs is only used when the data says the same (site down, certificate days); crumbs read "Overview" as in the board. The old desktop on/off switch and rate-limit popover left the desktop Home (they stay on Sites and in the phone sheets); the latest blocked visitors keep their Block / Allow cards below the grid. |
| Home phone (HomePhone) | yes | Same cards in one column, 44 px buttons. Differences: the sites card of the board is not used on a phone, the existing site cards (switch, limit, search) stay below; "Later" shows next to each button; no fixed "New proxy rule" bar (the bottom bar stays); the subtitle is longer. |
| Settings (SettingsPage, SettingsDark) | yes (light + dark) | Four-number summary, section list (General, Updates and backups, Database, Elsewhere), one section at a time, General rows with Theme row (mirrors the top bar), save bar row, "Looked for something else?" card. "Last backup" is the time of the newest automatic settings copy (History, existing API), labelled as such; no new backend. Start page text says "Automatic opens Home" (what the code does; the board text said Status on a computer). |
| Settings phone (SettingsPhone) | yes | Sections as chips that wrap onto two rows (board: one scrolling row, all sections stacked on one page); the summary strip stays on a phone. |
| Cluster/HA, Floating IP (6 boards) | no | NOT BUILT. |

## Cannot be matched with real data
Board numbers that the product does not provide must not be faked; the ones noticed so far: Home "Backup server in sync" and
"Your servers" panel need `/api/cluster/dashboard`; switch duration, last backup time and Test failover need backend work (see the board captions).
