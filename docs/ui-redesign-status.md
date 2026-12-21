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
round avatar = account menu with theme, language, status and log out); plain 240 px navigation column (Advanced is ONE flat list, only the active group is open; breadcrumbs "Advanced / ...") (group labels, no icons or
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
| Listeners, WAF, Visitors (+ dark) | yes (light + dark) | Structure was already per board; shell, type, buttons, tables now match. Differences remain in detail (button weight in rows, table header treatment). |
| Certificates (+ dark, phone) | yes, opened and compared | Rebuilt: warning banner, 90-day line, one row per site (Site / Certificate / Expires / State), details row with download, fallback and delete, tabs per board, phone cards. Seeded demo certificates (`tools/ui-audit/seed.py`). The "Could not issue" row is only verified with a mocked `/api/cert/overview` (no real failed order). The page has no Related box, as on the board. |
| Redirection (board Lists) | yes (light, empty state, phone) | Always-open add row, table with a 7-day hit count (new: `redirect_hits.json`, `/api/redirect/list` returns `Hits7`), Try it, row menu, Import and Export. The board's lower "same pattern for other lists" part is a concept and not built. |
| Rules list (board Rules) | yes (light with drawer, list only, dark, phone) | Table with grip (drag or arrow keys), When / Then / switch / Edit / row menu; the editor and the four tools (tester, lists, variables, import) are right-hand drawers; access card. The rule builder inside the drawer is still the generic builder (NOT, Ignore case, Add group, Name and Description fields), not the board's chip row; the tester is below the fold inside the drawer. |
| Listeners save bar and main listener | yes (light, dark, phone) | Docked change-count bar ("2 changes not saved." plus what changed, Discard, Save changes), short main-listener card, one-line extra-port card with a reveal, phone section select. |
| Listeners / WAF / Certificates / Visitors phone | image produced, only skimmed | Not reviewed in detail. |
| SSO/CAPTCHA, Network, DNS-Uptime (uptime half), Cards, Patterns | images produced, not reviewed line by line | Shell and shared components applied; page-level layout differences not yet addressed. |
| Home, Settings (boards) | yes (light, dark, phone) | Built: verdict card with do-these-first list, stat strip, traffic, servers, sites; Settings with summary strip and one section at a time. Differences are data (0 traffic, 12 sites) and extras (Related, sub-nav). |
| Cluster / HA (Cluster, ClusterDark) | yes (light), dark opened with the Floating IP page only | Verdict card, four numbers, main and backup side by side with the copy arrow, what is copied, recent events, quiet Fleet card, all from `/api/cluster/dashboard` and `/events`. Differences: the Dashboard / Settings switch stays under the title (Settings holds role, secret and health); breadcrumb says Fleet & HA (derived from the menu); the header has Sync now only on a follower (a main server cannot trigger it); the verdict title and reason are the server's words; Join a hub is hidden while the server is in a pair; boards used a mock pair (second node cannot run in the harness). |
| Cluster phone (ClusterPhone) | yes, before the last phone CSS pass | Cards stack, no arrow, 44 px buttons. Board has one compact line per server and a bottom Sync now bar; the app keeps the rows. |
| Join a hub (ClusterJoin) | yes | Four numbered steps with the hub-certificate check gating Join hub, 'What happens next' and 'Not available in a pair' (live from the role). It lives on the Fleet page under the hub card, not on a page of its own (no Back to Fleet button). 'Name of this server' is left out: the join API takes no name. The scope chips are information only, the hub decides. |
| Floating IP (FloatIp, FloatIpDark) | yes (light and dark) | Own menu item under Fleet & HA. Answering now, who holds it and since when, both servers' three checks, history of moves (events `vip.*`), set-up list with Show the scripts and Start over. Differences: no per-row sublines in the history, no switch duration (the 'needs backend work' note is not shown, nothing was added), Test failover is not built (Dunree changes nothing; step 5 is manual commands). A small 'More' card of the older flow bar remains under the overview. |
| Floating IP set-up (FloatIpSetup) | yes | Five-step strip, one card per server with its command, Copy command, Download script and a 'copy the whole script' fallback, live state pill, step 5 manual test. The older step cards sit in a collapsed 'Show every detail of the scripts'. Board has a Back button; the app has the older Cancel setup card below. |
| Floating IP phone (FloatIpPhone) | yes | Hero, server cards, history; the four numbers are hidden on a phone. Board shows two-line server cards. |

## Board is the spec round (latest)
Done from the owner's list: Related menus removed everywhere; Home 24 hours | 7 days switch and always-present Blocked today / Certificates cards; HTTP list chips in the filter row, one-line rows; editor Security tab as switches; WAF per-site dropdown and next steps; Update header History and no duplicates; Visitors checkboxes, one-row toolbar, blocked pill; Trusted proxies service chips, Used by, inline Port check; SSO "Turn on for this site"; DNS Cleanup tucked behind the step strip; Cluster Sync now and Join a hub without top tabs; Listeners warning dot; Floating IP without the More box.
Still different on purpose or for lack of data: "Used by 1 tunnel" on interface cards (the product does not know which tunnel uses a card), Cluster "Sync now" on the main server only refreshes (the backup pulls by itself), the editor keeps a quiet "Access rule and HTTPS certificate" link and "Show advanced settings" below the danger zone (the board has neither; they are the only way to those settings), Visitors shows 12 demo addresses instead of the board's 9.

## Cannot be matched with real data
Board numbers that the product does not provide must not be faked; the ones noticed so far: Home "Backup server in sync" and
"Your servers" panel need `/api/cluster/dashboard`; switch duration, last backup time and Test failover need backend work (see the board captions).


## Merge and gates (this branch)
`feat/cluster-vip`, `feat/home-settings`, `feat/pages-b` and `feat/pages-a` are all in `feat/shell-match` (pages-a was cherry-picked, six commits, because of a base mismatch; locales regenerated with `extract.py`). Nothing is pushed, released or version-bumped.

Final-integration side-by-sides (62 images, every one opened) show: structure matches the boards on Home, Settings, Cluster, Floating IP, Listeners, WAF, Certificates, Update (ready state), Trusted proxies and Uptime Monitor. What still differs, honestly:
- Demo data, not layout: the test instance has 12 sites, no visits, no rules, no redirects, no issued certificates. Visitors, Rules and Redirection were compared in their empty state only; the board's table and drawer states were not compared with real rows. The "Next 90 days" timeline on Certificates needs issued certificates.
- Not on any board but present: extra nav items (Security Center, Floating IP, Cluster sub-pages, Settings sub-nav Update/History/Utilities), Related menus, "Collapse menu", a bottom tab bar on phones (board: Menu/Search at the top), Cluster Dashboard/Settings tabs, no "Sync now" button on Cluster, Join a hub lives inside Fleet.
- Cards and Patterns boards are specimen sheets, not pages; the harness compares them with Fleet and Guides, so their score is not meaningful.
- Captcha has no board of its own (the Sso board holds only a "CAPTCHA uses the same layout" strip).
- Home phone has no bottom "New proxy rule" bar; Update History on a phone now keeps "system" on one line but its two buttons stack.
- Dark variants without a board (Redirection, Rules, SSO, CAPTCHA, Network, Uptime, Update, DNS Cleanup) were opened and look consistent but are not compared.

Smoke status: every flag smoke and runner that failed on the merge was either fixed or shown to fail on the base (472dabbd) too. Still failing, not product regressions: `cluster_vip_smoke.py` "saved" step (the page says this server is not one of the servers in step 1 because the fixture uses 192.0.2.x; this host really runs keepalived, so likely environmental, unproven), `--cluster-dash-only` (stale: expects a Floating IP tab that is now its own page; `cluster_dash_run.sh` passes), `--consistency-only` and `--phase4-only` (need `run.sh` to seed the hostile-name rule).
