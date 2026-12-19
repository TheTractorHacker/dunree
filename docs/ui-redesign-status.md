# UI redesign status (beta.12)

Where every menu page stands against the approved design (Dunree blue, hairline cards without resting shadows, plain wording, tabular numbers, no coloured edges, motion that explains). Before and after screenshots of the whole app are made by `tools/ui-audit/walk.py`.

## What was already true

The admin UI is built on one component kit (`src/web/ui/zxui.css`, `script/uxkit.js`): every page has a header with a title, a one-line purpose and its main action, stat tiles, cards, aligned tables, grouped forms, empty states with a next step. Home, Security Overview and the navigation got the concept redesign in beta.11.

## What this pass changed for every page (kit level)

- Cards, tiles, segmented controls and tables lose the resting shadow; one 1 px hairline (`#e3e5ea`) outlines everything.
- Stat tiles match the Home tiles (semi-bold label, 32 px tabular number).
- Callouts, toasts and banners no longer have a thick coloured left edge: a tone hairline (callouts) or a tone dot / tick (toasts).
- Motion system on every page: see [ux/motion.md](ux/motion.md). Page enter, staggered reveal, number count-up, menu groups, dialogs, drawers, toasts, reduced-motion support.
- Navigation: sliding page marker, smoother groups, desktop icon rail (`[`), phone sheet that can be pulled down, breadcrumb transition, hover and press states.

## What beta.12 added

- **Status** was re-laid out: status strip, four numbers, traffic over time next to network in and out, the traffic map across the full width (it grows taller to show every rule instead of cutting nodes off at the edges), health, latest visitors next to visitor locations, summary numbers, then top paths, request methods and system resources. The page is about a fifth shorter at 1366 px and the same width rules hold on a phone.
- **Page views** (`zxpage.js`, `.zx-viewbar`, `data-zx-view`): a long page shows one group at a time, with a segmented control on top. The choice is remembered per page in this browser, Ctrl K and links inside the page open the view that holds a setting, and the sections without a view always show. Used on Listeners (4 views), Statistics (4), Security Center overview (3), Uptime Monitor (2), Encrypted Client Hello (2), Tunnels (2) and the AI assistant (2). A browser preference (`dunree_views_all`) shows every view at once; the UI smoke uses it.
- **Loading placeholders**: any table cell, list item or note whose text is "Loading..." gets shimmering bars (`zx-loading`, from `zxmotion.js`); the words stay for screen readers and the class is removed when the text changes. No page needs its own skeleton markup any more.
- **Row removal**: a row removed in place (the WAF API allow list) fades out first. Lists that are drawn again from the server after a delete (HTTP Proxy, Access Rules, users) still swap their rows at once.
- **Navigation and motion** (committed earlier on this branch): sliding marker, icon rail, phone sheet, page enter, staggered rows, count-up, toasts, dialogs, reduced motion. See [ux/motion.md](ux/motion.md).

## Page by page

Legend: **R** own layout work (beta.11 or beta.12), **V** split into views in beta.12, **P** page specific polish, **K** built on the kit layout in beta.9 to beta.11 (header with purpose and main action, stat strip where there is data, grouped or numbered cards, aligned tables with row actions, explained empty state, danger zone) and not laid out again in beta.12; it takes the kit changes (hairlines, tiles, callouts, motion, loading placeholders). K does not mean untouched or unreviewed: it means that on a screenshot review at 1366 px no layout problem was found that a new layout would fix.

| Area | Page | State | Notes |
|---|---|---|---|
| Overview | Home | R (beta.11) | Needs you, four numbers, 24 h chart, sites card |
| Sites | HTTP Proxy | R (beta.15) | summary strip, state pill with answer time, protection "N of 5" with named gaps, Limit column; editor sections as a tab strip (the single staged save bar of the concept is not built: the editor still saves per control) |
| | Default Site | K | |
| | Error pages | K | |
| | Redirection | R (beta.15) | Try an address (server side, same matching as a visit), Try it per rule; add form unchanged |
| | Folders (paths) | K | |
| | Stream Proxy | K | |
| | Static Web Server | K | |
| | Advanced: new rule form | K | |
| Security | Security Overview | R (beta.11) | protections wall, do these first |
| | Security Center | V | overview in three views (baseline, blocked traffic and events, backends and system); the other sections were already single-purpose |
| | WAF | R (beta.16) | five page tabs (Overview, Coverage, Events, Tuning, Rule library), the mode switch in the header, overview with 24 h chart, numbered Do this next, latest events with Why?, per-site list; the settings sections sit under Tuning |
| | Rules | P (beta.16) | Try a request button next to New rule; the rule list and request tester were already in place |
| | Access Rules | P (beta.16) | Always allow / Always block strip above the lists |
| | SSO / OAuth2 | R (beta.16) | Step N of 3 line, new step 3 Test it (Test the login server, nothing saved) |
| | CAPTCHA | K | provider card, sites table and live preview already match the concept board |
| Certificates | TLS / SSL Certificates | R (beta.16) | one banner with one action for every site without a certificate and the plain reason of the last failed order, 90-day timeline, expiry bars, quiet one-line numbers |
| | ACME Client | K | |
| Traffic | Status | R | see above |
| | Statistics | V | Sites, Visitors, Devices and software, Requests (3141 px down to 1241 px at 1366) |
|  | Visitors | R (beta.16) | hourly chart with requests and refusals, chip filters, side panel with the sites it asked for, why it was blocked, Block this address / Never block |
|  | Uptime Monitor | R (beta.16) | monitors and settings views, 30 daily bars per site in the row detail (from /api/utm/daily) |
| Settings | Settings | K | |
|  | Update | R (beta.16) | what is new and the four steps in the hero, history of changes with See changes (diff), installed updates, rollback box |
| | History | K | |
| | Utilities | K | |
| Advanced > Network | Listeners | R (beta.15) | seven sections as a list on the left, one at a time; port, HTTP address and timeouts staged under one Save bar, switches still apply at once (the concept staged everything: not done) |
|  | Trusted Proxies | R (beta.16) | Cloudflare as one managed group, one-click presets (Cloudflare, NetBird or Tailscale), My own |
| | Tunnels (zrok) | V | Your tunnels, Install and connect |
| | Encrypted Client Hello | V | Set up, Fallback certificate |
|  | Network Interfaces | R (beta.16) | one card per network card with its addresses and what kind they are |
| | Network Tools | K | |
|  | DNS Cleanup | P (beta.16) | three-step strip (connect, mark, move to trash) that follows the page state |
| Advanced > Fleet & HA | Fleet | K | |
| | Cluster / HA | R (beta.16) (beta.11) | |
| Advanced > Plugins | Plugin Manager | R (beta.16) (beta.11) | |
| | Add-ons | K | explained empty state with three ways to add a source |
| Advanced > System | AI assistant | V | Ask the assistant, Model and permissions |
| | API Tokens | K | |
| Advanced > Help | Guides, API | K | |

## Known gaps

- Most pages are K, not R. A review of the K pages at 1366 px (HTTP Proxy, Default Site, Folders, Stream Proxy, SSO, CAPTCHA, Add-ons, Update, History, Fleet, Network Interfaces, Guides were looked at one by one) found them already laid out like Home: stat strip or status banner first, grouped cards, aligned tables, explained empty states. Pages not looked at one by one in this pass: Redirection, Error pages, Static Web Server, Advanced rule form, WAF, Rules, Access Rules, TLS, ACME, Visitors, Settings, Utilities, Trusted Proxies, Network Tools, DNS Cleanup, API Tokens, API (they passed the automatic whole-app walk and audit only). One real defect was found and fixed: the Guides cards showed raw ** markers. Long K pages that could still be split into views: Update, CAPTCHA, WAF, SSO. If a page feels wrong to you, name it.
- Lists that are drawn again after a delete do not fade the removed row out (see above).
- The motion has been checked by a smoke test (marker, rail, reduced motion, no overflow, views) and on screenshots, never on a real low end phone.
- The Status traffic map shows its hint to drag when a map would need a height above 820 px (about 20 rules and more); below that it fits.
