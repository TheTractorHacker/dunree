# UI redesign status (after beta.11)

Where every menu page stands against the approved design (Dunree blue, hairline cards without resting shadows, plain wording, tabular numbers, no coloured edges, motion that explains). Before and after screenshots of the whole app are made by `tools/ui-audit/walk.py`.

## What was already true

The admin UI is built on one component kit (`src/web/ui/zxui.css`, `script/uxkit.js`): every page has a header with a title, a one-line purpose and its main action, stat tiles, cards, aligned tables, grouped forms, empty states with a next step. Home, Security Overview and the navigation got the concept redesign in beta.11.

## What this pass changed for every page (kit level)

- Cards, tiles, segmented controls and tables lose the resting shadow; one 1 px hairline (`#e3e5ea`) outlines everything.
- Stat tiles match the Home tiles (semi-bold label, 32 px tabular number).
- Callouts, toasts and banners no longer have a thick coloured left edge: a tone hairline (callouts) or a tone dot / tick (toasts).
- Motion system on every page: see [ux/motion.md](ux/motion.md). Page enter, staggered reveal, number count-up, menu groups, dialogs, drawers, toasts, reduced-motion support.
- Navigation: sliding page marker, smoother groups, desktop icon rail (`[`), phone sheet that can be pulled down, breadcrumb transition, hover and press states.

## Page by page

Legend: **R** redesigned to the concept (own layout work), **P** page-specific polish in this pass, **K** on the kit and updated through the kit-level changes above, with no layout change of its own.

| Area | Page | State | Notes |
|---|---|---|---|
| Overview | Home | R (beta.11) | Needs you, four numbers, 24 h chart (lines draw in), sites card |
| Sites | HTTP Proxy | K | table, stat tiles, drawer editor |
| | Default Site | K | |
| | Error pages | K | |
| | Redirection | K | |
| | Folders (paths) | K | |
| | Stream Proxy | K | |
| | Static Web Server | K | |
| | Advanced: new rule form | K | |
| Security | Security Overview | R (beta.11) | protections wall, do these first |
| | Security Center | K | overview merged into Security Overview in beta.11 |
| | WAF | K | |
| | Rules | K | |
| | Access Rules | K | |
| | SSO / OAuth2 | K | |
| | CAPTCHA | K | |
| Certificates | TLS / SSL Certificates | K | |
| | ACME Client | K | |
| Traffic | Status | P | the green / black hero block is now a white card with a state dot; map still clips (see gaps) |
| | Statistics | K | |
| | Visitors | K | |
| | Uptime Monitor | K | |
| Settings | Settings | K | |
| | Update | K | |
| | History | K | |
| | Utilities | K | |
| Advanced > Network | Listeners | K | |
| | Trusted Proxies | K | |
| | Tunnels (zrok) | K | |
| | Encrypted Client Hello | K | |
| | Network Interfaces | K | |
| | Network Tools | K | |
| | DNS Cleanup | K | |
| Advanced > Fleet & HA | Fleet | K | |
| | Cluster / HA | P | the large tinted verdict block is a white card with a tone hairline; the 6 px coloured edge on the floating-IP banner is gone |
| Advanced > Plugins | Plugin Manager | P | the tag map is two numbered steps with labelled Add / Remove buttons |
| | Add-ons | K | |
| Advanced > System | AI assistant | P | proposal box no longer has a coloured left edge |
| | API Tokens | K | |
| Advanced > Help | Guides, API | K | |

## Known gaps

- Most pages are consistent and modern but have not been re-laid-out one by one; a page by page restructure (merging tabs, rewriting long pages such as Statistics, Status and WAF into fewer, calmer sections) is still open.
- Status: the traffic map iframe clips its outer nodes when there are many rules (pre-existing, drag to see the rest).
- Skeleton loaders exist as classes (`.zx-skeleton`, `tr.zx-skeleton-row`, empty `.zx-stat__value`) but only the empty stat value is applied automatically; pages still show their own "Loading..." text in places.
- Row removal uses `ZxMotion.removeRow` only where a page calls it (none yet); rows that are removed disappear without a transition.
- The motion smoke checks behaviour (marker, rail, reduced motion, no overflow), not how it looks; nobody has judged the feel on a real low-end phone.
