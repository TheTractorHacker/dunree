# Dunree change log

Dunree is a reverse proxy and web gateway published by Foley IT under AGPL-3.0. It is based on Zoraxy v3.3.6 by tobychui and imuslab and is an independent project, not endorsed by them (see `NOTICE`).

This file has two parts. The first part is the Dunree version line, which starts at v1.0.0-beta.1. The second part is the change log of Zoraxy as its authors wrote it, kept unchanged as the history of the code Dunree is built on.

# Dunree v1.0.0-beta.25 (2026-12-30)

A site now opens on an overview, saving shows you what will change, and the side menu is shorter.

## Site editor

- A new **Overview** tab shows on one page where the site sends visitors, whether it answers, its recent traffic and which protections are on and where each comes from.
- **Review changes**: before a change to a site is saved, you see what was and what will be, and press **Apply**.
- The tabs are now Overview, Upstreams, Routing, Security, Limits and Advanced. The overview replaces Easy mode. **Remove this site** is at the bottom of Advanced.

## Side menu

- Pages are grouped as Proxy, Security, Certificates, Observability, System and Help. Network, Servers and Access Management are under **More tools**.
- Renamed: the **Sites** group is now **Proxy**, **Folders (paths)** is **Path Routing**, **Redirection** is **Redirects** and **Static Web Server** is **Static Sites**.
- **Ctrl+K** finds pages under their new names.

## Looks

- Number boxes are short, with the unit written after them.
- The site editor uses the same switches as the rest of Dunree.
- Fewer "?" buttons where the explanation is already on the page, and more room in the rate limit defaults window.
- The guides use the new menu names and have new screenshots.

## Known limits

- With **More tools** open, the side menu can scroll on a short screen.
- The counts of refused requests and server errors on the overview start when you update. Earlier ones were not recorded.
- Over plain HTTP and HTTPS together, the HTTPS setting shows as covering all sites.
- The overview changes the backend address only for a site with one backend. With several, use the Upstreams tab.

# Dunree v1.0.0-beta.24 (2026-12-30)

Rate limits that are easier to set and to find, a full-page site editor, and guides with screenshots.

## Rate limits

- **HTTP Proxy > Rate limit defaults** turns a rate limit on for every new site. It is off until you switch it on, and sites you already have do not change.
- The same window holds **My own network is never limited** and the new **Also my own public address**, for computers at home that open a site by its public name.
- Changing the rate limit of several sites at once can now set what happens over the limit: refuse, or slow down.
- The rate limit box now shows under **Limits** in Easy mode. It was missing there.

## Finding things

- **Ctrl+K**: type "rate limit" to jump straight to the setting of one site, and type a word to find it in the guides.
- All eight built-in guides have a **Where to find it** section with screenshots.

## Interface

- A site is now edited on a full page instead of a side panel, and it opens faster.
- Dropdown lists match the rest of Dunree in current Chrome and Edge. Other browsers show their own list.
- In the side menu, the highlighted page and the one under the mouse no longer run into each other.
- Fixed: a window with a text box in it could fail to open.

# Dunree v1.0.0-beta.23 (2026-12-29)

Security fixes from a review of beta.21 and beta.22. Updating is recommended.

## Sign-in and admin

- Two-step sign-in codes are checked one at a time, so codes sent in parallel cannot get past the limit on wrong codes.
- Web terminal: a link now only fills in the form, and you press Connect yourself. The fingerprint and password questions name the server that is asking.
- The audit log records when a web terminal is opened and when HTTPS for the control panel is changed.
- The security overview, including its AI review and the read-only API, gives the number of admins without two-step sign-in, not their names.
- Renaming a user stops with an error if their two-step settings cannot be read, instead of dropping them.

## Rate limits

- Signed-in visitors: public share links no longer earn trust, and changing or removing the sign-in addresses ends trust already given.
- **Immich** and **Nextcloud** presets list fewer sign-in addresses. A site that already uses one keeps its list: apply the preset again to shorten it.
- Slow down: a request the visitor cancels still counts, so cancelled requests cannot add up to a burst. One site can hold at most 1,000 requests, and an IPv6 network counts as one visitor.

# Dunree v1.0.0-beta.22 (2026-12-29)

Rate limits that can slow visitors down instead of refusing them, more room for signed-in visitors, and three interface fixes.

## Slow down instead of refusing

- A site's rate limit now has a choice for visitors over the limit: **Refuse it (error 429)**, as before, or **Slow it down and let it through**. Slowing down suits apps that sync in bursts, such as a phone that was offline.
- A request waits at most 10 seconds, and at most 200 requests of one visitor are held. Anything beyond that still gets a 429.
- Existing sites keep refusing until you change them.

## Signed-in visitors

- Under a site's rate limit you can list the addresses in your app that only answer someone who is signed in. A visitor who gets such an answer is trusted on that site for 12 hours: ten times the limit, and rate limit, "forbidden" and "not found" answers do not count toward an automatic ban.
- Failed sign-ins and firewall blocks still count. Five refused sign-ins within a minute end the trust.
- Only list addresses that refuse a stranger. With nothing listed, nobody is trusted.
- Everyone behind the same internet connection shares the trust. It is kept in memory, so it starts fresh after a restart, and each server of a cluster learns it separately.

## App presets

- New: **Immich** and **Location tracking**.
- **Nextcloud** and **Home Assistant** now set a rate limit that slows down, with their sign-in addresses. Applying a preset never replaces a stricter limit you already have. Sites you set up earlier do not change.

## Fixes

- Dark theme: dialogs (for example the update confirmation) were white with light text and could not be read.
- The side menu no longer opens every group and then closes them while the page loads.
- Settings: the "Make this app installable" card has its side padding again.

# Dunree v1.0.0-beta.21 (2026-12-28)

Two-step sign-in and HTTPS for the admin interface, a new built-in web terminal, and a clearer certificate list.

## Certificate list in the New proxy rule dialog

- Each certificate shows what it covers, when it expires, and whether it is the default or about to expire. The ones that work for your address come first, and wildcard certificates are written `*.example.com`.
- Fixed: when two certificates covered the same name, one was listed as not covering it and drew a warning.

## Two-step sign-in for admin accounts

- Each account can require a code from an authenticator app as well as the password: **System > Utilities > Security**. The setup is guided, the QR code is drawn by Dunree itself, and you get ten one-time recovery codes. It is off until you switch it on; the Security Center recommends it.
- The password alone creates no session, a code works once, and wrong codes count on the same brake as wrong passwords. Switching it on or off signs your other sessions out; switching it off or making new recovery codes asks for your password.
- Lost phone: use a recovery code, let another admin reset it (Security Center > Admin accounts), or stop Dunree and run `dunree -reset_2fa=<user>` on the server.
- It is set per server (not copied by cluster or Fleet sync). API tokens keep working without a code.
- **Changed:** WebDAV with the admin accounts now refuses accounts with two-step sign-in, read-only accounts and disabled accounts, and counts wrong passwords. Use WebDAV's own credentials instead.

## HTTPS for the admin interface

- **New installations** serve the admin interface over HTTPS with a certificate Dunree makes itself: open `https://<server>:8000` and accept the browser's warning once. `http://` is redirected.
- **Existing installations do not change.** The Security Center warns about plain HTTP, and **System > Utilities > Security** has a guided switch, which can be undone.
- An explicit `-webui_tls` start parameter always wins. Docker: the new `WEBUI_TLS` environment variable.

## Web terminal

The web terminal (Web SSH) is now part of Dunree. The bundled GoTTY helper programs are gone: Dunree connects to the server itself, without starting another program or opening another port, and no SSH program needs to be installed.

- It works on every platform, including macOS on Apple silicon, FreeBSD, riscv64 and mipsle.
- Before the first connection to a server you see its fingerprint and accept it. If the server's identity changes later, the connection is refused. Accepted servers are kept in `webssh_known_hosts` in the configuration folder.
- You can sign in with a password, answer the server's extra questions (such as a one-time code), or choose a private key file.
- A terminal closes when you sign out, or after 30 minutes without any activity. Up to 8 terminals can be open.

## Changes that may affect your setup

- SSH keys, `~/.ssh/config`, `~/.ssh/known_hosts` and the SSH agent of the account Dunree runs as are **no longer used**. Choose a key file in the terminal page instead. Servers you connected to before ask for their fingerprint to be accepted once more.
- The `/web.ssh/` address no longer exists.

# Dunree v1.0.0-beta.20 (2026-12-24)

**Security fixes: please update.** Most of these were present in earlier betas. The side menu is new as well.

## Security

- **Built-in SSO: a sign-in for one site now works on that site only,** and a user's allowed hosts are checked on every request. In earlier versions a signed-in user's session for one site was accepted on other SSO sites, and backends received the SSO cookie. Visitors get a new site session on their next visit, without signing in again while their portal session lasts.
- **Web terminal (Web SSH) is private to the admin interface.** Its helper listened on every network interface without a password while a terminal was open. Without `-sshlb`, the server's own addresses are refused however they are written.
- **A rule whose upstream is another rule's name** now applies that rule's access lists, WAF, limits and password. If that rule uses SSO, OAuth2 or forward auth, the request is refused and the log says why.
- Rules with a login drop identity headers sent by visitors, forward auth is given the host name in one spelling, `..` cannot leave a backend's base path, the backend address is no longer sent in a response header, folder paths check the origin of WebSocket connections, and a restricted SSO user cannot probe which hosts are protected.
- **Admin sign-in.** Wrong passwords are slowed down without any setting, signing out ends the session on the server, login timing no longer shows which user names exist, long or multi-line names cannot fill or forge the logs, read-only accounts cannot probe ports or restart the proxy, and a way to load panel pages without signing in is closed.
- **What strangers see.** The health address answers the public with the status only; the default site never connects to another program's port; hidden files are never served by the static web server; the version and number of accounts are not reported before sign-in.
- **On disk.** Proxy rule files are readable by their owner only, other local users lose access to the config folder, and passwords and tokens in URLs are written to the logs as `***`.
- A visitor can no longer use the `Connection` header to remove the signed-in user or forwarded host that Dunree adds for the backend. A rules engine "skip sign-in" no longer passes the SSO cookie on, a WebSocket from another website is refused before the backend is contacted, and the health address gives forwarded visitors no floating IP details.
- Overlapping edits of access lists and proxy rules no longer lose changes.
- Third-party licence notices now list everything that is distributed.
- Less processor time and memory per proxied request.
- Two plugins started at the same moment can no longer be given the same port, which left one of them switched off.

## Side menu

- Each entry has its own icon tile, and entries that need attention carry a badge.
- A block shows this server's health, with processor and memory meters.
- "All tools" opens search, "All plugins" lists installed plugins, and the collapsed menu opens its groups as flyouts.
- On short screens the graph, meters and server block make way for the menu entries.

## Changes that may affect your setup

- Folder paths match whole path segments: `/app` no longer takes `/apple`.
- WebSocket connections to a folder path from another website are refused. There is a checkbox on the folder path to allow them.
- An upstream written as a rule's name is only served by that rule on one of this proxy's own ports, and only for the exact rule name (not an alias or wildcard). Otherwise the request goes to that server over the network.
- Forward auth: a port in the Host name is passed on only when it is the port the request arrived on.
- Web terminal: connecting to this server's own network address now needs `-sshlb`, and a terminal that is not opened within a minute is closed.
- New installations answer unknown host names with "404 Not Found" and do not tell backends the software name. Existing installations are unchanged; the Security Center points it out (Listeners > Compatibility).
- Too many wrong passwords make an address wait 1 to 15 minutes. Signing out, and asking for a certificate through the API, need POST (with the CSRF token).
- Health address: monitors outside your network now get only `{"status":"ok"}`. Add them to the health allow list to keep the details.
- With the HTTP to HTTPS redirect off, plain HTTP for an HTTPS-only site now gets the default site instead of "400 Bad Request".
- With "refuse unknown names" on, a site without its own certificate is shown a placeholder instead of a default certificate that does not cover it.
- New installations refuse TLS connections for unknown names (including by bare IP address), keep the static web server to this machine with folder listing off, and rotate logs at 100 MB (10 files). Existing installations keep their settings; the Security Center warns where one is open.
- The config folder and proxy rule files are no longer readable by other local users. New log files are not readable by other users either, and the service files set `UMask=0027`.

# Dunree v1.0.0-beta.19 (2026-12-23)

**Security fix: please update.** The admin interface has been redesigned as well. Nothing you stored changes.

## Security

- **Stored cross-site scripting in the admin interface (present in earlier betas, including beta.18).** Some pages showed stored text without making it safe first. Text planted in the right place could then run as code in the browser of an administrator who opened the page, and act with that administrator's sign-in.
- **Who could plant it.** It depends on the page: someone who can change settings (another administrator, or a script with an API token), whoever publishes a plugin in a plugin store you added, a device on your network through the name it shows in the IP scanner, or whoever can name files or containers that Dunree lists. If you keep query strings in your logs, an ordinary visitor whose request was blocked could also plant it, through the list of recent blocks on the Security overview.
- **What changed.** Text is now made safe wherever these pages show it, the logout page of the Dunree login included, and plugin store links that would run code are dropped. A new automated check loads the pages with hostile text to keep it that way.
- **What to do.** Update. If other people can change your settings or hold API tokens, it is also worth checking that you recognise all of them.

## The redesigned admin interface

The pages now follow one approved design, in light and dark, on a computer and on a phone.

- **Navigation and top bar.** A plain menu column and a slimmer top bar with search (press /), Recent and an account button that holds theme, language and the blocked-today count. Advanced is one flat list; less used tools are under "More tools". The text uses the Inter font, shipped with Dunree, so nothing is loaded from the internet. The "Related" menus are gone.
- **Home.** It starts with what needs you today, one button for each item, or says that nothing does. Below are the four main numbers, the traffic chart (24 hours or 7 days), your sites and servers, why requests were blocked and which certificates run out first.
- **Smooth traffic graph.** The Home chart is now a smooth line that still shows the true values.
- **DNS Cleanup.** A much shorter page: three steps, one list of the records that need a look (with All records and Trash), one short reason for each, and a bar for what you picked. Search, filters and the other tools are behind the domain button. You still confirm with your password before anything is removed.
- **Floating IP has its own page** under Advanced: which server holds the address now, the checks of both servers, when the address moved, and set-up with one card per server.
- **Cluster / HA.** One answer in words, the main and backup server side by side, what is copied and recent events. Joining a hub is four steps.
- **Sites and the site editor.** The list shows the full upstream address and how many requests were blocked. The editor's Security tab has a switch for each of the five protections.
- **Settings, lists and the other pages.** Settings shows one section at a time and has a theme choice. Rules, Listeners, Redirection (with a count of how often each rule was used), Error pages, Folders, Static web server, Default site, Certificates, Visitors, WAF, SSO, Update and Trusted proxies have new layouts.

## Also new

- A folder of a site can be switched off without removing it.
- Trusted proxies: one-click address ranges for more services, and a port check.
- The "sites down" counts in the top bar, Status and Security overview include every server that does not answer, also when there are more than ten.

# Dunree v1.0.0-beta.18 (2026-12-20)

Closes the gaps between the approved page designs and what beta.16 shipped. Nothing you stored changes; every page, link and API keeps working.

- **Site editor.** The sections now follow the design: General, Upstreams, Security, Limits, Advanced. Upstreams lists each server with its state and answer time (from the uptime monitor), load balancing, health check and path routes. Limits holds the rate limit (with the own-network option), request size and timeouts, and WebSocket timing. The HTTPS certificate moved into Security; the Routing and TLS sections were folded into Upstreams, Security and Advanced. Every control is still there (the old names still open the right section). One Save bar for the whole editor, as before, with Discard and the leave-page guard.
- **Listeners.** Every setting is staged under the one Save bar, the switches included (plain HTTP, HTTP redirect, HTTPS, HTTP/3, PROXY protocol, client IP clean-up, own network skips rate limits, development mode, old names). Turning a switch changes nothing until Save; Discard puts it back; if one of several changes is refused the others are kept and the bar names the one that failed. The TLS version slider, the cipher profile and the security-header preset keep their own buttons.
- **Update.** When GitHub limits this address or cannot be reached, the page keeps the last known release and says "Dunree could not reach the update server just now. Your version is fine; try again in a few minutes." No error toast and no 429 in the browser console (`GET /api/updater/check` now answers 200 with an `unavailable` object and the last known `result`); Dunree tries again quietly after 1, 2, 4 and 8 minutes, then every 10 minutes.
- **Smoke tests.** New checks for the section tabs, the upstream state rows, staged switches (stage, discard, save) and the update page when the update server is unavailable.

# Dunree v1.0.0-beta.17 (2026-12-20)

A ban made on one site no longer locks a visitor out of every site. Before this, a phone that was rate limited on one site could find itself, and then its VPN, blocked on all of your sites.

- **Bans are per site by default.** Under Security Center, then Auto-ban, a new card **Where a ban applies** has the switch **Block a visitor on: This site only / All my sites**. A visitor who trips a detector on one site is refused only on that site. Existing installations become per site too (a configuration that never chose is treated as per site; `BanScope` is `site` or `all` in `/api/abuse/config` and `/api/abuse/setConfig`, and a script that does not send the field keeps the owner's choice). Choosing **All my sites** is kept. The old on/off box "Count per proxy rule" is gone, because this replaces it.
- **Bans from before the update keep working.** A ban that applied to all sites stays in force until it ends, and the list **Banned right now** has a new **Where** column that says **All sites** or the name of the site. A ban you add yourself, or that a script adds through the remote API, keeps the scope it was given; with no site named it covers all sites, as before. Failed sign-ins to the admin panel only ban the admin panel (shown as **Admin panel**), never your sites.
- **Hitting a rate limit does not count toward a ban in a new installation.** The detector **Hitting a rate limit** is off in a new configuration (it always was; now a test keeps it that way). The security detectors (exploit attempts, WAF blocks, failed sign-ins, failed CAPTCHA, scanning for pages, refused and unauthorised requests) keep their thresholds. An existing installation keeps its detector settings. If it has that detector on, Home, under **Needs you**, shows "Rate-limited visitors are banned automatically. Turn this off?" (or "...banned on all your sites..." when the scope is all sites) with a **Turn it off** button, and nothing changes until you press it.
- **You can see which mechanism blocked a request.** The detail of a 429 now reads "Rate limit, not a ban" and says whether such answers count toward an automatic ban and for how far. The detail of an auto-ban rejection reads "Auto-ban, this site only" or "Auto-ban, all sites" (Logs, Visitors and the blocked-requests list). The answers a visitor sees do not change: 429 is a rate limit, 403 is a ban.
- **Your own network and your VPN.** The beta.14 switch already stopped your own network from being rate limited and so from being reported. Now 100.64.0.0/10 (NetBird, Tailscale, carrier grade NAT) is also never banned automatically, like the private ranges, unless you turn on "Also ban local and private addresses".
- Help: the rate limiting guide has a new section, "A rate limit is not a ban (who is blocked where)".
- Tests: scope behaviour (a site ban does not block another site, a global ban from before still blocks, "all" works, a config from before beta.17 becomes per site, rate limit hits do not count by default, VPN range protected), and the Auto-ban page in the UI smoke.

# Dunree v1.0.0-beta.16 (2026-12-19)

The rest of the approved page designs: Security, Certificates and the Traffic, Settings and Advanced pages. Nothing you stored changes; every page, link and API keeps working.

- **WAF.** Five tabs across the top (Overview, Coverage, Events, Tuning, Rule library); the settings sections (Policy, API protection, Response leaks, Profiles, Exclusions) sit under Tuning. The mode switch (Off, Detection only, Block) is in the header on every tab. The overview shows the last 24 hours as one chart with the numbers, a numbered "Do this next", the latest events with "Why?" and every site with the mode it really runs in.
- **Certificates.** One banner says how many sites show a browser warning and has one button that gets a free certificate for each of them (it asks for the ACME e-mail once). When the last order failed, the banner says why in plain words, with a link to fix it (`GET /api/cert/overview`; failures are kept in memory only, at most 64). A 90-day timeline shows where each certificate runs out, with expiry bars in the table. The four numbers are a quiet single line.
- **SSO / Forward auth.** A "Step N of 3" line and a new step 3, "Test the login server": one harmless request to the address in step 1, nothing saved (`POST /api/sso/forward-auth/test`; metadata and link-local addresses are refused; viewers cannot use it).
- **Access Rules.** An "Always allow / Always block" strip above the lists. **Rules:** a "Try a request" button next to "New rule".
- **Visitors.** An hourly chart, filter chips, and a side panel for one address: which sites it asked for and why it was blocked (new hourly counters and per-address block reasons).
- **Update.** What is new and the four steps in the hero, and a history of changes with "See changes".
- **Network.** Trusted proxies keep Cloudflare as one managed group with one-click presets for other services; network interfaces are cards; network tools show example results.
- **DNS Cleanup and Uptime Monitor.** A three-step strip, the reason beside each record, a selection bar; uptime as 30 daily bars (`/api/utm/daily`).
- **Fleet, cluster, plugins, API tokens.** Nodes, followers and plugins as cards with state; API tokens as a table.
- **Not in this release.** CAPTCHA, ACME Client and some simple pages keep their earlier layout, which already matched the designs; `docs/ui-redesign-status.md` lists every page.

# Dunree v1.0.0-beta.15 (2026-12-19)

First batch of the approved page designs: the HTTP Proxy list, the site editor's tabs, Redirection and Listeners. Nothing you stored changes; every page, link and API keeps working.

- **HTTP Proxy list.** One summary strip replaces the five tiles: Sites (how many answer, which one does not), Fully protected, Need a look (what is missing most) and Requests today. Sites and Need a look filter the list; the segmented control gets a "Needs a look" button. Each row has a monogram, the name over its address, a state pill with the real answer time, and protection as "4 of 5" with a bar and amber labels that name what is missing (HTTPS, WAF, login, rate limit, hardened headers). A new Limit column shows the rate limit or "No limit". The count and the summary use the same function, so they cannot disagree.
- **Site editor.** The five sections are a tab strip across the top instead of a menu on the left; on a phone they share one row, nothing scrolls sideways.
- **Redirection: Try an address.** Type an address and see which rule a visitor would meet and where they would be sent, with the same matching as a real visit (`GET /api/redirect/try?url=`, read only, nothing is sent). Each rule has a "Try it" button that fills the box.
- **Listeners as a section list.** Seven sections on the left (Ports and HTTPS, Plain HTTP, TLS and protocols, Timeouts, Client IP and own network, Security headers for new sites, Development), one at a time; a phone gets the same list as a row. Saving behaves as before: the port, the HTTP address and the timeouts are staged under one Save bar, the switches still apply at once and say so. A remembered view that no longer exists falls back to the first.
- **Not in this release.** The other pages keep the earlier layout; see `docs/ui-redesign-status.md` for exactly which pages are redone and which are not.

# Dunree v1.0.0-beta.14 (2026-12-18)

Your own computers no longer get rate limited. A rate limit is meant for strangers, but the computers on your own network share one address range with the busy page loads, backups and sync jobs, so they could be refused (429) like anybody else. No existing setting changes by itself: a new installation starts with the new option on, an existing installation keeps its behaviour until you choose.

- **"Visitors on my own network skip rate limits".** One switch under Listeners > Headers > "Your own network and rate limits". Visitors with a loopback, private (10.x.x.x, 172.16-31.x.x, 192.168.x.x, fc00::/7) or link-local address then skip the site's rate limit, the path rule "rate_limit" action and the rules engine "rate_limit" action. A second box, "Also VPN addresses (NetBird, Tailscale)", adds 100.64.0.0/10. Before this the only way was to exempt each address by hand, and the path rule and rules engine limits had no exemption at all.
- **Per site.** The site editor (Security > Rate limit) has "Visitors on my own network": follow the setting in Settings, never limit them on this site, or limit them like everybody else (`RateLimitLocal` in the rule, form field `ratelocal`; copied by the cluster sync and the export).
- **It cannot be tricked into switching the limit off for strangers.** The address is the one the limiter already uses: forwarded headers are only believed from proxies you trust, so a made-up X-Forwarded-For from a public address is never "local". When Dunree sits behind a proxy or tunnel on your network that it does NOT trust, every visitor arrives from that private address with forwarded headers; such a request is NOT treated as local (it is limited like anybody else, counted, and Settings shows a plain note pointing at Trusted Proxies).
- **What stays on for everybody.** The admin login protection against guessing passwords, the CAPTCHA and SSO login limits, the WAF, access rules and blocks. The auto-ban never bans a private address by itself (unchanged).
- **A suggestion for existing installs.** When your own network was refused while the option is off, Home > Needs you shows "Your own network is being rate limited" with a "Turn it on" button, and Settings shows the same note. The card also shows how many requests from your own network skipped a limit.
- **API.** `GET` and `POST /api/proxy/ratelimit/local` (and `/api/v1/proxy/ratelimit/local`, read scope for GET, read-write for POST); viewers can read, not change.
- Help: the rate limiting guide has a new section, "My own computers get a 429". New smoke: `tools/ui-smoke/ratelocal_run.sh` (real requests through a throw-away instance).

# Dunree v1.0.0-beta.13 (2026-12-18)

Game servers. Stream Proxy gets a guided way to put a game server, such as a Minecraft world, behind Dunree, and statistics for it. No existing setting or stored rule changes: plain stream rules keep working and appear under "Other stream rules".

- **Add a game server.** A new button on the Stream Proxy page opens a three step drawer: pick the game, say where the server is, done. It knows Minecraft: Java Edition (TCP 25565), Minecraft: Bedrock Edition (UDP 19132), Valheim (UDP 2456 to 2458), Terraria (TCP 7777), Rust (UDP 28015), Counter-Strike 2 and other Source games (TCP and UDP 27015), Factorio (UDP 34197), and three "another game" choices where you type the port. The address your players type is shown while you fill in the form, with a Copy button. Under Advanced: custom ports, the PROXY protocol toward the game server (off, with a plain warning), timeout, an access rule and connection logging.
- **A tab for game servers.** The Stream Proxy page has two tabs, Game servers and Other stream rules, each with a count. The Game servers tab has a summary strip (servers up, players online now, traffic today), one row per server with its address, protocol, players now, state, a 5-minute graph and Stats, Stop or Start, Edit and a menu (Remove sits in the menu and asks first). A server that is running but does not answer shows an amber "Not answering". A game that needs several ports (Valheim) is one server: it starts, stops, edits and is removed as one, and its statistics are added together. On a phone the list becomes cards with large buttons and the add form fills the screen with its buttons at the bottom.
- **Statistics for each game server**, behind one switch: Statistics > Settings > "Show statistics for game servers" (on by default; `StreamStats` in `POST /api/stats/settings`). Players now, the most at once today and when, different players today, traffic today, a 5-minute graph and a 24-hour chart of players and traffic, the busiest players with when each was last seen, how much of the last 24 hours the server answered, the last time it did not, and players waiting for the server. Totals, today's peak, the 24-hour chart and the answering history are kept across restarts in a small file next to the stream rules (`gamestats.json`, mode 0600, no player addresses, written every five minutes and when Dunree stops). While the switch is off nothing is counted, probed or written. Read-only accounts can see the statistics but not change or reset anything.
- **Minecraft player count (optional, off by default).** For a Java Edition server Dunree can read players online, maximum, version and message of the day with the same two packets the game's server list sends. It never sends anything that changes the server, caps what it reads, and shows the message of the day as plain text. It can be switched on and off from the Minecraft status card.
- **UDP relay hardening for games.** An established UDP session allocates nothing per packet (checked by a test), the byte counters are atomic, log lines are only built when logging is on, and one rule keeps at most 4096 player sessions open so spoofed sources cannot use up the server's sockets.
- **Test fix.** The bounded counter test of the statistics package asserted a fixed overshoot of a deliberately soft cap and failed under load; it now checks what is guaranteed (it is trimmed, and the next quiet insert brings it under the cap).
- New guide: [Game servers](docs/guides/game-servers.md).

# Dunree v1.0.0-beta.12 (2026-12-17)

The admin interface moves and feels different, and the long pages got shorter. No setting, API or stored data changes; every page address (`#status`, `#globalsettings`, ...) and every saved setting keeps working.

- **Navigation redesign.** A marker slides to the page you are on, the menu groups open and close smoothly, hover, press and focus states are clear, and on a computer the menu can shrink to an icon strip (the button at the top of the menu, or the `[` key; remembered per browser). On a phone the page menu fades its backdrop in and out and can be pulled down by its handle to close. Breadcrumbs slide in.
- **Motion that explains what changed.** Pages fade in and rise a few pixels, cards and rows arrive one after the other, numbers count up, the Home chart draws itself, toasts, dialogs and drawers fade and scale, buttons give press feedback. Nothing lasts longer than 0.4 s or blocks a click, only transform and opacity move, and with "reduce motion" switched on in your system all of it is off. The rules are in `docs/ux/motion.md`.
- **One look on every page.** The resting shadows are gone and every card, tile and table has one hairline; callouts, toasts and banners no longer have thick coloured edges (callouts get a tinted outline, toasts a dot or a tick).
- **Status was re-laid out.** The state strip, four numbers, traffic over time next to the network in and out, the traffic map across the full width, health, latest visitors next to visitor locations, then the summary numbers, top paths, request methods and the machine. The page is about a fifth shorter. **The traffic map no longer cuts rules off at its edges:** it grows taller to show every rule and starts on the left edge when a map is still too big (the "drag to see the rest" hint only appears then).
- **Long pages show one group at a time.** A segmented control at the top of Statistics (Sites, Visitors, Devices and software, Requests), Listeners (Ports and HTTPS, TLS and protocols, Headers, Timeouts and more), the Security Center overview, Uptime Monitor, Encrypted Client Hello, Tunnels and the AI assistant. The last choice is remembered per page in this browser, Ctrl K and the links inside a page open the group that holds a setting, and Listeners went from about 3,600 to 1,500 pixels, Statistics from about 3,100 to 1,250.
- **Loading placeholders.** Anything that used to say "Loading..." in a table, list or note now shows shimmering bars; screen readers still hear the words. A row removed in place (the WAF API allow list) fades out.
- **Tests and tools.** The UI smoke knows the views (a browser preference shows every view at once for the older scenarios; the new motion smoke checks the switch, the saved choice, Ctrl K, sideways scroll and nested scroll boxes), and `tools/ui-audit/walk.py` walks every page as admin and as a viewer. `docs/ui-redesign-status.md` says page by page what was redesigned and what was reviewed and kept.

# Dunree v1.0.0-beta.11 (2026-12-16)

The admin interface was redesigned around "what needs me" and "is it protected". No setting, API or stored data changes; every old page address (`#status`, `#secoverview`, ...) keeps working.

- **Home leads with what needs you.** A plain headline ("Everything is running." / "Something needs you now."), then a numbered list of the things to do, built from real data: proxy or sites down, certificates running out, a cluster that is not linked, CrowdSec only watching, and the open security checks. Three are shown, the rest behind "Show more"; "Later" hides an item for 24 hours. Home is now the first page after sign-in on every screen size (Status stays, as "live details").
- **Home matches the new design.** Four numbers (requests today, blocked, slowest site, sites up), a chart of requests served and blocked for each of the last 24 hours (drawn from the new `GET /api/stats/day24`; the blocked line comes from the blocked log, which keeps the last 2000 refusals, and the page says so when it is full or switched off), and a short Sites card ("All N" opens the Sites page). The headline counts the open items ("3 things need a look."). A Blocked list with nothing in it is folded into one line on a computer window. The Traffic card and Quick links are gone (the chart and the menu replace them); the cluster verdict is now an item in "Needs you". The phone shows the same four numbers in two rows. The sites table no longer runs over the card for very long host names.
- **Security Overview shows your protections, from one source.** Eight blocks standing on one base bar (battlements): solid blue = working, amber = needs a look or only watching, dashed = off or not needed yet; every block says its state in words and opens its setting. The states now come from the server (`wall` in `GET /api/security/posture`), built from the very same checks as the list below, so a protection can no longer read "Watching only" in one place and "Off" in another (a test tries every combination of check results). The headline reads "N of 8 protections are on." The Security Center Overview no longer repeats the score, the protections or the to-do list: it points to Security Overview and keeps traffic, backends, certificates and the Enterprise baseline.
- **A "Recent" menu in the top bar** lists the last pages you opened (Ctrl K still searches everything).
- **Menu: six areas and one collapsed "Advanced".** Home, Sites, Security, Certificates, Traffic and Settings are always visible. Network, Fleet & HA, Plugins, System and Help sit in Advanced. Update, History and Utilities moved to Settings; Status moved to Traffic; Quick Start to Sites; Plugin Manager and Add-ons to Advanced > Plugins. Recent pages are listed in the search (Ctrl K) and the sidebar's Recent list starts collapsed. Guides and docs use the new paths.
- **Read-only accounts no longer see red error messages.** The admin pages used to ask for admin-only data on every visit and a viewer got "Request failed (HTTP 403)" or "Not allowed for this account" toasts and console errors. The browser now knows the account is read-only before the pages load, answers those requests itself (the list matches the server's, a test keeps the two in step) and each page says in its own words that it is for admins.
- **Fixes found by walking every page** (admin and viewer, 390 / 820 / 1366 px, light and dark): a hidden text in the CAPTCHA and other tables made the page scroll sideways on a tablet, the CAPTCHA and HTTP Proxy tables now fit their card at 820 px, the Home "Slowest site" tile shows the full host name on hover, Basic auth and Header rules read the rule list with a read (not a write) request so a viewer can open them, and Home and the top bar share one read of the update badge instead of asking twice.
- **Quick wins.** The "Get started" card steps aside after three steps (and can be dismissed); empty Status sections fold into one line; the error rate says "Too few requests to judge" on tiny samples; "Don't show again" on the install-as-app card; the theme button reads "Theme: <mode>"; Certificates says "no sites yet"; clearer names for "Folders (paths)" and "Advanced: new rule form"; no more scroll boxes inside pages (checked by a new smoke test).

# Dunree v1.0.0-beta.10 (2026-12-15)

**Beta.9 was never released.** Everything planned for it is in this release, together with the fixes of the third security audit pass.

- **Security: a visitor could pretend to be a signed-in user.** On the "exception" branch of basic auth and ZorxAuth the client's own `X-Remote-User` (and the other identity headers) reached the upstream. They are now removed first.
- **Security: path exceptions could be bypassed.** Exceptions of basic auth, ZorxAuth, forward auth and the CAPTCHA matched paths like `/public/..;/admin`, with backslashes, encoded slashes or double slashes. Paths that are not in canonical form no longer match an exception, and prefixes match at a segment boundary. The ZorxAuth exception pattern is now anchored (it must match the whole path). **Upgrade note:** an exception that only worked because of such a path, or a ZorxAuth pattern that relied on matching a part of the path, stops matching: write the full pattern.
- **Security: signing keys no longer come from the node UUID.** The CAPTCHA, admin CSRF, sticky-session and OAuth2 keys are now derived from a random per-install secret (`install_secret.key` in the configuration folder, created automatically at the first start, never exported). Nodes of a cluster that share a cluster secret keep using it. If the folder cannot be written, Dunree logs it loudly and uses a random secret for that run only. **Upgrade note:** after the update, visitors pass the CAPTCHA once more, sticky sessions reset once, OAuth2/OIDC logins in progress and the admin CSRF cookie are renewed once. Nothing to do.
- **Security: secrets in rule answers.** The per-site CAPTCHA secret key, Lua scripts, credential-like custom header values and the rate-limit exemption secret are shown as `********` to viewers, read tokens and plugins; administrators still see them where they edit. Saving with the mask keeps the stored value.
- **Security: Fleet hub.** Viewers cannot call `/api/fleet/hub/*`, and version diffs never show credentials.
- **Security: viewers cannot start outbound probes** (site TLS check, ACME wizard, ECH DNS check); those probes also refuse metadata and link-local addresses.
- **Security: add-on names and store errors are shown as text** in the message box.

- **Fix: a rare crash (`unexpected fault address`) with the BoltDB database backend.** Listing a table (the uptime history is the main user) returned data that lives in the memory-mapped database file and is only valid until the read ends; when the file grew and was remapped afterwards, reading it again crashed the whole process. The rows are now copied, and listing a table that does not exist gives an empty list instead of a crash. Found by the beta.9 full UI smoke on a throw-away instance (the instance died during start); the same code was in beta.8 and earlier. A new test grows the file and checks the listed rows.
- **Security: viewers and read-only API tokens could read the rate-limit bypass secret.** The secret of "Never rate limit these visitors" (the `X-Dunree-Exempt` header value) was part of the answers of `/api/proxy/list`, `/api/proxy/detail` and `GET /api/v1/proxy-rules[/{rootname}]`, which viewers and read-scope tokens can call, so they could skip the host's rate limit. The answers now leave it out (the page still shows that a secret exists). The shareable configuration export already redacted it, the cluster snapshot to followers still carries it (followers must enforce the same rule) and plugins never see it. If a viewer or read token you do not fully trust existed, create a new secret under the site's exemptions.
- **Security: `-noauth` is refused on a port other machines can reach.** Dunree now stops at start with a plain message when `-noauth` is combined with a management port that is not `127.0.0.1`/`localhost`, unless the admin allow-list is on or the new `-noauth_unsafe_ok` flag (Docker: `NOAUTH_UNSAFE_OK=true`) is given. **Upgrade note:** an install that runs with `-noauth` on `:8000` will not start after the update until you do one of those three things.
- **Security: the admin session cookie is `Secure` behind a proxy that ends TLS.** When the admin interface is reached through a trusted proxy (Settings > Trusted Proxies) that sends `X-Forwarded-Proto: https` (or `Forwarded: proto=https`), the session cookie now carries the Secure flag. The header is believed only from a trusted proxy, never from another client. **Upgrade note:** behind such a proxy, make sure the proxy is in the trusted list, otherwise nothing changes.
- **Security: admin interface headers.** Every admin answer now carries `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`. The content type of every embedded file is set explicitly, so a Windows machine whose registry says `.js` is `text/plain` still works.
- **Security: plugin pages are isolated on a new installation.** A new installation now starts with "Isolate plugin pages from the admin session" on: plugin pages are served from a listener of their own (the admin port plus one, for example 8001), in a sandbox, without your admin cookie and CSRF token. **Upgrade note:** an installation that already existed keeps exactly what it had (the setting is not changed, nothing to do). On a new installation a plugin page that needs the admin API stops working; turn the setting off under Plugin Manager > Plugin safety settings if you need it. It stays off on a new Docker install (the extra port is not published) and when the next port is the proxy's own. The new start flag `-plugin_isolate_new_installs=false` keeps a new installation on the old behaviour (for a second instance on the next port). The new `tools/ui-smoke/isolation_default_run.sh` checks the default, the restart and the existing-install case.
- **Security: plugins start with no_new_privs (Linux).** A plugin and everything it starts can no longer gain privileges through a set-uid program or file capabilities (done with `setpriv` from util-linux; without it the plugin starts as before and the log says so). It does not limit what a plugin can do with the rights it has, and a plugin that runs as root is still root: use `-plugin_user` for that. **Upgrade note:** a plugin that needs a set-uid helper or file capabilities needs the new start flag `-plugin_allow_new_privs`. New guide "Plugins and privileges" and a note in Plugin Manager > Plugin safety settings.
- **Security: no private key is shipped in the program any more.** The placeholder certificate Dunree shows for names it has no certificate for was the same key pair, built in, for every install (and public, because the program is). Each install now makes its own at the first start, and an install that still has the built-in pair in its `tmp` folder gets a new one at the next start (a pair you put there yourself is kept). Certificates you installed, the admin interface certificate and the local CA are not touched.
- **DNS Cleanup** (see beta.8): a step-by-step guide on the page says which Cloudflare key is needed (an API Token, not the Global API Key; permissions Zone > DNS > Edit and Zone > Zone > Read), and an account that has only one domain now works (the domain was shown but not remembered, which ended in "not a valid zone id").

- **Upgrade notes (read these)**: update the followers first, then the main server (Update page). (a) **Visitors pass the CAPTCHA once more, sticky sessions reset once, OAuth2/OIDC logins in progress and the admin CSRF cookie are renewed once**: the new `install_secret.key` is created by itself at the first start, nothing to do. (b) **Plugin page isolation is on only for NEW installations**; existing installs keep their setting. (c) **`-noauth` is refused on a port other machines can reach** unless the admin allow-list is on or you add `-noauth_unsafe_ok`. (d) **The admin session cookie is `Secure` behind a trusted TLS-ending proxy.** (e) **Path exceptions** of basic auth, ZorxAuth, forward auth and the CAPTCHA now match clean paths only, and a ZorxAuth exception pattern must match the whole path: review exceptions that relied on odd paths. (f) Devices already trust the local certificate authority; nothing to redo. **Not verified:** exploits against a live server, a real multi-node cluster upgrade, real CrowdSec and Cloudflare, the Docker image, a real phone.

# Dunree v1.0.0-beta.8 (2026-12-14)

- **DNS Cleanup (Network > DNS Cleanup)**: find the DNS records you no longer need and remove them, with a way back. Pick a domain, and Dunree lists its records with hints worked out on the server: used by one of your sites, points at this server, email record, duplicate, alias whose target has no record, certificate leftover, no site uses this name (and your sites that have no record at all). Tick the records and choose **Move to trash** (default: a complete copy of each record is saved on this server first, then it is deleted at the provider; **Restore** creates it again with the same type, name, content, TTL, proxy flag, priority, comment, tags and structured data) or **Delete for good** (no copy). You see a dry run of exactly what will happen, type a sentence (for example `trash 3 records`) and your password again (the same five-tries lock as the CrowdSec removal), and tick a box when a record belongs to one of your sites. At most 50 records at a time, each record is reported on its own, and every record removed or restored gets its own security audit entry. The trash keeps entries 30 days by default (0 = until you remove them; making it shorter asks first), can be exported as JSON or CSV, and removing entries for good needs the sentence and the password. The access comes from the Cloudflare DNS profile you already saved for certificates (ACME Client), or from a Cloudflare API token saved here (Zone:Zone:Read and Zone:DNS:Edit): it is tested before it is kept, stored encrypted, never shown and left out of configuration exports. Other DNS providers are listed as "not supported yet". Dunree only contacts the provider you chose, and only when you press a button. The page is for administrators only. In a cluster the trash and the saved token stay on the server where they were made. New guide "DNS Cleanup". **Not tested against the real Cloudflare** (no account on the build machine): it follows the documented API and is tested against a copy of it, so try it on a record you can afford to lose, with Move to trash.

- **CrowdSec can be installed, connected and removed from Dunree.** Security Center > CrowdSec has a new card, "Turn on CrowdSec protection", and a button **Set up CrowdSec**: on a Linux server where Dunree runs as root it installs CrowdSec (when it is not there yet; it shows the commands first and only uses the package sources the server already has), starts it, creates a key for Dunree, connects, tests the connection and shows each step. You choose at that moment whether Dunree only watches (default) or blocks right away. "Switch off and remove Dunree's key" undoes it and never uninstalls the program. A separate group, **Remove CrowdSec from this server**, uninstalls the program: you type "remove crowdsec", type your Dunree password again (five wrong tries lock the check for 10 minutes; every try is in the audit log), and choose to keep (default) or delete CrowdSec's own settings and data. New: `tools/install/install-crowdsec.sh` (`--mode`, `--conf`, `--dry-run`, `--yes`, `--uninstall`, `--purge`) for servers where Dunree does not run as root, and the compose file in `docker/` now starts a pinned `crowdsec` container beside Dunree, not published on the host, wired to Dunree in log-only mode (you create the shared key once in `.env`). All three end in the same place: the settings are applied on the first start only and never override what you saved later. **Not verified against a real CrowdSec or a real package manager** (the tests use stand-ins; there is no Docker on the build machine). **Upgrade note:** nothing changes for an install that already uses CrowdSec; the docs sentence "Dunree never installs software" is now "only when you press the button or run the script".

- **Add-ons are only installed from signed sources**: signature checking now defaults to "On". The Dunree add-on store is checked with the key built into Dunree. An add-on from a source that is not signed, or whose download does not match what the source says, can no longer be installed or updated, and the message says in plain words why and what you can do. To use a source that is not signed anyway there is a new setting, "Allow add-ons from sources that are not signed", with a clear warning that this can run an unchecked program on your proxy. **Add-ons you already have keep running untouched.** If your settings still had the old default ("warn"), they move to "On" once and the Plugins page shows a notice; a mode you chose yourself is kept. The Zoraxy community store, if you used it before, stays in your list but its add-ons need the new setting.
- **Safer CAPTCHA and challenge pages**: the check a visitor sends after a challenge is limited to 64 KiB, and an upload that is bigger (or carries files) is refused with "request too large", so a stranger can no longer fill the disk with temporary files.
- **Websocket library fix**: updated gorilla/websocket to the version that uses a strong random generator for its masking keys.
- **Slow clients cut off**: the static web server, the WebDAV server and the SSH terminal page now drop a client that takes more than 10 seconds to send its request headers (Slowloris), and close idle connections after 2 minutes.
- **SSH terminal: no option injection**: user and host names that start with a dash, or contain spaces or control characters, are refused, and the terminal runs `ssh` with its own argument list and `--` before the target instead of a shell string.
- **Updater keeps its downgrade check**: when Dunree does not know which build it was installed from, an update is still refused if its signed build number is older than this release, so an old signed release cannot be replayed.
- **Cluster page**: the note about sharing the admin page's certificate authority now says that every follower holds its secret key.
- **Admin page headers**: the admin page also sends `base-uri 'self'` and `object-src 'none'`. A full script policy is not set because the admin page is built on inline scripts.
- **Tests**: two race-detector test problems fixed (a shared variable in the WAF integration test, and global limiter state in the upstream failure log test).

- The admin page now signs you out by itself when your session ends. It shows a short notice, takes you to the sign-in page with a plain explanation, and brings you back to the page you were on after you sign in. If you have unsaved changes it stays put and offers a Sign-in button instead.
- **Never rate limit these visitors**: a site can now list visitors (an address or a range, for 24 hours or for good), paths and streams that skip its rate limit, so your own phone, or an app like NetBird that keeps a connection open, gets through while everyone else stays limited. Under Burst traffic (and Status, Tune) there is a new list "Visitors that were refused recently" with the buttons "Exempt this visitor", "Exempt for 24 hours" (for a phone on mobile data, whose address keeps changing) and "Exempt their network" (asks twice). Nothing is added without a question first. Visitors are matched on the real client address, so a made-up `X-Forwarded-For` cannot give anyone a free pass. New template "NetBird and streaming apps", new guide "NetBird and other streaming apps", an optional secret header for programs you control, API and bulk support (`/api/v1/proxy/ratelimit/exempt`), and the list travels with the site in the cluster sync. The Burst traffic panel counts the requests that skipped the limit.
- **Error pages no longer use other websites**: the pages your visitors see when a site is down (521) or a host is not found no longer load scripts, styles or fonts from CDNs (jQuery, Fomantic UI, Google Fonts). They look the same, load faster, and a CDN no longer learns the address of your visitors. The File Manager and Port scan tools and the log viewer also use the files that come with Dunree, and the File Manager's zip library is updated from 3.6.0 to 3.10.1 (fixes CVE-2021-23413). A test fails if a page ever names a public CDN again.
- **Container runs as a normal user**: the image now runs Dunree as the user `dunree` (uid 10001) instead of root, and ports 80 and 443 still work. The first start takes over the files of an older root container once. Set `RUN_AS=root` for the old behaviour (for example with a directly mounted Docker socket); ZeroTier keeps root. Base images and the ZeroTier source are pinned and checked, and the older `docker/docker-compose.yml` now publishes the admin page on 127.0.0.1 only (change it back to `8000:8000` to reach it from the network). Not built or run on the machine that made this change: test the image before you rely on it.
- **Security scan in CI**: a new workflow runs govulncheck on every push to `dev` and `prod` and every week, and fails when Dunree really calls a vulnerable function. gosec runs as a log only. The other workflows take the Go version from `src/go.mod`.
- **Release script checks the Go version**: `tools/build_release.sh` prints the Go it builds with and refuses a Go older than 1.26.12 or 1.27.5 (their standard library has known vulnerabilities).
- **Two reachable library flaws fixed**: golang.org/x/net (a request that could keep the CPU busy through the host name handling, and the reverse proxy trailer problem) and the JOSE library used by the OIDC sign-in (a crafted key could crash it) are updated. The vulnerability scan now finds nothing the program really calls. The routine updates of the other libraries (crypto, QUIC, DNS, JWT, sessions, PROXY protocol, system info) came with it, and the minimum Go for building is now 1.26.12.
- **Read-only accounts no longer see webhook addresses**: the notification page showed a viewer the full webhook address, template and command line. Chat webhooks keep their secret in the address, so that was enough to post as the proxy. A viewer now sees the host name only.
- **Warning for `-noauth`**: if Dunree starts with `-noauth` and the admin port can be reached from other machines, the log says in plain words that everyone who can reach the port is the administrator.
- **Release builds without installing a new Go**: `GOTOOLCHAIN=go1.27.5 tools/build_release.sh ...` makes the go command fetch the patched toolchain; the script's own message says so. The second audit pass is in `docs/security/audit-2026-12.md`.
- **Safer update from Zoraxy**: `swap-to-dunree.sh` run as root no longer runs a new program file that has neither `--sha256` nor a matching `SHA256SUMS`; a checked file is tried as the user `nobody`.
- **GeoIP update tool checks what it downloads**: `tools/update_geodb.sh` checks the file shape and size, prints the SHA-256, can pin a hash, and keeps the old files if anything is wrong.
- **Help examples use documentation addresses** (10.0.0.x) instead of the lab addresses. The audit notes are in `docs/security/audit-2026-12.md`.

- **Menu and dialog fixes**: the app preset dialog now scrolls instead of running off the screen (the new NetBird preset made it taller than a laptop screen, which hid its Cancel button), and "Open Quick Start" in Settings now also expands the menu group that holds the item when that group was just collapsed.
- **Upgrade notes**: update the followers first, then the main server (Update page). Nothing needs doing for CrowdSec, DNS Cleanup, rate-limit exemptions or the automatic sign-out: they are new or only act when you use them. Add-on signature checking now defaults to "On" for the Dunree add-on store; add-ons you already installed are not touched. A device that does not trust the Dunree local CA yet should do it once (Settings > Make this app installable); a follower that was linked before beta.7 may need linking again. **Deliberately not changed in this release** (decisions are still open, see `docs/security/audit-2026-12.md`): plugin page isolation by default for new installs, plugin confinement (NO_NEW_PRIVS) note, Referrer-Policy and nosniff on the admin page, refusing `-noauth` on a reachable port, generating the placeholder TLS certificate at first start, and the Secure flag of the admin cookie behind a trusted proxy. **Not verified**: the CrowdSec install against a real CrowdSec and package manager, the Docker image (never built here), DNS Cleanup against the real Cloudflare.

# Dunree v1.0.0-beta.7 (2026-12-06)

+ **Upgrade notes**: update the followers first, then the main server. A follower that was linked before the upgrade may say it needs linking again; re-link it from Cluster. The first start on this version replaces the self-signed admin certificate with one signed by a new Dunree local CA, so each device must trust it once (Settings > Make this app installable).

+ **Burst traffic: see what your visitors really send**: the rate limit of a site now measures, for every visitor, the most requests sent within ONE second (a page load of a heavy site is about 100 requests, so a limit of 30 gives a 429 to a normal visitor). New **Burst traffic** panel in each site's rate limit settings (HTTP Proxy > Security > Rate limit) and, per site, on Status > Tune (the chart button of a row): four numbers (highest burst seen, typical page load = the 95th percentile of the visitors' busiest second, requests refused, visitors refused), a chart of the busiest visitor per minute (last hour) or per 15 minutes (last 24 hours) with your burst drawn as a dashed line, a table of the same numbers, and a plain suggestion ("Visitors loaded up to 118 requests at once. We suggest a burst of 200.") with **Use 200**, which only fills the field (nothing is saved until Save). A dry run shows the requests that would have been refused. A site without traffic says "No visitors measured yet". Light and dark, computer and phone.
+ **Burst traffic: how it is measured and kept**: each per visitor token bucket also counts the current second and remembers its busiest second of the current 10 second slot; one call per visitor per slot reaches the site's aggregator (nothing on the request path takes a shared lock). Per site: peak, 95th and 99th percentile of the visitors' peaks (a fixed 110 bin histogram: exact up to 32, at most 15% rounded up above), requests, visitors, 429s, dry run refusals, visitors refused, and the rate and burst in force, as 10 second records for 1 hour (360) and 1 minute records for 24 hours (1440), only for periods with traffic. Memory does not grow with the number of visitors (tested with 100,000), at most 500 sites are tracked, and the records are saved to the database every minute and at shutdown (table `ratelimit_burst`, compact number arrays, records older than their window or from the future are dropped on load, deleted sites lose their history), so they survive a restart. Only the host level rate limit of a site is measured (not path rules or the rules engine), and only while that limit is on. New `GET /api/proxy/ratelimit/analytics?host=...` (admin login) and `GET /api/v1/proxy/ratelimit/analytics?host=...` (any API token, read only, documented in the OpenAPI file); it only reads, so it works on a follower too (a follower measures its own traffic).
+ **Help: guides in the app**: new **Help** menu with **Guides** (searchable, plain words, worked examples) and **API**. Small **?** buttons next to the rate limit, requests per second, burst and dry run fields (site editor, Home's quick limit, the bulk "Rate limit" action, Status > Tune), the Burst traffic panel, Cluster / HA and the install card open a short explanation with an example: a popover on a computer, a sheet on a phone, with "Read the full guide". Guides: Rate limiting (requests per second against burst, the page load example, the token bucket, recommended values, dry run, what a 429 means), Burst traffic, Floating IP / cluster / follower, Install as an app, API tokens and API docs. The text lives once in `src/web/help/*.md` (copied word for word to `docs/guides/`, a Go test keeps them equal; `UPDATE_HELP_DOCS=1 go test -run TestHelp ./` copies) and is shown by `script/helpkit.js` without any raw HTML (everything becomes text nodes; only http(s) links and links to other guides are followed). Every heading, paragraph, list item and table cell is an i18n key (`tools/i18n/extract.py` reads the guides).
+ **Help > API**: the API documentation inside the admin page: "Create a token on API tokens, then use it like this", a first example with this page's own address, and every call of `/api/v1/openapi.json` grouped by what it does with a search box and a copyable curl example for each (this address, `YOUR_TOKEN` as the placeholder; no token is ever shown). API tokens has a button to it. The plain documentation page and the OpenAPI file stay available.
+ **Install Dunree as an app on every device, with internal addresses only**: `-webui_tls auto` now makes a small "Dunree local CA" once and signs the server certificate with it, so a device trusts the CA once and every later server certificate (renewals, a second server, the floating IP) works. The new card **Make this app installable** (Settings, and a button in the install card on Home) shows only on a device that does not trust the server yet: plain explanation, **Download certificate** (`.mobileconfig` for iPhone, `.crt` Android and Mac, `.cer` Windows, `.pem` Linux), a copyable fingerprint, steps with the exact menu names for Windows, Mac, Android, iPhone / iPad and Linux / Brave / Chrome, and **Check again**, which turns green with "This device trusts Dunree - you can install the app now." One plain line says why an install is not offered (iPhone: use Safari and Share > Add to Home Screen; http; Firefox on a computer). Guide: `docs/guides/install-as-an-app.md`; design and threat model: `docs/cluster/webui-ca.md`.
+ **The CA is limited and kept safe**: the key stays in `<conf>/webui-ca/ca.key` (0600) and is never served; only the public certificate can be downloaded (after login). The CA certificate carries name constraints (10/8, 172.16/12, 192.168/16, 127/8, ::1, fc00::/7, the machine's own addresses; names localhost and the machine's name), `serverAuth` only and path length 0, so a leaked CA certificate is of no use for a public site. The server certificate lives 800 days (iOS accepts at most 825), is renewed 60 days early, covers every address of the machine and the floating IP, and keeps the same CA. **Existing installs**: the old self-signed certificate is replaced at the next start, so trust the new CA once per device. `-webui_tls custom` and your own files are never touched.
+ **Cluster / HA: one trust for both servers and the floating IP**: the main server shares the CA (certificate and key) with the followers in the existing encrypted sync, and each server signs its own certificate with it. The follower validates the pair before it replaces its own. Switch **Share the admin page's trust certificate** off in Cluster / HA > Settings to keep one CA per server (the card then says to trust each server). The floating IP scripts pin the CA fingerprint, so a renewed server certificate no longer breaks the link; the old certificate pin is still accepted.
+ **UI regression test fixed**: `tools/ui-smoke/regress.sh` scenario `cert-multi-domain` failed with "file named after the first domain (got None)". It was a stale test, not a bug: the page sends the certificate fields in the POST body and the test only read the query string.

+ **Trust certificate hardening**: a CA is accepted from a cluster snapshot only when it is as narrow as Dunree's own (path length 0, critical constraint with private ranges and private names, `serverAuth` only). The CA lasts 10 years and never lists a public address or a public host name. A damaged CA is moved aside to `webui-ca.bad-<time>` with a warning instead of being replaced silently, and an unreadable one stops the start. The CA is sent only to followers that ask for it (older followers and followers with TLS off are not sent it, so a beta.6 follower keeps syncing); a follower keeps `webui-ca` at 0700 / key 0600; when the main server stops sharing, a follower that got the CA drops it. The admin certificate is re-checked every 6 hours and swapped without a restart. New: **Replace the trust certificate** (card, For experts). The sync pin to a CA now also checks dates, the address and the constraints. The replaced self-signed pair is kept as `webui.crt.bak`. **Upgrade order**: update the followers first, then the main server; a follower linked with the OLD certificate fingerprint says it must be linked again (Cluster page or new script).
+ **Trust card wording**: the iPhone text no longer says Chrome and Brave cannot add Dunree to the Home Screen (they can on iOS 16.4 and later; Safari is the most reliable). Linux shows both certificate folders (new and old Chrome), Snap and Flatpak notes. The fingerprint is for experts (devices show nothing to compare). Android steps mention the screen lock and the Samsung path; Windows step 4 is two steps.

# Dunree v1.0.0-beta.6 (2026-11-30)

+ **Update page**: the big spinner (also while checking for updates) no longer restarts on every status refresh.

# Dunree v1.0.0-beta.5 (2026-11-30)

+ **Cluster / HA: the floating IP scripts can link the two servers by themselves**: run the main server's script on the main server and the backup server's script on the backup server. The main server becomes the main (Primary) server, the backup server follows it and skips the setup. The backup script carries a one time link code (works once, 15 minutes), the address of the main server's Dunree page and its certificate fingerprint, never the cluster secret. The two scripts talk to Dunree through private request files in `conf/.cluster/autolink` (mode 0700, files 0600), so no network endpoint works without proof; the backup server swaps the code for the secret over TLS pinned to the main server's certificate. Before the first sync the backup server saves its own settings (`conf/.cluster/backups`), the page asks "Use the main server's settings?" first, and the Turn off script puts the server back on its own. The page needs HTTPS on the main server's Dunree page (`-webui_tls`) and says so otherwise. Design and threat model: `docs/cluster/autolink.md`.
+ **Cluster / HA: a linked backup server has nothing to set up**: Settings shows one calm card with the facts read only; the Dashboard shows what is shared with the main server (proxy rules, redirects, access rules, ...) as Synced, Changed here or Not shared, with the time of the last copy and a plain reason for each.
+ **Cluster / HA: no more "Cannot tell yet" without a reason**: a server that runs a floating IP but holds no saved settings (for example the backup that is not linked) now says what it can read itself: whether it holds the address, keepalived runs or is stopped, and whether it is linked.
+ **Cluster / HA: a follower saved with the Fleet port (8010) is warned and checked**: the address field warns while typing, saving a follower asks the address whether it is a main server (an unauthenticated request that a Primary answers with 401), and a sync that finds nothing at the address says so instead of "rejected".
+ **Home follows the size of the window**: on a computer, Home is now a full dashboard instead of a stretched phone page. Phone windows (748 px and narrower) are unchanged; a window between 749 and 1100 px shows two columns (sites and blocked visitors); from 1101 px there is a health strip across the top (sites up and down, blocked today, update, and the Cluster / HA verdict when a cluster or floating IP is set up), the sites as a table with search, an on/off switch that still asks before turning a site off, and the rate limit in a small popover beside its button, the last blocked visitors with Block and Allow (and Undo), the update with its steps, a small traffic summary and quick links. Questions open as a centred dialog on a computer. Resizing the window switches the layout at once without a reload; your search stays. The note "This is the phone view" is gone. **Settings > General > Start page** now says "Home" (Automatic is still Home on a phone and Status on a computer).
+ **Cluster / HA > Floating IP, "Start over?"**: the question is shorter and calmer. One sentence says that only the saved settings are deleted and nothing changes for visitors; when a server still runs the floating IP, "Turn off on this server first" is the main button and "Delete settings only" a quieter red one, with the difference under "Show details". The dialog fits the screen at 390 px and on a computer.

# Dunree v1.0.0-beta.4 (2026-11-29)

**What is new in beta.4**

+ **Use Dunree from your phone**: a Home page, a bottom bar and an installable app.
+ **Cluster / HA**: a Dashboard that says in plain words whether everything works, a floating IP that is set up once per server, and a way out at every step (Cancel setup, Start over, Turn off).
+ **Uptime Monitor** keeps its history across restarts and upgrades.
+ **HTTP Proxy**: export host names, for example to clean up old DNS records.
+ **Fixes**: number boxes in Edit site are a usable width again, and bot chips show one focus ring.

**Phone mode: Home, a bottom bar, and Dunree as an app**

+ Made for sitting at a table, connecting to the VPN and, in under 30 seconds, changing a rate limit, turning a site on or off or applying an update from a phone (Chrome on Android, Safari on iPhone). The guide is `docs/guides/use-on-your-phone.md`, the design notes `docs/ux/phone.md`.
+ **Home** (new page, the first page on a phone; a centred column on a computer, where Status stays the default; Settings > General > Start page changes it per device): how things are (sites up and down, blocked today, certificates that expire soon, proxy not running), an **Update now** banner, your sites with an on/off switch (turning off asks first, a failed switch flips back and says why) and a **limit per second** button, and the last blocked visitors with **Block** and **Allow**, each with an Undo. Read-only accounts see everything switched off with "Your account is read-only." The Update sheet shows the same step circles as System > Update (shared `updatesteps.js`), vertical, keeps the screen awake and treats the restart gap as "Restarting..." rather than an error.
+ **Quick rate limit**: a bottom sheet with a switch, a number field with -10 / -1 / +1 / +10 buttons and 10 / 50 / 100 / 500 chips, optional Burst and a test run. It saves only the limit (the edit endpoint is a partial update), and shows the server's message under the field. **Block** adds the address to the default access rule (never your own address; a second warning for an address inside your own network). **Allow** is the fix the Blocked page offers, with the server's preview text. New `GET /api/info/myaddress` (own address, read-only accounts allowed).
+ **Bottom bar** on phones (Home, Sites, Blocked, Security, More; More opens the whole menu as a bottom sheet, the burger at the top is gone). A phone held sideways gets a left rail and a slim top bar. Phones use cards for every table (the old limit was 480 px, now 748 px, and the older tables get cards too); tab strips wrap instead of scrolling sideways; fields are 16 px and 44 px high, so iOS does not zoom in. The site editor is a full-screen sheet with the Save bar in reach; the phone Back button closes sheets and the editor (and asks before discarding changes).
+ **Notch and gesture bar**: `viewport-fit=cover` with safe-area insets on the top bar, the bar, sheets, the Save bar and toasts. Pinch zoom works again (`user-scalable=no` is gone, which also fixes an accessibility defect). The theme colour of the browser bar follows the light or dark theme.
+ **Install as an app**: `manifest.webmanifest` (standalone, maskable icons built by `brand/src/build.py`, shortcuts to Sites, Blocked traffic and Updates), a service worker and an offline page ("Can't reach Dunree. Check your VPN."). The three files are public without a login (exact paths, nothing else opens). The worker keeps only static program files: never `/api/`, never a page, never anything a session returned; log out empties its cache. A new version waits and asks ("A new version of Dunree is ready. Reload to use it."), never during an update or with unsaved changes. The install card explains in plain words why a plain `http://` address or a self-signed certificate (`-webui_tls auto`) can only be added as a shortcut. `/api/info/x` also tells which `-webui_tls` mode is on, to a logged-in session.
+ Review fixes for phone mode: the admin interface can no longer be put in a frame by another site or another port of the same host (`X-Frame-Options: SAMEORIGIN` and `frame-ancestors 'self'` on every admin answer). Logging out keeps the offline page in the app cache (it was emptied and never refilled). The app fetches script and style files from the server first, so the first load after an update runs the new code. "Edit all settings" in the site sheet opens the editor again. A preset or step button in the quick rate limit switches the limit on. One Back press closes a sheet that was opened from another sheet. The update banner on Home follows the version that runs now and the result of "Check again". Buttons, fields and switches on the other pages are at least 44px to touch on a phone, the Add-ons categories wrap instead of scrolling sideways, a link to `#status` stays on Status, and the computer layout of the page menu is unchanged. The install card has its steps written out instead of a link to a guide file.

**Uptime Monitor: history is kept across restarts and upgrades**

+ The Uptime Monitor history was only in memory, so every restart, upgrade or in-app update emptied the graphs and percentages. It is now stored in the Dunree database (`uptime_history` in `sys.db`, the same file as the other settings, so a Zoraxy fork data folder keeps working unchanged) and read back at start. The first failing check after a restart still does not take a backend out of the load balancer, as before.
+ Bounded size: the last 7 days are kept check by check, older days are shrunk to one line per hour, and anything older than the retention is deleted. Default 90 days, about 100 KB per site. New card Uptime Monitor > History: "Keep the history for N days" (1 to 3650) with the note "History is kept across restarts", what is stored now, and "Delete the history of sites that are gone" (removed, renamed or switched off sites keep their history until it expires, so a site that comes back has it again).
+ Checks are written in a batch every 30 seconds, when Dunree stops and before the in-app updater restarts it. A database error is logged once and retried, the monitor keeps running; a damaged stored value is logged and that day starts empty; a clock that jumps back keeps the graph in order and deletes nothing until it catches up. Nothing is converted or deleted by the upgrade.
+ API: `GET/POST /api/utm/retention`, `GET /api/utm/history?id=&days=` (hourly series), `POST /api/utm/history/cleanup`. Guide: `docs/guides/uptime-history.md`. Timescale / Postgres is not part of this.

**Cluster / HA: Dashboard, a guided floating IP flow, Start over and Turn off**

+ Cluster / HA has three sections behind one switch: **Dashboard**, **Floating IP** and **Settings** (the Role, Secret, Sync, Followers and Health cards, unchanged). The Dashboard opens with one answer in plain words ("Everything is working", "Working, but one thing needs you" with one button such as Sync now, "Visitors may not be reaching your site", "Not set up"), then the servers (healthy, last seen, version, who holds the floating IP), the sync state ("3 of 3 followers up to date", "Failed: could not reach the primary" with one fix), the floating IP ("192.0.2.50 is on proxy1 since 14:02") and the latest events. It refreshes every 5 seconds while you look at it. `GET /api/cluster/dashboard` and `GET /api/cluster/events` are admin only.
+ New event history on every node: failovers (this server and, as far as it can read them, the other servers), sync results, a follower that stopped answering or came back, and what an admin did to the floating IP. 200 events in `conf/.cluster/events.json`, node-local and never synced.
+ The floating IP page follows a state decided by the server. A server whose other member is already set up shows one card, "Turn on floating IP on this server", instead of steps 1 to 3 again. Before the first server ran its script the other server's card is folded, and the test and router steps wait until both run.
+ A way out at every point: **Cancel setup** (before any server ran a script), **Start over** (deletes the floating IP settings and the shared password, changes no server, followers drop their copy at their next sync) and **Turn off on this server** (a script: stop keepalived, or stop it and remove only the files Dunree's script wrote). The hand-typed `systemctl disable --now keepalived` note is gone.
+ The port forward step says which addresses an app should trust: both servers' own addresses, not the floating IP.
+ API: `POST /api/cluster/vip/reset`, `GET /api/cluster/vip/script?kind=off|remove`, and `flow` in `GET /api/cluster/vip/status`. Guides: `docs/guides/floating-ip-keepalived.md`, `docs/cluster/vip-plan.md` section 12.
+ Review fixes: a follower's failed sync now shows the one fix in the verdict, with the button that matches the cause (Open Settings, or Sync now only for a rate limit); an unreachable peer no longer raises "Nobody holds the floating IP"; the primary judges a follower by the follower's own sync interval (sent in its heartbeat) and tells servers with the same name apart by ID; a Fleet hub or node shows lost contact in the verdict; a server with a script Dunree has no settings for says "Cannot tell yet" and offers a guided Link (first or second server) instead of the role list; Show details stays open while the page refreshes; the event history pages by sequence number; opening the Turn off panel no longer writes to History; Start over and Cancel with nothing saved change nothing; the remove script keeps its marker until the firewall cleanup finished (a second paste retries) and leaves an unterminated ufw block alone.

**HTTP Proxy: export the host names**

+ New "Export" menu above the host list and "Export selected" in the selection bar: all hosts, enabled only, disabled only, the current filter or search, or the selected hosts, each with its count. Made for cleaning up old DNS records (Cloudflare allows 200): the dialog says "Use the hostname list to find and delete the matching DNS records at your DNS provider."
+ Choose host names only (aliases can be left out) or full rule details, and plain text (one name per line), CSV or JSON. Preview, Copy to clipboard, Download file (`dunree-proxy-hosts-disabled-2026-11-28.txt`). It works from the list already loaded in the browser: no DNS provider access, no key. Passwords, tokens, API keys, captcha secrets and header values are never in a file, and CSV cells that start with `=`, `+`, `-` or `@` are made safe for spreadsheets. See `docs/guides/export-hosts-for-dns-cleanup.md`.

**Edit site: number boxes and chips**

+ Edit site > Rate limit: the "requests per second" and "burst" boxes are a real width again (they had shrunk to a sliver that cut off a value like 1000, also on a phone). Other number boxes with a unit in the window got the same fix.
+ Security Center > Bot rules: a keyboard-focused "Search engines you let through" chip shows one focus ring instead of two.

**Cluster / HA: floating IP set up once**

+ Floating IP step 3 is done once in total: each server runs its own script one time, whichever page you copy it from. A server that is set up says "Already set up" (also while the other one runs older settings), a server the page cannot see never turns into a to-do, and a lost status keeps the green summary. The note on a server whose settings are elsewhere says "probably", and turns yellow when keepalived is stopped.
+ Updates: the running step of the update page turns a ring and its line flows, so the update visibly works (stops moving with reduced motion).

# Dunree v1.0.0-beta.3

**Cluster / HA: floating IP, a simpler guided setup**

+ Step 3 starts with one box, "Passwords you will need": the normal login password of each server (asked by the terminal after you paste), and nothing else. The secret the two servers share is already inside the script. The word sudo is gone from the cards.
+ Every server card explains how to get the script onto the server ("How do I do this?": `ssh`, or download, `scp` and `sudo sh`), names the value Dunree had to guess (the network card) and says what to do when the script stops.
+ The page no longer says "Working" or "It works" before it knows. The header says "Ready to test" until the test passed, and the last banner says what was shown ("the floating IP moves between proxy1 and proxy2") and how to check that visitors get through.
+ Step 5 (change the port forward on your router) stays closed until the test passed. If it was changed and no server answers for a while, the page says in red that the site is down and which address to set it back to.
+ Step 4 on the page of the server that would be stopped shows only a callout with one button, "Open this page on proxy2 to run the test". The guard also works when the page was opened by host name, through the floating IP or by an IPv6 address. The "did not take over" clock starts when Dunree is seen to stop, not at the click. A test nobody starts ends after 5 minutes, and a page that loses its server says so.
+ Plainer words for the split case ("The two servers cannot hear each other", one command per server, the Proxmox firewall path), the health check fix ("Let this server check itself"), the follower note (names the server and links to it), the diagram (real server names from the start) and optional linking (it is not part of the floating IP).
+ A status that cannot be read for about 10 seconds is shown as such instead of as the last good state.
+ Servers that are not linked now show their progress too (the script leaves the floating IP and the other servers' addresses in its marker file), a server whose Dunree answers 503 reads "health check fails", and a server set up with the classic commands counts as set up.

**Fleet and Cluster / HA are two separate pages**

+ The "Fleet | Cluster / HA" tab strip at the top of both pages is gone. Each page is opened from its own entry in the menu (Fleet & HA). Fleet keeps its own sections (Nodes, Join nodes, ...).
+ Cluster / HA always says in one sentence what this node is: on its own, primary, follower, the Fleet hub (with the number of nodes) or managed by a Fleet hub (with its address). While Fleet owns the role, one box says why primary and follower are off and has the one button that ends it: "Stop being a hub" or "Leave Fleet". Both ask first. The greyed-out role choice and the dead "Save role" button are gone.
+ A node that the hub removed, or whose hub was switched off, now says so once ("This node was in a Fleet", "Cut off", one red box and a warning in the banner above every page), with "Leave Fleet" as the way out. If the cause is a clock that is off by a minute or more, it says that instead, with the fix (set the time on both) and no Leave button. The banner for a managed node is in plain words. A revoked node is no longer counted as managed, and "none has joined yet" no longer shows for a hub whose nodes were removed. Before, it kept saying "In sync" for up to a minute and then only "Last sync failed", forever. The node never leaves by itself.
+ Neither page shows an old role any more. Both read the state again when they are opened from the menu, when the browser window comes back, and right after a role change made on the other page. The "Managed by hub" and "cluster follower" banners above every page now disappear without a reload.
+ Leaving a Fleet forgets the hub's address (it used to come back as the "Primary admin URL").
+ An unsaved edit in the health card no longer freezes the role choice.
+ On a Fleet node, setting a cluster secret is a closed, optional section.
+ Known limits: the hub cannot tell a node that it was removed; the node finds out the next time it contacts the hub (heartbeat, 20 seconds by default) and until then shows its last state. The node cannot tell "removed" from "hub switched off" or "wrong hub address" (the hub answers them the same way), so the message names the likely causes and leaving stays a manual step; a clock difference is recognised from the hub's HTTP Date. A node that left on its own stays in the hub's list as offline until you remove it there. "Stop being a hub" keeps the hub's nodes, groups and versions, so switching the hub role on again brings the nodes back.

**Installer script (generated, never run by Dunree)**

+ A health check address that another server reports goes into its script only when it is that server's own loopback or own address (an attacker on the LAN could point the failover check at a host of their choice). Host names are no longer accepted in the generated check.
+ The ufw rule goes into the `*filter` table only (a `*nat` block first in `before.rules` broke `ufw reload`), and a failed reload puts the old rules back AND reloads them.
+ A keepalived start that fails puts the previous setup back (and restarts it when it ran), and `systemctl enable` runs only after a successful start.
+ A keepalived.conf that Dunree did not make is never replaced silently: the script stops and says how to replace it on purpose.
+ The script refuses a floating IP that is the default gateway, or that is already set on the server while keepalived is not running.
+ The pasted block starts with a space, so bash with `HISTCONTROL=ignorespace` keeps the VRRP password out of its history.
+ A per-server priority under Show details that contradicts the main server of step 1 is reported (warning row with "Remove it", warning in the script) and the other server's override is used for its script.

# Dunree v1.0.0-beta.2

**Cluster / HA: floating IP (keepalived)**

+ New section on *Cluster / HA*: choose one unused address on your subnet as a floating IP (VIP) that moves between two nodes. Each node keeps its own static address; your firewall port forward points at the VIP.
+ Dunree generates a `keepalived.conf` per node, the install commands to copy, and a pre-flight checklist. It reads status (which node holds the VIP, whether keepalived runs) and never installs or edits keepalived, the network or the firewall itself.
+ The health check calls Dunree's own health endpoint, so the VIP also moves when Dunree stops answering, not only when the machine goes down.
+ Shared settings (VIP, router ID, password) sync through the existing cluster snapshot; interface name, own address and own priority stay on each node. Off by default; nodes that never use it produce the same snapshots as before.
+ Known limits: tested with generated files and fakes, not yet with a running keepalived on two hosts. The Fleet-managed version is not built. VRRP password authentication is sent in clear on the VLAN, so use unicast on an isolated VLAN. See `docs/guides/floating-ip-keepalived.md`.
+ Translation strings: extraction now also reads strings nested in expressions, so about 480 more strings appear in `en.json`; they are untranslated in other languages.

# Dunree v1.0.0-beta.1

Based on Zoraxy v3.3.6. First version under the name Dunree.

**Name and identity**

+ The product is called Dunree: admin interface, login and setup pages, default error pages, CAPTCHA pages, e-mails and notifications, documentation.
+ New logo and icons (`brand/`), in a light and a dark variant that follow the theme of the admin interface.
+ About page (*System > Utilities > About Dunree*): version, publisher, what Dunree is based on, links to `LICENSE` and `NOTICE`, and where the source code can be obtained.
+ `NOTICE` added. `LICENSE`, `THIRD_PARTY_NOTICES.md` and the copyright headers of the original authors are unchanged.

**For installs that ran Zoraxy before** (details: `docs/migrating-from-zoraxy.md`)

+ Replace the program file; nothing is converted. The first Dunree start copies the configuration folder and the database aside, once.
+ Administrators stay logged in: the old session and CSRF cookies are accepted and replaced.
+ Names other programs see have a Dunree form, and the Zoraxy form keeps working: `X-Dunree-*` and `X-Zoraxy-*` headers, `/.dunree/` and `/.zoraxy/` paths, `dunree_*` and `zoraxy_*` metrics, `DUNREE_*` and `ZORAXY_*` environment variables. One setting (*Listeners > Compatibility*, on by default) decides whether the old names are still sent.
+ Plugins built for Zoraxy run without being rebuilt. New plugins use the Dunree SDK (`dunree_plugin` 2.0.0).

**Behaviour that changed**

+ No add-on store is built in. A new install contacts no store until an administrator adds one. An install that used the Zoraxy community store keeps it as a removable source.
+ The default footer of the CAPTCHA pages reads "Performance & security by Dunree" and no longer links to the website of the Zoraxy project. A footer text, label or link saved by an administrator is kept.
+ The admin interface no longer links to the website, wiki or repository of the Zoraxy project for help.
+ The supporters shown under *Utilities > Credits* are named as what they are: supporters of the Zoraxy project.

**Changes made since Zoraxy v3.3.6 before the rename**

The work of the fork that became Dunree (web application firewall, rules builder, CAPTCHA pages, sign-in providers, high availability and Fleet, signed updater, new admin interface and more) is described in `docs/ux/changes.md` and `docs/roadmap-history.md`. Changes of behaviour that need attention:

+ Security (behaviour change): the first admin account can only be created from the server itself, or from another machine with the one-time setup token printed to the console / log at startup (`docker logs` in Docker). Start with `-open_setup` to restore the old "anyone, first come" registration.
+ Security (behaviour change): the forward proxy only serves clients on this machine or on a private network (RFC 1918, CGNAT / Tailscale, link-local, IPv6 ULA) by default; public source addresses get 403. POST `allow=true` to `/api/tools/fwdproxy/publicclients` restores the old behaviour. An optional Proxy-Authorization login can be set through `/api/tools/fwdproxy/credentials`. Forward proxy settings can no longer be changed with a GET request.
+ Security (behaviour change, Docker): the shipped `docker-compose.yml` and the `docker run` example no longer mount `/var/run/docker.sock` into the Zoraxy container (socket access is root-equivalent on the host). The "Docker containers" picker needs the opt-in read-only socket proxy (`docker compose -f docker-compose.yml -f docker-compose.socket-proxy.yml up -d`) or the legacy mount added back by hand; see `docker/README.md`. Existing deployments keep whatever compose file they already use. The runtime image also no longer installs `sudo` or `openssh`.

Known limits of this version are listed per area in `docs/ux/changes.md`, section "Dunree rebrand".


# History: Zoraxy

Everything below this line is the change log of **Zoraxy** by tobychui, imuslab and the Zoraxy contributors, as it stood in the source Dunree is based on. It is their text and their work, kept as it was. Issue and pull request numbers refer to the Zoraxy repository.


# v3.3.4 22 Aug 2026

+ Fix: statistic bounded maps by [ElmoViggiani](https://github.com/ElmoViggiani) in [#1191](https://github.com/tobychui/zoraxy/issues/1191)
+ Fix: Plugin Manager UI: iframe height and Developer Settings accordion by [ElmoViggiani](https://github.com/ElmoViggiani) in [#1211](https://github.com/tobychui/zoraxy/issues/1211)
+ feat(forward-auth): add Ignored Paths by [CrazyWolf13](https://github.com/CrazyWolf13)
+ fix: port80 listener toggle and default site routing on HTTP by @yannickid in [#1184](https://github.com/tobychui/zoraxy/issues/1184)
+ tlscert: use name-based fallback cert instead of file renaming by [zen8841](https://github.com/zen8841)1 in [#1218](https://github.com/tobychui/zoraxy/issues/1218)
+ fix 1217: frontend js forgot to call parameter by [zen8841](https://github.com/zen8841) in [#1221](https://github.com/tobychui/zoraxy/issues/1221)
+ Docker hardening by [PassiveLemon](https://github.com/PassiveLemon)
+ Fix: restore per-request TLS SNI for IP-addressed HTTPS upstreams by [ElmoViggiani](https://github.com/ElmoViggiani) in [#1228](https://github.com/tobychui/zoraxy/issues/1228)
+ feat(forward-auth): bulk apply/remove vdir for forward auth hosts by [CrazyWolf13](https://github.com/CrazyWolf13)
+ Feature (acme): custom acme preferred ca by [jacosta57](https://github.com/jacosta57)
+ fix: bulk-vdir: handle edited virtual directories as conflict by [CrazyWolf13](https://github.com/CrazyWolf13) in [#1237](https://github.com/tobychui/zoraxy/issues/1237)
+ Update to lego v5 by [zen8841](https://github.com/zen8841)
+ Fix SSO redirect loop when SSO URL omits http(s) scheme by [@stantheman0128](https://github.com/@stantheman0128) in [#1238](https://github.com/tobychui/zoraxy/issues/1239)
+ Fix HTTP proxy rate limit UI not loading per-host value (#1107) by [@stantheman0128](https://github.com/@stantheman0128) in [#1238](https://github.com/tobychui/zoraxy/issues/1238)


# v3.3.3 09 Jun 2026

+ ACME: url.URL support for dnsCredentials by [t510599](https://github.com/t510599)
+ Add a basic CI script by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM)
+ Features: Turnstile for directory by [Klarulor](https://github.com/Klarulor)
+ Fix: Allow Location header rewrite when target matches OriginalHost by [TuxLux40](https://github.com/TuxLux40)
+ Fix certificate file permissions by [devilmonastery](https://github.com/devilmonastery)
+ Update lego to v4.35.2 by [zen8841](https://github.com/zen8841)
+ Update golang version in ci by [zen8841](https://github.com/zen8841)
+ Fix typo in customHeaders.html by [jeremyy294]([zen8841](https://github.com/jeremyy294)
+ Fix [#1169](https://github.com/tobychui/zoraxy/issues/1169) by [zen8841](https://github.com/zen8841)
+ Chore: clean up Docker related files by [PassiveLemon](https://github.com/PassiveLemon)
+ Sync docker change to dev branch by [tobychui]([zen8841](https://github.com/tobychui)
+ Add custom URI for Uptime Monitor health check by [barto95100]([zen8841](https://github.com/barto95100)
+ Fix: set ReadHeaderTimeout and IdleTimeout on main listeners by [ElmoViggiani](https://github.com/ElmoViggiani)
+ Fixed: "Require TLS" upstream on a proxy breaks if upstream sends 302 redirects [#1089](https://github.com/tobychui/zoraxy/issues/1089)
+ Fixed: Virtual Directory duplicating path in redirect [#1106](https://github.com/tobychui/zoraxy/issues/1106)
+ Fixed: Custom check interval for the Uptime Montior [#1091](https://github.com/tobychui/zoraxy/issues/1091)
+ Fixed: Ability to pause redirection rules [#1094](https://github.com/tobychui/zoraxy/issues/1094)
+ Implemented: Disable request logging but don't disable statistical logging [#1072](https://github.com/tobychui/zoraxy/issues/1072)
+ Fixed: Zoraxy crashes with SIGSEGV when using TCP Stream Proxy [#1157](https://github.com/tobychui/zoraxy/issues/1157)
+ Fixed: Configurable WebSocket timeout per proxy rule [#1159](https://github.com/tobychui/zoraxy/issues/1159)

# v3.3.2 21 Mar 2026

+ Added Zoraxy Auth SSO
+ Typo fixes by [coddec](https://github.com/coddec)
+ Updated IP blacklist description text by [Psychoboy](https://github.com/Psychoboy)
+ Fix: forward auth saving and defaults by [CrazyWolf13](https://github.com/CrazyWolf13)
+ Update lego to v4.32.0, fix shell script and enable providers for lego by [zen8841](https://github.com/zen8841)
+ Remove: docker webfm env var by [PassiveLemon](https://github.com/PassiveLemon)
+ Fixed: missing headers for WebDAV [#1079](https://github.com/tobychui/zoraxy/issues/1079)
+ Improved: fast-geoip mode takes much less RAM, around now 150MB (compared to previously 800+ MB) fixes [#1007](https://github.com/tobychui/zoraxy/issues/1007)
+ Fixed: Uptime monitor fails when target requires https [#1076](https://github.com/tobychui/zoraxy/issues/1076)
+ Fixed: DNS Challenge Breaks Zoraxy [#1019](https://github.com/tobychui/zoraxy/issues/1019)
+ Fixed: Network Status auto stretch [#669](https://github.com/tobychui/zoraxy/issues/669)
+ Fixed: logview.html executes javascript [#1028](https://github.com/tobychui/zoraxy/issues/1028)
+ Updated dependencies

# v3.3.1 28 Jan 2026

+ Add captcha gating by [yeungalan](https://github.com/yeungalan)
+ Address some Docker CVEs by [PassiveLemon](https://github.com/PassiveLemon)
+ Add Proxy Protocol v1/v2 support behind reverse proxies by [jimmyGALLAND](https://github.com/jimmyGALLAND)
+ [docs] Fix typo in SniffResult constant by [kuhnchris](https://github.com/kuhnchris)
+ Fix incorrect status codes and missing error pages in production by [Restorn](https://github.com/kuhnchris)
+ UPDATE_GEOIP should only update if true by [kuhnchris](https://github.com/kuhnchris)
+ Allow plugin API to modify proxy upstreams by [kuhnchris](https://github.com/kuhnchris
+ fix: error checking origin to avoid goroutine panic by [kuhnchris](https://github.com/kuhnchris)
+ Error message & ":" parsing by [kuhnchris](https://github.com/kuhnchris)
+ fix: ui error on null container ports by [eyerrock](https://github.com/eyerrock)
+ Add authentication display to HTTP proxy list by [xaxy55](https://github.com/xaxy55)
+ Update lego to v4.30.1 by [zen8841](https://github.com/zen8841)
+ Fixed Tailscale network marked as country [#918](https://github.com/tobychui/zoraxy/issues/918)
+ Added multiport support
+ Added support for pasting certificates [#928](https://github.com/tobychui/zoraxy/issues/928)
+ Reworked block AI crawler feature [#916](https://github.com/tobychui/zoraxy/issues/916)
+ Fixed empty response on virtual directories on http while tls is enabled [#941](https://github.com/tobychui/zoraxy/issues/941)
+ Fixed high speed toggling cause system panic [#952](https://github.com/tobychui/zoraxy/issues/952)
+ support acme test/staging mode from flags by [jimmyGALLAND](https://github.com/jimmyGALLAND)
+ Fix: Unable to remove path prefix authentication exclusions [#972](https://github.com/tobychui/zoraxy/issues/972)
+ Fix: Zoraxy docker crash [#967](https://github.com/tobychui/zoraxy/issues/967)
+ Fix: web Directory Loader not visible [#980](https://github.com/tobychui/zoraxy/issues/980)


# v3.3.0 06 Dec 2025

+ Added "Block common exploits"
+ Added "Block AI and Crawlers"
+ Added option to disable statistics
+ Added option to remove user agent
+ Show checkbox for dns challenge in zerossl by [zen8841](https://github.com/tobychui/zoraxy/commits?author=zen8841)
+ Fixed Redirection: include sub-paths checkbox [#874](https://github.com/tobychui/zoraxy/issues/874)
+ Fixed Disable load balance and do not pause upstream for 60s [#896](https://github.com/tobychui/zoraxy/issues/896)
+ Fixed ACME bug [#903](https://github.com/tobychui/zoraxy/issues/903)
+ Fixed redirection bug [#900](https://github.com/tobychui/zoraxy/issues/900)
+ Smaller bugfixes
+ Updated dependencies


# v3.2.9 2 Nov 2025

+ Add PKCE support with SHA256 challenge method for OAuth2 by [kjagosz](https://github.com/kjagosz) fixes [#852](https://github.com/tobychui/zoraxy/issues/852)
+ Update lego to v4.28.0 by [zen8841](https://github.com/zen8841) fixes [778](https://github.com/tobychui/zoraxy/issues/778)
+ Typo in plugins.html by [mlbarrow](mlbarrow)
+ Moved log rotation options to webmin panel
+ Supported opening tar.gz in the new log viewer
+ Added disable logging function to HTTP proxy rule for high traffic sites
+ Fixed other bugs / improvements [#855](https://github.com/tobychui/zoraxy/issues/855) [#866](https://github.com/tobychui/zoraxy/issues/866) [#867](https://github.com/tobychui/zoraxy/issues/867) [#855](https://github.com/tobychui/zoraxy/issues/856)

# v3.2.8 16 Oct 2025

+ Fixed wildcard certificate bug [#845](https://github.com/tobychui/zoraxy/issues/845) by [zen8841](https://github.com/zen8841)
+ Move function:NormalizeDomain to netutils module by [zen8841](https://github.com/zen8841)
+ Add support for Proxy Protocol V1 and V2 in streamproxy configuration by [jemmy1794](https://github.com/jemmy1794)
+ Added user selectable versions for TLS

# v3.2.7 09 Oct 2025

+ Update Sidebar CSS by [Saeraphinx](https://github.com/Saeraphinx)
+ fix restart after acme dns challenge by [jimmyGALLAND](https://github.com/jimmyGALLAND)
+ fix acme renew by [jimmyGALLAND](https://github.com/jimmyGALLAND)


# v3.2.6 (Prerelease) 16 Sep 2025

+ feat(plugins): Implement plugin API key management and authentication middleware by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM)
+ fix: Handle existing symlink in start_zerotier function by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM) [#758](https://github.com/tobychui/zoraxy/issues/758)
+ fix: panics when rewriting headers for websockets, and strange issue with logging across a month boundary by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM) [#771](https://github.com/tobychui/zoraxy/issues/771)
+ add CODEOWNERS file by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM)
+ Update lego to v4.25.2 by [zen8841](https://github.com/zen8841)
+ feat(sso): forward auth body and alternate headers by james-d-elliott [#819](https://github.com/tobychui/zoraxy/issues/819)
+ feat(sso): clear settings by [james-d-elliott](https://github.com/james-d-elliott)
+ feat(plugins): Implement event system w/ POC events by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM)
+ feature: new container environment vars by [PassiveLemon](https://github.com/PassiveLemon)
+ Update example plugins by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM)
+ feat(event system): Flesh out EventPayload interface by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM)
+ feat(plugin API): Plugin-to-plugin-comms by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM)
+ put plugin API on separate mux not protected by CSRF by [AnthonyMichaelTDM](https://github.com/AnthonyMichaelTDM)
+ fix Enable Lan and Loopback [#799](https://github.com/tobychui/zoraxy/issues/799)


# v3.2.5 20 Jul 2025


+ Added new API endpoint /api/proxy/setTlsConfig (for HTTP Proxy Editor TLS tab)
+ Refactored TLS certificate management APIs with new handlers
+ Removed redundant functions from src/cert.go and delegated to tlsCertManager
+ Code optimization in tlscert module
+ Introduced a new constant CONF_FOLDER and updated configuration storage paths (phasing out hard coded paths)
+ Updated functions to set default TLS options when missing, default to SNI
+ Added Proxy Protocol v1 support in stream proxy [jemmy1794](https://github.com/jemmy1794)
+ Fixed Proxy UI bug [jemmy1794](https://github.com/jemmy1794)
+ Fixed assign static server to localhost or all interfaces [#688](https://github.com/tobychui/zoraxy/issues/688)
+ fixed empty SSO parameters by [7brend7](https://github.com/7brend7)
+ sort list of loaded certificates by expire date by [7brend7](https://github.com/7brend7)
+ Docker hardening by [PassiveLemon](https://github.com/PassiveLemon)
+ Fixed sort by destination [#713](https://github.com/tobychui/zoraxy/issues/713)

# v3.2.4 28 Jun 2025

A big release since v3.1.9. Versions from 3.2.0 to 3.2.3 were prereleases.


+ Added Authentik support by [JokerQyou](https://github.com/tobychui/zoraxy/commits?author=JokerQyou)
+ Added pluginsystem and moved GAN and Zerotier to plugins
+ Add loopback detection [#573](https://github.com/tobychui/zoraxy/issues/573)
+ Fixed Dark theme not working with Advanced Option accordion [#591](https://github.com/tobychui/zoraxy/issues/591)
+ Update logger to include UserAgent by [Raithmir](https://github.com/Raithmir)
+ Fixed memory usage in UI [#600](https://github.com/tobychui/zoraxy/issues/600)
+ Added docker-compose.yml by [SamuelPalubaCZ](https://github.com/tobychui/zoraxy/commits?author=SamuelPalubaCZ)
+ Added more statistics for proxy hosts [#201](https://github.com/tobychui/zoraxy/issues/201) and [#608](https://github.com/tobychui/zoraxy/issues/608)
+ Fixed origin field in logs [#618](https://github.com/tobychui/zoraxy/issues/618)
+ Added FreeBSD support by Andreas Burri
+ Fixed HTTP proxy redirect [#626](https://github.com/tobychui/zoraxy/issues/626)
+ Fixed proxy handling #629](https://github.com/tobychui/zoraxy/issues/629)
+ Move Scope ID handling into CIDR check by [Nirostar](https://github.com/tobychui/zoraxy/commits?author=Nirostar)
+ Prevent the browser from filling the saved Zoraxy login account by [WHFo](https://github.com/tobychui/zoraxy/commits?author=WHFo)
+ Added port number and http proto to http proxy list link
+ Fixed headers for authelia by [james-d-elliott](https://github.com/tobychui/zoraxy/commits?author=james-d-elliott)
+ Refactored docker container list and UI improvements by [eyerrock](https://github.com/tobychui/zoraxy/commits?author=eyerrock)
+ Refactored Dockerfile by [PassiveLemon](https://github.com/tobychui/zoraxy/commits?author=PassiveLemon)
+ Added new HTTP proxy UI
+ Added inbound host name edit function
+ Added static web server option to disable listen to all interface
+ Merged SSO implementations (Oauth2) [#649](https://github.com/tobychui/zoraxy/pull/649)
+ Merged forward-auth optimization [#692(https://github.com/tobychui/zoraxy/pull/692)
+ Optimized SSO UI
+ Refactored docker image workflows by [PassiveLemon](https://github.com/tobychui/zoraxy/commits?author=PassiveLemon)
+ Added disable chunked transfer encoding checkbox (for upstreams that uses legacy HTTP implementations)
+ Bug fixes [#694](https://github.com/tobychui/zoraxy/issues/694), [#659](https://github.com/tobychui/zoraxy/issues/659) by [jemmy1794](https://github.com/tobychui/zoraxy/commits?author=jemmy1794), [#695](https://github.com/tobychui/zoraxy/issues/695)

# v3.1.9 1 Mar 2025

+ Fixed netstat underflow bug
+ Fixed origin picker cookie bug [#550](https://github.com/tobychui/zoraxy/issues/550)
+ Added prototype plugin system
+ Added plugin examples
+ Added notice for build-in Zerotier network controller deprecation (and will be moved to plugins)
+ Added country code display for quickban list [#247](https://github.com/tobychui/zoraxy/issues/247)
+ Removed passive load balancer and default to active lb only [#554](https://github.com/tobychui/zoraxy/issues/554)


# v3.1.8 16 Feb 2025

+ Exposed timeout value from dpcore to UI
+ Added active load balancing (if uptime monitor is enabled on that rule)
+ Re-factorized io stats and remove dependencies over wmic by [eyerrock](https://github.com/eyerrock)
+ Removed SMTP input validation [#497](https://github.com/tobychui/zoraxy/issues/497)
+ Fixed sticky session bug
+ Fixed passive load balancer bug
+ Fixed dockerfile bug by [PassiveLemon](https://github.com/PassiveLemon)

# v3.1.7 08 Feb 2025

+ Merged and added new tagging system for HTTP Proxy rules [by @adoolaard](https://github.com/adoolaard)
+ Added inline editing for redirection rules [#510](https://github.com/tobychui/zoraxy/issues/510)
+ Added uptime monitor status dot detail info (now clickable) [#467](https://github.com/tobychui/zoraxy/issues/467)
+ Added close connection support to port 80 listener [#405](https://github.com/tobychui/zoraxy/issues/450)
+ Optimized port collision check on startup
+ Optimized dark theme color scheme (Free consultation by 3S Design studio)
+ Fixed capital letter rule unable to delete bug [#507](https://github.com/tobychui/zoraxy/issues/507)
+ Fixed docker statistic not save bug [by @PassiveLemon](https://github.com/PassiveLemon) [#505](https://github.com/tobychui/zoraxy/issues/505)


# v3.1.6 31 Dec 2024


+ Exposed log file, sys.uuid and static web server path to start flag (customizable conf and sys.db path is still wip)
+ Optimized connection close implementation
+ Added toggle for uptime monitor
+ Added optional copy HTTP custom headers to websocket connection [#444](https://github.com/tobychui/zoraxy/issues/444)

# v3.1.5 28 Dec 2024

+ Fixed hostname case sensitive bug [#435](https://github.com/tobychui/zoraxy/issues/435)
+ Fixed ACME table too wide css bug [#422](https://github.com/tobychui/zoraxy/issues/422)
+ Fixed HSTS toggle button bug [#415](https://github.com/tobychui/zoraxy/issues/415)
+ Fixed slow GeoIP resolve mode concurrent r/w bug [#401](https://github.com/tobychui/zoraxy/issues/401)
+ Added close connection as default site option [#430](https://github.com/tobychui/zoraxy/issues/430)
+ Added experimental authelia support [#384](https://github.com/tobychui/zoraxy/issues/384)
+ Added custom header support to websocket [#426](https://github.com/tobychui/zoraxy/issues/426)
+ Added levelDB as database implementation (not currently used)
+ Added external GeoIP db loading support
+ Restructured a lot of modules

# v3.1.4 24 Nov 2024

+ **Added Dark Theme Mode** [#390](https://github.com/tobychui/zoraxy/issues/390) [#82](https://github.com/tobychui/zoraxy/issues/82)
+ Added an auto sniffer for self-signed certificates
+ Added robots.txt to the project
+ Introduced an EU wrapper in the front-end for automatic registration of 26 countries [#378](https://github.com/tobychui/zoraxy/issues/378)
+ Moved all hard-coded values to a dedicated def.go file
+ Fixed a panic issue occurring on unsupported platform exits
+ Integrated fixes for SSH proxy and Docker snippet updates [#330](https://github.com/tobychui/zoraxy/issues/330) [#348](https://github.com/tobychui/zoraxy/issues/348)
+ **Changed the default listening port to 443 and enable TLS by default**
+ Optimized GeoIP database slow-search mode CPU usage


# v3.1.3 12 Nov 2024

+ Fixed a critical security bug [CVE-2024-52010](https://github.com/advisories/GHSA-7hpf-g48v-hw3j)

# v3.1.2 03 Nov 2024

+ Added auto start port 80 listener on acme certificate generator
+ Added polling interval and propagation timeout option in ACME module [#300](https://github.com/tobychui/zoraxy/issues/300)
+ Added support for custom header variables [#318](https://github.com/tobychui/zoraxy/issues/318)
+ Added support for X-Remote-User 
+ Added port scanner [#342](https://github.com/tobychui/zoraxy/issues/342)
+ Optimized code base for stream proxy and config file storage [#320](https://github.com/tobychui/zoraxy/issues/320)
+ Removed sorting on cert list
+ Fixed request certificate button bug 
+ Fixed cert auto renew logic [#316](https://github.com/tobychui/zoraxy/issues/316)
+ Fixed unable to remove new stream proxy bug
+ Fixed many other minor bugs  [#328](https://github.com/tobychui/zoraxy/issues/328) [#297](https://github.com/tobychui/zoraxy/issues/297)
+ Added more code to SSO system (disabled in release)


# v3.1.1. 09 Sep 2024

+ Updated country name in access list [#287](https://github.com/tobychui/zoraxy/issues/287)
+ Added tour for basic operations
+ Updated acme log to system wide logger implementation
+ Fixed path traversal in file manager [#274](https://github.com/tobychui/zoraxy/issues/274)
+ Removed Proxmox debug code
+ Fixed trie tree implementations

**Thanks to all contributors**

+ Fix existing containers list in docker popup [7brend7](https://github.com/tobychui/zoraxy/issues?q=is%3Apr+author%3A7brend7)
+ Fix network I/O chart not rendering [JokerQyou](https://github.com/tobychui/zoraxy/issues?q=is%3Apr+author%3AJokerQyou)
+ Fix typo remvoeClass to removeClass [Aahmadsyamim](https://github.com/tobychui/zoraxy/issues?q=is%3Apr+author%3Aahmadsyamim)
+ Updated weighted random upstream implementation [bouroo](https://github.com/tobychui/zoraxy/issues?q=is%3Apr+author%3Abouroo)

# v3.1.0 31 Jul 2024

+ Updated log viewer with filter and auto refresh [#243](https://github.com/tobychui/zoraxy/issues/243)
+ Fixed csrf vulnerability [#267](https://github.com/tobychui/zoraxy/issues/267)
+ Fixed promox issue
+ Fixed status code bug in upstream log [#254](https://github.com/tobychui/zoraxy/issues/254)
+ Added host overwrite and hop-by-hop header remover
+ Added early renew days settings [#256](https://github.com/tobychui/zoraxy/issues/256)
+ Updated make file to force no CGO in cicd process
+ Fixed bug in updater
+ Fixed wildcard certificate renew bug [#249](https://github.com/tobychui/zoraxy/issues/249)
+ Added certificate download function [#227](https://github.com/tobychui/zoraxy/issues/227)

# v3.0.9 16 Jul 2024

+ Added certificate download [#227](https://github.com/tobychui/zoraxy/issues/227)
+ Updated netcup timeout value [#231](https://github.com/tobychui/zoraxy/issues/231)
+ Updated geoip db
+ Removed debug print from log viewer
+ Upgraded netstat log printing to new log formatter
+ Improved update module implementation

# v3.0.8 15 Jul 2024

+ Added apache style logging mechanism (and build-in log viewer) [#218](https://github.com/tobychui/zoraxy/issues/218)
+ Fixed keep alive flushing issues [#235](https://github.com/tobychui/zoraxy/issues/235)
+ Added multi-upstream supports [#100](https://github.com/tobychui/zoraxy/issues/100)
+ Added stick session load balancer
+ Added weighted random load balancer
+ Added domain cleaning logic to domain / IP input fields
+ Added HSTS "include subdomain" auto injector
+ Added work-in-progress SSO / Oauth Server UI
+ Fixed uptime monitor not updating on proxy rule change bug
+ Optimized UI for create new proxy rule
+ Removed service expose proxy feature

# v3.0.7 20 Jun 2024

+ Fixed redirection enable bug [#199](https://github.com/tobychui/zoraxy/issues/199)
+ Fixed header tool user agent rewrite sequence
+ Optimized rate limit UI
+ Added HSTS and Permission Policy Editor [#163](https://github.com/tobychui/zoraxy/issues/163)
+ Docker UX optimization start parameter `-docker`
+ Docker container selector implementation for conditional compilations for Windows

From contributors:

+ Add Rate Limits Limits to Zoraxy fixes [185](https://github.com/tobychui/zoraxy/issues/185) by [Kirari04](https://github.com/Kirari04)
+ Add docker containers list to set rule by [7brend7](https://github.com/7brend7) [PR202](https://github.com/tobychui/zoraxy/pull/202)

# v3.0.6 10 Jun 2024

+ Added fastly_client_ip to X-Real-IP auto rewrite
+ Added atomic accumulator to TCP proxy
+ Added white logo for future dark theme
+ Added multi selection for white / blacklist [#176](https://github.com/tobychui/zoraxy/issues/176)
+ Moved custom header rewrite to dpcore
+ Restructure dpcore header rewrite sequence
+ Added advance custom header settings (zoraxy to upstream and zoraxy to downstream mode)
+ Added header remove feature
+ Removed password requirement for SMTP [#162](https://github.com/tobychui/zoraxy/issues/162) [#80](https://github.com/tobychui/zoraxy/issues/80) 
+ Restructured TCP proxy into Stream Proxy (Support both TCP and UDP) [#147](https://github.com/tobychui/zoraxy/issues/147)
+ Added stream proxy auto start [#169](https://github.com/tobychui/zoraxy/issues/169)
+ Optimized UX for reminding user to click Apply after port change
+ Added version number to footer [#160](https://github.com/tobychui/zoraxy/issues/160)

From contributors:

+ Fixed missing / unnecessary error check [PR187](https://github.com/tobychui/zoraxy/pull/187) by [Kirari04](https://github.com/Kirari04)

# v3.0.5 May 26 2024


+ Optimized uptime monitor error message [#121](https://github.com/tobychui/zoraxy/issues/121)
+ Optimized detection logic for internal proxy target and header rewrite condition for HTTP_HOST [#164](https://github.com/tobychui/zoraxy/issues/164)
+ Fixed ovh DNS challenge provider form generator bug [#161](https://github.com/tobychui/zoraxy/issues/161)
+ Added permission policy module (not enabled)
+ Added single-use cookiejar to uptime monitor request client to handle cookie issues on some poorly written back-end server [#149](https://github.com/tobychui/zoraxy/issues/149)


# v3.0.4 May 18 2024

## This release tidied up the contribution by [Teifun2](https://github.com/Teifun2) and added a new way to generate DNS challenge based certificate (e.g. wildcards) from Let's Encrypt without changing any environment variables. This also fixes a few previous ACME module EAB settings bug related to concurrent save.

You can find the DNS challenge settings under TLS / SSL > ACME snippet > Generate New Certificate > (Check the "Use a DNS Challenge" checkbox)

+ Optimized DNS challenge implementation [thanks to Teifun2](https://github.com/Teifun2) / Issues [#49](https://github.com/tobychui/zoraxy/issues/49) [#79](https://github.com/tobychui/zoraxy/issues/79)
+ Removed dependencies on environment variable write and keep all data contained
+ Fixed panic on loading certificate generated by Zoraxy v2
+ Added automatic form generator for DNS challenge / providers
+ Added CA name default value
+ Added code generator for acmedns module (storing the DNS challenge provider contents extracted from lego)
+ Fixed ACME snippet "Obtain Certificate" concurrent issues in save EAB and DNS credentials


# v3.0.3 Apr 30 2024
## Breaking Change

For users using SMTP with older versions, you might need to update the settings by moving the domains (the part after @ in the username and domain setup field) into the username field.

+ Updated SMTP UI for non email login username [#129](https://github.com/tobychui/zoraxy/issues/129)
+ Fixed ACME cert store reload after cert request [#126](https://github.com/tobychui/zoraxy/issues/126)
+ Fixed default rule not applying to default site when default site is set to proxy target [#130](https://github.com/tobychui/zoraxy/issues/130)
+ Fixed blacklist-ip not working with CIDR bug
+ Fixed minor vdir bug in tailing slash detection and redirect logic
+ Added custom mdns name support (-mdnsname flag)
+ Added LAN tag in statistic [#131](https://github.com/tobychui/zoraxy/issues/131)


# v3.0.2 Apr 24 2024

+ Added alias for HTTP proxy host names [#76](https://github.com/tobychui/zoraxy/issues/76)
+ Added separator support for create new proxy rules (use "," to add alias when creating new proxy rule)
+ Added HTTP proxy host based access rules [#69](https://github.com/tobychui/zoraxy/issues/69)
+ Added EAD Configuration for ACME (by [yeungalan](https://github.com/yeungalan)) [#45](https://github.com/tobychui/zoraxy/issues/45)
+ Fixed bug for bypassGlobalTLS endpoint do not support basic-auth
+ Fixed panic due to empty domain field in json config [#120](https://github.com/tobychui/zoraxy/issues/120)
+ Removed dependencies on management panel css for online font files

# v3.0.1 Apr 04 2024

## Bugfixupdate for big release of V3, read update notes from V3 if you are still on V2

+ Added regex support for redirect (slow, don't use it unless you really needs it) [#42](https://github.com/tobychui/zoraxy/issues/42)
+ Added new dpcore implementations for faster proxy speed
+ Added support for CF-Connecting-IP to X-Real-IP auto rewrite [#114](https://github.com/tobychui/zoraxy/issues/114)
+ Added enable / disable of HTTP proxy rules in runtime via slider [#108](https://github.com/tobychui/zoraxy/issues/108)
+ Added better 404 page
+ Added option to bypass websocket origin check [#107](https://github.com/tobychui/zoraxy/issues/107)
+ Updated project homepage design
+ Fixed recursive port detection logic
+ Fixed UserAgent in resp bug
+ Updated minimum required Go version to v1.22 (Notes: Windows 7 support is dropped) [#112](https://github.com/tobychui/zoraxy/issues/112)


# v3.0.0 Feb 18 2024

## IMPORTANT: V3 is a big rewrite and it is incompatible with V2! There is NO migration, if you want to stay on V2, please use V2 branch!

+ Added comments for whitelist [#97](https://github.com/tobychui/zoraxy/issues/97)
+ Added force-renew for certificates [#92](https://github.com/tobychui/zoraxy/issues/92)
+ Added automatic cert pick for multi-host certs (SNI)
+ Renamed .crt to .pem for cert store
+ Added best-fit selection for wildcard matching rules
+ Added x-proxy-by header / Added X-real-Ip header [#93](https://github.com/tobychui/zoraxy/issues/93)
+ Added Development Mode (Cache-Control: no-store)
+ Updated utm timeout to 10 seconds instead of 90
+ Added "Add controller as member" feature to Global Area Network editor
+ Added custom header
+ Deprecated aroz subservice support
+ Updated visuals, improving logical structure, less depressing colors [#95](https://github.com/tobychui/zoraxy/issues/95)
+ Added virtual directory into host routing object (each host now got its own sets of virtual directories)
+ Added support for wildcard host names (e.g. *.example.com)
+ Added best-fit selection for wildcard matching rules (e.g. *.a.example.com > *.example.com in routing)
+ Generalized root and hosts routing struct (no more conversion between runtime & save record object
+ Added "Default Site" to replace "Proxy Root" interface
+ Added Redirect & 404 page for "Default Site"


# v2.6.8 Nov 25 2023

+ Added opt-out for subdomains for global TLS settings: See [release notes](https://github.com/tobychui/zoraxy/releases/tag/2.6.8)
+ Optimized subdomain / vdir editing interface
+ Added system-wide logger (Work in progress)
+ Fixed issue for uptime monitor bug [#77](https://github.com/tobychui/zoraxy/issues/77)
+ Changed default static web port to 5487 (prevent already in use)
+ Added automatic HTTP/2 to TLS mode
+ Bug fix for webserver autostart [67](https://github.com/tobychui/zoraxy/issues/67)

# v2.6.7 Sep 26 2023

+ Added Static Web Server function [#56](https://github.com/tobychui/zoraxy/issues/56)
+ Web Directory Manager (see static webserver tab)
+ Added static web server and black / whitelist template [#38](https://github.com/tobychui/zoraxy/issues/38)
+ Added default / preferred CA features for ACME [#47](https://github.com/tobychui/zoraxy/issues/47)
+ Optimized TLS/SSL page and added dedicated section for ACME related features
+ Bugfixes [#61](https://github.com/tobychui/zoraxy/issues/61) [#58](https://github.com/tobychui/zoraxy/issues/58)

# v2.6.6 Aug 30 2023

+ Added basic auth editor custom exception rules 
+ Fixed redirection bug under another reverse proxy and Apache location headers [#39](https://github.com/tobychui/zoraxy/issues/39)
+ Optimized memory usage (from 1.2GB to 61MB for low speed geoip lookup) [#52](https://github.com/tobychui/zoraxy/issues/52)
+ Added unset subdomain custom redirection feature [#46](https://github.com/tobychui/zoraxy/issues/46)
+ Fixed potential security issue in satori/go.uuid [#55](https://github.com/tobychui/zoraxy/issues/55)
+ Added custom ACME feature in backend, thx [@daluntw](https://github.com/daluntw)
+ Added bypass TLS check for custom acme server, thx [@daluntw](https://github.com/daluntw)
+ Introduce new start parameter `-fastgeoip=true`: see [release notes](https://github.com/tobychui/zoraxy/releases/tag/2.6.6)

# v2.6.5.1 Jul 26 2023

+ Patch on memory leaking for Windows netstat module (do not effect any of the previous non Windows builds)
+ Fixed potential memory leak in ACME handler logic
+ Added "Do you want to get a TLS certificate for this subdomain?" dialogue when a new subdomain proxy rule is created

# v2.6.5 Jul 19 2023

+ Added Import / Export-Feature 
+ Moved configuration files to a separate folder [#26](https://github.com/tobychui/zoraxy/issues/26)
+ Added auto-renew with ACME [#6](https://github.com/tobychui/zoraxy/issues/6)
+ Fixed Whitelistbug [#18](https://github.com/tobychui/zoraxy/issues/18)
+ Added Whois

# v2.6.4 Jun 15 2023

+ Added force TLS v1.2 above toggle
+ Added trace route
+ Added ICMP ping
+ Added special routing rules module for up-coming ACME integration
+ Fixed IPv6 check bug in black/whitelist
+ Optimized UI for TCP Proxy

# v2.6.3 Jun 8 2023

+ Added X-Forwarded-Proto for automatic proxy detector
+ Split blacklist and whitelist from geodb script file
+ Optimized compile binary size
+ Added access control to TCP proxy
+ Added "invalid config detect" in up time monitor for issue [#7](https://github.com/tobychui/zoraxy/issues/7)
+ Fixed minor bugs in advance stats panel
+ Reduced file size of embedded materials

# v2.6.2 Jun 4 2023

+ Added advance stats operation tab
+ Added statistic reset [#13](https://github.com/tobychui/zoraxy/issues/13)
+ Added statistic export to csv and json (please use json)
+ Make subdomain clickable (not vdir) [#12](https://github.com/tobychui/zoraxy/issues/12)
+ Added TCP Proxy
+ Updates SMTP setup UI to make it more straight forward to setup

# v2.6.1 May 31 2023

+ Added reverse proxy TLS skip verification
+ Added basic auth
+ Edit proxy settings
+ Whitelist
+ TCP Proxy (experimental)
+ Info (Utilities page)

# v2.6 May 27 2023

+ Basic auth
+ Support TLS verification skip (for self signed certs)
+ Added trend analysis
+ Added referrer and file type analysis
+ Added cert expire day display
+ Moved subdomain proxy logic to dpcore
