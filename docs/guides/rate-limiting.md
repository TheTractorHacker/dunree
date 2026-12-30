# Rate limiting

A rate limit stops one visitor from sending too many requests to a site. It protects your site from floods and from scripts that hammer a login page. This guide explains the two numbers you set, and how to pick them so real visitors never notice.

## Where to find it
<!-- topic: where -->

**One site**

1. Open **Proxy**, then **HTTP Proxy**, and press **Edit** next to the site.
2. Choose the **Limits** tab. The first box is **Rate limit**.
3. Tick **Limit requests**, set the numbers and press **Save changes**.

![The HTTP Proxy page: Edit opens a site, Rate limit defaults is at the top](img/sites-list.png)

![The Limits tab of a site with the Rate limit box](img/rate-limit.png)

The quickest way there: press **Ctrl+K** (**Cmd+K** on a Mac), type **rate limit** and pick your site.

![Ctrl+K: type rate limit and pick a site](img/search-rate-limit.png)

**New sites**

On **HTTP Proxy**, press **Rate limit defaults**. Switch on **Turn on for new sites** and every site you create from then on starts with these numbers. Sites you already have do not change.

![The Rate limit defaults window](img/rate-defaults.png)

**Many sites at once**

Tick the sites in the list, press **Change**, then **Rate limit**. You see what would change before you apply it.

On **Home**, on a computer, the small limit button next to a site sets it too.

## What is a rate limit?
<!-- topic: rate-limit -->

Dunree counts the requests of each visitor (by IP address) for each site. A visitor who sends more than the limit gets an error page ("429 Too many requests") instead of the site, until they slow down. Other visitors are not affected.

You set two numbers: **requests per second** and **burst**.

## Requests per second
<!-- topic: rate -->

How many requests one visitor may send, **on average**, every second. It is also how fast the visitor gets their allowance back after a burst.

Example: **50** means a visitor who keeps clicking around all day can send 50 requests every second without a problem.

## Burst
<!-- topic: burst -->

How many requests one visitor may send **all at once** before the limit starts to say no.

Think of a bucket of tokens. Every request takes one token out. The bucket fills up again at the "requests per second" speed, and it can never hold more than the **burst**. A full bucket of 200 means a visitor can send 200 requests right now, then has to wait for it to fill again.

Example: loading one page needs about 100 requests, so a burst of **200** lets a page load quickly and still stops a flood. A burst of 0 means "same as requests per second".

## Why a page load can get a 429
<!-- topic: page-load -->

A web page is not one request. Every script, style sheet, picture and font is a request of its own, and the browser sends them in the first second or two. A normal page has 50 to 150 of them, and a busy web app (a signing portal, a dashboard) can have more.

Example: a site with a limit of 30 and a burst of 30 loads a page of 106 requests. Roughly the first 30 to 60 go through (the bucket refills a little while the page loads), the rest get a 429, and the visitor sees a broken page. The visitor did nothing wrong: the page is just heavy.

The fix is a bigger **burst**, not a bigger rate. See [Which numbers should I use?](rate-limiting.md#numbers).

## Which numbers should I use?
<!-- topic: numbers -->

Good starting points:

| For | Requests per second | Burst |
|---|---|---|
| Most sites | 30 to 50 | 200 to 300 |
| Heavy web apps (dashboards, signing, monitoring) | 50 | 300 to 500 |
| A login page or an API that must not be hammered | 5 to 10 | 20 to 30 |

Dunree's own presets use 100 with a burst of 200, or 50 with a burst of 100.

The easiest way to be sure: turn on a [dry run](rate-limiting.md#dry-run), wait a day, then open **Burst traffic** on the site (see [Burst traffic](burst-traffic.md)). It shows the most requests a visitor really sent in one second and suggests a burst.

## Dry run
<!-- topic: dry-run -->

A dry run counts the requests that **would** have been refused, but lets every request through. Nobody is blocked. Use it to try a limit on a live site without risk.

Example: turn on a limit of 30 with a dry run. After a day the Burst traffic panel says "would have refused 1,200 requests". That tells you the limit is too low for your site, and you have not hurt a single visitor finding out. When the numbers look right, turn the dry run off.

## Slow down instead of refusing
<!-- topic: slow-down -->

With **Refuse it** (the usual choice) a request over the limit gets a 429 straight away. With **Slow it down** Dunree holds the request until the visitor's allowance has room again, then sends it on. The visitor sees a slower page and no error.

Use it for apps that send a flood on purpose: a phone that was offline and now syncs its photos, files or map points. Keep **Refuse it** for login and admin pages.

A request waits at most 10 seconds, and Dunree holds at most 200 requests of one visitor and 1,000 for one site. Anything beyond that still gets a 429.

## Signed-in visitors
<!-- topic: signed-in -->

Dunree cannot check your app's login, but your app can. List the addresses inside your app that only answer someone who is signed in, for example `/api/users/me`. When a visitor's request there carries a sign-in and the app answers with success, Dunree trusts that visitor's address on this site for 12 hours: ten times the limit, and refused or missing pages do not count toward an automatic ban.

- **Only list addresses that refuse a stranger.** To check one, open it in a private browser window. You should get an error or a sign-in page, not the content. A public address would let anyone earn the trust.
- Public share links never earn trust, even on a listed address.
- Changing the list ends the trust already given.
- Five refused sign-ins within a minute end the trust.
- Everyone behind the same internet connection shares it, which is why the limit is raised and not removed.
- With nothing listed, nobody is trusted.

The app presets for Nextcloud, Immich and Home Assistant fill the list in for you.

## What does a 429 mean?
<!-- topic: 429 -->

"429 Too many requests" is the answer a visitor gets when they went over the limit. It is not an error on your server. The visitor can try again in a moment.

If you see 429 on a site that is not under attack, the limit is too low for how heavy the pages are. Raise the **burst** first.

You can show your own page for a 429 on the Error pages page.

## Never rate limit a visitor (exempt)
<!-- topic: exempt -->

Sometimes one visitor you trust, such as your own phone, is refused by the limit, and you do not want to switch the limit off for everybody. Then **exempt** that visitor: it skips the rate limit on this one site, and every other visitor is still limited. Only the rate limit is skipped. Logins, access rules, the web application firewall and blocks still apply.

There are four ways, from the narrowest to the widest:

- **A visitor** (one IP address). Under **Burst traffic**, the list **Visitors that were refused recently** has a button **Exempt this visitor** next to each address. Dunree asks you to confirm first, and never adds anyone by itself.
- **For 24 hours**. The same list has **Exempt for 24 hours**. After a day the limit applies again by itself. This is the right choice for a phone on mobile data, because its address changes all the time.
- **A network** (a range such as 203.0.113.0/24). **Exempt their network** asks twice, because everyone on that network, not only you, gets through. It lasts 24 hours. You can add a range for longer yourself, in the box **Never rate limit these visitors**.
- **A path**. Requests to a path that starts with, for example, `/relay` skip the limit for everyone. This lowers the protection on that path, so keep paths as narrow as you can.

You can have up to 256 visitors and 64 paths per site. The list is saved with the site, so a cluster copies it to the followers. The Burst traffic panel counts how many requests skipped the limit.

Dunree decides who a visitor is in the same careful way as the limit does. Only the proxies you trust (for example Cloudflare) may tell Dunree the real address, so nobody can make themselves exempt by sending a made-up `X-Forwarded-For` header.

See [NetBird and other streaming apps](netbird-and-streaming-apps.md) for apps that hold a connection open.

## My own computers get a 429 (own network)
<!-- topic: own-network -->

A rate limit is meant for strangers. But your own computers, phones and servers share one address range, and a busy page, a backup or a sync job on your network can use up a site's limit like anybody else. Then you see a 429 from your own desk.

Turn on **My own network is never limited** in **Rate limit defaults** on the **HTTP Proxy** page. The same switch is under **Network**, then **Listeners**, then **Client IP and own network** (press **More tools** in the menu if you do not see it). Computers with a home or office address (192.168.x.x, 10.x.x.x, 172.16 to 172.31.x.x, 127.0.0.1 and the matching IPv6 addresses) are then never limited by a site's rate limit, a path rule limit or a rules limit.

- **VPN addresses.** NetBird and Tailscale use 100.64.x.x to 100.127.x.x. Tick **Also VPN addresses** only when everybody on that VPN is someone you trust.
- **One site is different.** Under **Limit requests** a site can say **Never limit them on this site** or **Limit them like everybody else**, whatever the setting for all sites says.
- **What still applies.** Logins keep their own protection against guessing passwords, and the web application firewall, access rules and blocks still apply to everybody. Dunree never bans an address on your own network (the 192.168.x.x, 10.x.x.x and 172.16 to 172.31.x.x ranges, or a VPN such as NetBird or Tailscale, 100.64.x.x to 100.127.x.x) by itself anyway.
- **Your public name.** A computer at home that opens a site by its public name usually reaches Dunree with your public IP address, not a 192.168.x.x or 10.x.x.x one, so it is limited like a stranger. Switch on **Also my own public address**. Everyone who shares your internet connection, guests included, then skips the limits.
- **New installs and updates.** A new Dunree starts with this switched on. After an update it stays as it was. If your own network was refused, Home shows a card that offers to turn it on.
- **Behind another proxy or tunnel.** If your traffic arrives through a proxy on your network that Dunree does not trust, Dunree cannot tell who the visitor really is, so those visitors are limited like anybody else and the Listeners page shows a note. Add the proxy under **Trusted Proxies** to fix it.

## A rate limit is not a ban (who is blocked where)
<!-- topic: ban-scope -->

Two different things can refuse a visitor, and they are easy to mix up:

- **A rate limit** slows one visitor down on one site for a moment. The visitor sees a 429 and can try again in a few seconds. It never lasts and it never affects your other sites.
- **An automatic ban** (Security Center, then Auto-ban) refuses a visitor for a while, usually an hour or more, because they kept doing something bad, such as guessing passwords or probing for pages. The visitor sees "Access denied" (403).

**Where a ban applies.** Under **Security Center, then Auto-ban, then Where a ban applies** you choose **Block a visitor on: This site only** or **All my sites**. **This site only** is the default: a visitor who misbehaves on one site can still use your other sites. Choose **All my sites** when you want a scanner caught on one site to be stopped everywhere. A ban you add yourself with **Ban an address yourself** always covers all your sites. Failed sign-ins to this admin panel only ban the admin panel, never your sites.

**Hitting a rate limit does not count toward a ban.** A new Dunree does not watch 429 answers, so your own phone being rate limited on one site cannot lock it out of everything. If you switched **Hitting a rate limit** on in an older version, Home shows a card, "Rate-limited visitors are banned automatically. Turn this off?", and it stays on until you decide.

**Which one blocked me?** Open the **Logs** (or the blocked requests list) and look at the detail of the request. A rate limit says "Rate limit, not a ban" and whether such answers count toward a ban. An automatic ban says "Auto-ban, this site only" or "Auto-ban, all sites". The list under **Banned right now** has a **Where** column showing **All sites** or the name of the site. If your phone and your VPN are both blocked, find their addresses in that list and press **Unban**.

**Bans made before the update.** A ban made by an older Dunree applied to all sites. It keeps working until it ends, and it is labelled **All sites** in the list. New automatic bans are per site.
