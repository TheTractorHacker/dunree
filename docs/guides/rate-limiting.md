# Rate limiting

A rate limit stops one visitor from sending too many requests to a site. It protects your site from floods and from scripts that hammer a login page. This guide explains the two numbers you set, and how to pick them so real visitors never notice.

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

## What does a 429 mean?
<!-- topic: 429 -->

"429 Too many requests" is the answer a visitor gets when they went over the limit. It is not an error on your server. The visitor can try again in a moment.

If you see 429 on a site that is not under attack, the limit is too low for how heavy the pages are. Raise the **burst** first.

You can show your own page for a 429 on the Error pages page.

## Where do I set it?

- Open a site on **HTTP Proxy**, then **Security**, then **Rate limit**. This is the way on a phone too, and the Burst traffic panel is right there.
- On **Home**, on a computer, the small limit button next to a site.
- For many sites at once, use the bulk action **Set rate limit** on the sites list.
