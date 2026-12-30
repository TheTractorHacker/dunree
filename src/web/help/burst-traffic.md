# Burst traffic

The **Burst traffic** panel shows what your visitors really send to a site, so you can pick a burst that fits. You find it in the site's rate limit settings (open the site on **HTTP Proxy**, then **Limits**, then **Rate limit**), which also works on a phone. On a computer it is also on **Status**, under **Tune**.

## Where to find it
<!-- topic: where -->

1. Open **Sites**, then **HTTP Proxy**, and press **Edit** next to the site.
2. Choose the **Limits** tab. The panel is below the **Rate limit** numbers.

![The Limits tab of a site with the Rate limit box](img/rate-limit.png)

## What is measured?
<!-- topic: burst-panel -->

For each visitor, Dunree counts the requests sent in one second and keeps the busiest second. The panel shows those numbers for the last hour and the last 24 hours, as bars (one bar per minute for the last hour, one bar per 15 minutes for the last 24 hours) with your current burst drawn as a line.

Example: a bar that reaches 118 means one visitor sent 118 requests within one second, which is a normal page load of a heavy site. If your burst line is at 30, that visitor got 88 errors.

The numbers are only collected while a rate limit (or a dry run) is on for the site, and they are kept when Dunree restarts.

## The numbers
<!-- topic: burst-numbers -->

- **Highest burst seen**: the most requests any one visitor sent within one second.
- **Typical page load**: 95 of 100 visitors sent this many or fewer in their busiest second. It is a good picture of a normal page load.
- **Requests refused**: how many requests got a 429. In a dry run these are the requests that would have been refused.
- **Visitors refused**: how many different visitors hit the limit, counted in the worst minute.

The highest burst is measured over any one second, however it falls on the clock. Numbers above 32 can be up to 15 percent higher than the real value, never lower. A page load that is split across two seconds by the clock is still counted as one burst, but a very short, uneven load can show a little under its real size. When in doubt, pick the suggestion or a bit more.

## The suggestion
<!-- topic: burst-suggestion -->

Dunree suggests a burst about one and a half times the highest burst seen, rounded to an easy number. A visitor who loads up to 118 requests at once gets the suggestion **200**.

Press **Use this** to fill the field. Nothing is saved until you press Save, so you can look at it first.

If you see "No visitors measured yet", the site has had no traffic since the limit was turned on. Wait for some visitors, or turn on a dry run first.

## Reading the chart
<!-- topic: burst-chart -->

- A bar is the busiest visitor in that minute (last hour) or in that quarter of an hour (last 24 hours). Tall bars above the line are minutes in which someone was refused.
- The dashed line is the burst you have set now.
- Choose **Last hour** or **Last 24 hours** above the chart.
- The same numbers are in the table under the chart, for screen readers and for copying.

## For scripts
<!-- topic: burst-api -->

"Visitors" in the numbers are samples: a visitor who comes back after a pause is counted again. They show how busy the site is, not how many different people came.

The same data is available at `GET /api/v1/proxy/ratelimit/analytics?host=example.com` with an API token. See [API tokens and API docs](api-and-tokens.md).
