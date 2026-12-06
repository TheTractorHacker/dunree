# Burst traffic

The **Burst traffic** panel shows what your visitors really send to a site, so you can pick a burst that fits. It is on every site's rate limit settings and on **Status**, under **Tune**.

## What is measured?
<!-- topic: burst-panel -->

For each visitor, Dunree counts the requests sent in one second and keeps the busiest second. The panel shows those numbers for the last hour and the last 24 hours, as bars (one bar per minute) with your current burst drawn as a line.

Example: a bar that reaches 118 means one visitor sent 118 requests within one second, which is a normal page load of a heavy site. If your burst line is at 30, that visitor got 88 errors.

The numbers are only collected while a rate limit (or a dry run) is on for the site, and they are kept when Dunree restarts.

## The numbers
<!-- topic: burst-numbers -->

- **Highest burst seen**: the most requests any one visitor sent within one second.
- **Typical page load**: 95 of 100 visitors sent this many or fewer in their busiest second. It is a good picture of a normal page load.
- **Requests refused**: how many requests got a 429. In a dry run these are the requests that would have been refused.
- **Visitors refused**: how many different visitors hit the limit.

Bigger numbers above the fixed bars (above 32) are rounded up a little (at most 15 percent), never down.

## The suggestion
<!-- topic: burst-suggestion -->

Dunree suggests a burst about one and a half times the highest burst seen, rounded to an easy number. A visitor who loads up to 118 requests at once gets the suggestion **200**.

Press **Use this** to fill the field. Nothing is saved until you press Save, so you can look at it first.

If you see "No visitors measured yet", the site has had no traffic since the limit was turned on. Wait for some visitors, or turn on a dry run first.

## Reading the chart
<!-- topic: burst-chart -->

- A bar is the busiest visitor in that minute. Tall bars above the line are minutes in which someone was refused.
- The dashed line is the burst you have set now.
- Choose **Last hour** or **Last 24 hours** above the chart.
- The same numbers are in the table under the chart, for screen readers and for copying.

## For scripts
<!-- topic: burst-api -->

The same data is available at `GET /api/v1/proxy/ratelimit/analytics?host=example.com` with an API token. See [API tokens and API docs](api-and-tokens.md).
