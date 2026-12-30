# NetBird and other streaming apps

NetBird (an open-source WireGuard mesh VPN), and apps like it, keep a connection open for hours and reconnect in bursts. Behind a rate limit they get refused, and a phone on mobile data is the worst case. This guide shows how to keep the limit on for everyone and still let them in.

## Where to find it
<!-- topic: where -->

Open **Proxy**, then **HTTP Proxy**, press **Edit** next to the site and choose the **Limits** tab.

![The Limits tab of a site with the Rate limit box](img/rate-limit.png)

## Why does my VPN or phone get refused?
<!-- topic: why -->

NetBird's management, signal and relay parts talk over long-lived streams (gRPC and websockets), and the app opens many requests at once when it wakes up or changes network. A phone on mobile data also changes its IP address often, so Dunree sees it as a new visitor each time, and a visitor that sends a lot at once is refused with a "429 Too many requests".

You do not need to turn the rate limit off. Pick one of the answers below.

## The quickest answer: the NetBird preset
<!-- topic: preset -->

On **HTTP Proxy**, open the site that sits in front of NetBird, then **Limits**, then **Rate limit**. Use the template **NetBird and streaming apps** (on the sites list: Templates). It sets a limit of 50 requests per second with a burst of 200, and lets these skip the limit:

- websocket and gRPC connections
- `/management.ManagementService/`, `/signalexchange.SignalExchange/`, `/relay` and `/ws-proxy/`

The preview shows each change before you apply it. The rest of the site, such as the dashboard, is still limited.

## Let your own phone through
<!-- topic: phone -->

If your phone is still refused, open the site's **Burst traffic** panel, find your phone in **Visitors that were refused recently** (try the app, then reload the panel) and press **Exempt for 24 hours**.

Why 24 hours and not forever? On mobile data your phone gets a new address now and then. An exemption for one address lasts as long as the address does, and a permanent entry for an address that later belongs to a stranger would be a small hole. When the phone changes address and is refused again, press the button again, or use one of the longer answers below.

## Skip paths and streams
<!-- topic: paths -->

Under **Never rate limit these visitors** you can list path prefixes (one per line) that skip the limit for everyone, and tick **Also skip long-lived streams (websocket and gRPC)**. The button **Fill in the NetBird settings** fills in the NetBird paths for you and saves nothing until you press **Save these paths**.

Keep two things in mind. A path that skips the limit can be hammered by anyone, so use the narrowest prefix that works. And "stream" is recognised from the request headers, which any visitor can send, so the stream option is meant for sites that are only used for this app. Leave `/api` out unless you have to: it is the part people attack.

## Better long-term answers for a roaming phone
<!-- topic: long-term -->

1. **Exempt a network range.** If your phone reaches the site through the VPN itself, its address is the stable VPN address (NetBird uses 100.64.0.0/10 by default) and not its mobile address. Add that range under **Never rate limit these visitors**. This only works when Dunree sees that address, so the traffic must really come in over the VPN and not through another proxy.
2. **A secret header.** Under Advanced you can make a secret. A request that sends it in the `X-Dunree-Exempt` header skips the limit. It is for programs you control and can configure, such as a script. A phone app that cannot add headers cannot use it. The secret is random, made by Dunree, checked in constant time, shown once, and never exported.
3. **Let signed-in users through.** Not built yet. The limit runs before the site's login, so it does not know who the visitor is. It may come later.

## Check that it works
<!-- topic: check -->

Open the **Burst traffic** panel after trying the app. **requests skipped the limit** goes up when the exemption is used, and the phone no longer appears in the refused list.
