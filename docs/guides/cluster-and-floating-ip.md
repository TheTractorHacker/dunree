# Floating IP, cluster and follower

Three words that come up together when you want your sites to stay online if one server stops.

## Where to find it
<!-- topic: where -->

The cluster is under **Servers**, then **Cluster / HA**. The floating IP is under **Servers**, then **Floating IP**. If you do not see **Servers** in the menu, press **More tools**.

![The Cluster / HA page](img/cluster.png)

![The Floating IP page](img/floating-ip.png)

## Cluster
<!-- topic: cluster -->

Two Dunree servers that work as a pair. One is the **main** server where you make changes. The other is the **follower**: it copies all settings from the main server, so it can take over at any moment.

## Follower
<!-- topic: follower -->

A follower has nothing to set up. It copies the main server's sites, certificates and rules every few seconds. You change things on the main server only; the follower page shows what is shared and when it was last copied.

Example: you add a site on the main server. A few seconds later it works on the follower too.

## Floating IP
<!-- topic: floating-ip -->

One address that always belongs to whichever server is working. Your DNS points to this address, not to a single server. If the main server stops, the address moves to the follower in a few seconds and visitors notice nothing.

Dunree sets this up for you with a script (it uses a small helper called keepalived). Open **Cluster / HA** and follow the steps; each step says in plain words what it does.

## Where do I start?

1. Open **Cluster / HA** on the server that should be the main one.
2. Choose **Floating IP** and answer the questions. Dunree makes two scripts, one for each server.
3. Run the main server's script on the main server, then the backup script on the backup server. They link by themselves.

Read the long version in the [floating IP guide](floating-ip-keepalived.md) if you want every detail.
