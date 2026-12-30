# Game servers

A game server, like a Minecraft world you run for friends, is not a web site. Players do not open it in a browser: their game connects straight to a port. Dunree can sit in front of the game server and pass those connections on, so you have one address for everything, can block bad visitors, and can see who is playing.

## Where to find it
<!-- topic: where -->

Open **Proxy**, then **Stream Proxy**, and press **Add a game server**.

![The Stream Proxy page with the Add a game server button](img/game-servers.png)

## How does it work?
<!-- topic: how -->

Go to **Stream Proxy** and press **Add a game server**. The drawer has three steps. First pick your game. Then type where the game server is, for example `192.168.1.50`: Dunree knows the ports each game needs, so that is all it asks, and it shows the address your players will type while you fill it in, with a **Copy** button. Press **Add game server**. The last step repeats the address for your players.

Your game servers have a tab of their own on the Stream Proxy page, **Game servers**. Any other port you forward by hand is under **Other stream rules**.

Dunree then opens the game's port on this server and passes everything players send to your game server, and everything the game server answers back to the players.

Players join with the address of **this** server and the game's port, for example `play.example.lan:25565` for Minecraft. If players connect from the internet, your router or firewall must also pass that port to this server. Dunree cannot do that for you.

## Which games can I pick?
<!-- topic: games -->

- **Minecraft: Java Edition** uses TCP port 25565.
- **Minecraft: Bedrock Edition** (phones, consoles, Windows) uses UDP port 19132.
- **Valheim** uses three UDP ports, 2456 to 2458. Dunree makes one rule for each and shows them as one server. Start, stop, edit and remove act on all three together.
- **Terraria** uses TCP port 7777.
- **Rust** uses UDP port 28015. Do not forward the remote console (RCON) port.
- **Counter-Strike 2 and other Source games** use port 27015 on both TCP and UDP. One rule covers both.
- **Factorio** uses UDP port 34197.
- **Another game or service** lets you type the port, and choose TCP, UDP or both.

TCP and UDP are two different ways to send data. You do not need to understand them: the list already says which one each game uses.

## Can I see who is playing?
<!-- topic: statistics -->

Yes. Press **Stats** on a game server. The top shows four numbers: how many players are connected now, the most at once today and when, how many different players connected today (counted by address), and today's traffic. Below them a chart shows the last 5 minutes of traffic, or the last 24 hours of players and traffic, and a list shows the busiest players with when each was last seen. A card tells you whether the game server answers, how much of the last 24 hours it did, and the last time it did not. The list on the Stream Proxy page shows players online now, a small graph and a state for every server, and an amber **Not answering** when Dunree cannot reach it.

The numbers that matter over time (totals, today's peak, the 24-hour chart and the answering history) are kept in a small file next to your stream rules, so a restart does not wipe them. The 5-minute graph, the player list and the count of different players start again, because they describe who is connected right now. **Reset counters** at the bottom of the panel clears everything. The file holds no player addresses.

There is one switch for all of it: **Statistics > Settings > Show statistics for game servers**. It is on by default. When you turn it off, nothing is counted and the statistics panel says so.

## Can Dunree show how many players are online in Minecraft?
<!-- topic: minecraft -->

For a **Minecraft: Java Edition** rule you can turn on **Show how many players are online**. Dunree then asks your game server for its player count, in the same way the server list in the game does, and shows players online, the maximum, the version and the message of the day.

It only reads. Nothing is sent that could change the server, and it asks at most once every 15 seconds while the panel is open. It is off by default. The same switch is on the **Minecraft status** card in the statistics, so you can turn it on or off later without editing the server.

## Can the game server see the real address of each player?
<!-- topic: real-addresses -->

Normally the game server sees every player as coming from this proxy. That makes it hard to ban one player. Under **Advanced** you can turn on the **PROXY protocol**, which tells the game server the real address.

Turn it on only if your game server is set up to expect it, for example a Velocity or BungeeCord proxy with the haproxy option on. A game server that is not ready for it cannot understand the extra header, and players will not be able to connect. If players cannot connect after you turn it on, turn it off again. UDP games use version 2 only.

## Something does not work
<!-- topic: trouble -->

- **Players cannot connect.** Check that the server says **Running**. If it says **Not answering**, Dunree cannot reach your game server, so check its address and that it is running. A UDP-only server cannot be checked this way, because a UDP game cannot be asked without joining it.
- **It works at home but not from the internet.** Your router or firewall must pass the port to this server. Remember UDP games need a UDP rule, not TCP.
- **The port is already used.** Another rule or program uses the port. Open **Advanced** while adding and choose a different port for players, then tell the players the new one.
- **No statistics.** Check the switch in **Statistics > Settings**.
- **You want to block someone.** Choose an **Access rule** for the rule under **Advanced** on the Stream Proxy page. It decides who may connect.
