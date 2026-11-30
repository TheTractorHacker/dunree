# Automatic link of two servers (floating IP scripts)

Status: implemented in v1.0.0-beta.5. Code: `src/mod/cluster/autolink*.go`, `src/mod/cluster/vip/script.go` (the link step), `src/web/components/cluster.html`, `src/web/script/cluster-dashboard.js`.

## What the owner gets

Run one script on each server. The first (main) server becomes the Primary. The second (backup) server becomes a Follower, skips the setup, and shows everything read only. The Dashboard shows what is shared with the main server and what is not.

The words on the page stay plain: "main server", "backup server", "link". Primary, follower and the cluster secret are only in Show details and Settings.

## The two scripts

The floating IP page makes one script per server (as before). With the new `link=1` request they carry one more step, after keepalived runs and before the marker file is written.

| Script | What it does about linking | What it carries |
| --- | --- | --- |
| Main server | Asks Dunree on this server to become the Primary (`primary.request`). Makes a secret if there is none. | Only the folders to try. No secret, no code. |
| Backup server | Asks Dunree on this server to follow the main server (`join.request`). | The main server's admin address (port of its Dunree page, for example 3000), its certificate fingerprint, a one time join code. Never the cluster secret. |

A problem with the link is a note, never a failure: keepalived is already working at that point. The marker file gets a line `linked=primary|follower|none`, so every server knows what the script did.

The script only works with HTTPS on the main server's admin page (`-webui_tls`): the backup server checks the main server's certificate against the fingerprint in the script. Without HTTPS the page says why and makes the script without the link.

### Where the join code is made

The code is made when the main server's page makes the backup script (the admin session is the proof of who asks), not by the main server's script. So it is always fresh, and it never sits in the first server's terminal history. A code is reused for the next requests while it has more than 3 minutes left; the page asks for a new script when less is left. The backup script can only be made on the main server's page, and only once the main server script ran (the main server is the Primary then).

## The local channel (no network endpoint without proof)

The scripts do not call Dunree over the network. They drop a small request file into `<conf>/.cluster/autolink/` (mode 0700). Dunree looks into the folder every 2 seconds and once at start.

| File | Action |
| --- | --- |
| `primary.request` | Become the Primary (standalone only; idempotent). |
| `join.request` | Follow the main server (exchange the code, save the old settings, link, first sync). |
| `leave.request` | Turn the link off: standalone again. A Primary made by hand stays one. |

Dunree refuses a file that is a link, is not a plain file, has a mode other than 0600-style (any group or other bit), belongs to somebody other than root or the user Dunree runs as, is larger than 2 KiB, or is older than 10 minutes. It deletes the file before it acts on it. The folder itself must be mode 0700 and owned by root or that user, or nothing in it is read. The script writes a dot file first and renames it, so a half written file is never read.

The outcome goes to `result.json` in the same folder (a request id, `status` ok or error, a plain message, the time). It never holds a secret or a code. The script waits for its own request id (up to 30 seconds) and prints the message.

## The join code and the exchange

- Format `DJ1-` plus 26 characters of the Crockford base32 alphabet (130 bits), made with `crypto/rand`.
- Single use, valid 15 minutes, kept in the main server's memory only (a restart cancels it, nothing is written to disk).
- Five wrong tries cancel it. Requests are limited per client address.
- `POST /api/cluster/join` on the admin port (outside the session layer, like the sync endpoints). It answers 404 unless this node is the Primary and a code is live, so a standalone node exposes nothing and a used or expired code looks like a path that does not exist.
- The follower does not send the code. It sends its node id, a random nonce and `HMAC-SHA256(key = HKDF(code), "dunree-join-v1|nonce|node")`.
- On a correct proof the Primary marks the code as used first, then answers with the cluster secret sealed with AES-256-GCM under a key made from the code and the nonce (the nonce and node id are the additional data). A recorded answer cannot be replayed into another exchange.
- The follower connects over TLS and trusts one thing only: the certificate whose SHA-256 fingerprint is in the script. A different certificate stops the exchange before anything is sent.

## What the follower does, in this order

1. Exchange the code for the secret (above). On any failure nothing changes.
2. Save its current proxy rules, redirects, access rules, certificates and the old `cluster.json` as `<conf>/.cluster/backups/before-link-<time>.tar.gz` (mode 0600). A second link keeps the first copy.
3. Save the follower role with the secret, the main server's address and the pinned fingerprint.
4. Force one sync. The sync replaces the managed files (the usual atomic swap with its own rollback).

The page says, before the script is copied, in a dialog with the safe choice first: "Use the main server's settings?" The follower's proxy rules, redirects and access rules are replaced by the main server's; a copy is saved first.

## Turn off, and getting the old settings back

The Turn off script (and Remove) asks Dunree to leave when the marker says this server was linked as a follower (a Primary only for Remove). Dunree puts the server back to standalone, forgets the address and, if the server had no secret before, the secret. The saved copy stays. Settings > "Your old settings are saved" puts it back (`POST /api/cluster/autolink/restore`, it restarts Dunree). Turn off from the page is `POST /api/cluster/autolink/leave`.

## The follower page and the Dashboard

- Settings on a follower shows one card, "Nothing to set up on this server", with the facts read only (main server, how often it looks, certificates and settings from the main server or its own, listening ports, how it was linked) and three buttons: Show what is shared, Turn off the link, Show setup options. The role card and the secret card wait behind the last one.
- The Dashboard shows "Shared with the main server": one row per group (proxy rules, redirects, access rules, stream proxies, path rules and security rules, trusted proxies, certificate renewal settings, certificates, settings and sign-in users, floating IP settings) with Synced, Changed here, Not shared or Waiting, and a plain reason (a group that is empty on both servers has no row). The last copy time is in the heading.
- The table needs no change on the wire. At every sync the follower keeps a manifest of what it was given (per group the files and their hashes) in `follower.json` and compares it with its files when the page asks (cached 3 seconds). A change made on the follower shows as "Changed here" and is put back by the next sync. "Not shared" is a group the main server does not send (certificates and settings are off by default).

## No server says "Cannot tell yet" without a reason

A server that runs a floating IP without saved settings (the servers are not linked) now gets its state from what it can read itself: the installer's marker, keepalived and the interfaces. `dashboard.go: vipFallback`.

| What Dunree reads here | Level | The tile says |
| --- | --- | --- |
| keepalived stopped | needs a look | keepalived is stopped on this server, so it cannot take over |
| keepalived state not readable | unknown | Dunree cannot read whether keepalived runs |
| address on this server | ok | This server holds the floating IP right now |
| follower, keepalived running | ok | keepalived runs here and stands ready to take over |
| primary, keepalived running | ok | stands by, the other server answers |
| standalone or marker says not linked | needs a look | keepalived runs, but the servers are not linked |
| otherwise | ok | keepalived runs here and stands by |

Once linked, the follower gets the floating IP settings with the sync and the normal view applies.

## The address check (Fleet port)

A follower saved with the Fleet port (8010, or this server's own `-fleet_port`) used to fail with a silent 404. Now:

- The address field warns while typing when the port is 8010.
- Saving a follower asks the address itself: `POST /api/cluster/autolink/probe` sends `GET /api/cluster/snapshot` without any token. A Primary answers 401, everything else 404, so no secret is needed. The page says "This is a main server", or "This address uses the Fleet port ...", or "Something answered, but it is not a main server ...", or that the certificate does not match.
- A sync that gets 404 now says "the address does not lead to a main server" with the fix, instead of the old "rejected" text.

## Threat model

| Threat | Answer |
| --- | --- |
| Someone on the network asks the join endpoint | 404 unless Primary with a live code; proof needed; 5 tries; rate limited |
| A man in the middle at the backup's request | The certificate is pinned. Even a relayed request gives nothing: the answer is sealed under a key from the code |
| The script is read afterwards (history, a chat) | The code works once and for 15 minutes; it is not the cluster secret. The script starts with a space (no shell history) |
| A local user plants a request | The folder is 0700, files must be 0600 and owned by root or the Dunree user |
| A request file is a link to another file | Refused; files are opened only when they are plain files |
| The follower loses its own settings | The backup is made before the first sync; restore is one button |
| A secret in a log or in the page | The code and the secret are never in an event, `result.json`, an audit entry or the page; the script never prints them |

Not covered: Dunree running as a user other than root while the scripts run as root (the script copies the folder's owner to the request file, tested only in the script's sandbox), and windows servers (the scripts are for Linux).
