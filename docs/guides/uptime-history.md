# Uptime Monitor history

The Uptime Monitor keeps its history in the Dunree database (`sys.db`, table `uptime_history`). A restart, an upgrade (also the in-app update) or a switch from a Zoraxy fork build no longer empties the graphs: the checks are read back at start and the graph and the percentages continue. <!-- rebrand:keep -->

## What is kept

- Every check of every site: when, up or down, the HTTP status and the answer time.
- The last 7 days check by check (a check every 5 minutes is about 10 KB per site and day).
- Older days shrunk to one line per hour: how many checks, how many were up, the average answer time (about 30 bytes per site and hour).
- Anything older than the retention is deleted. The default is 90 days. Change it in Uptime Monitor > History > "Keep the history for" (1 to 3650 days). A shorter value is applied in the background within a minute.

The size is bounded: about 100 KB per site for the default 90 days. It does not grow with the uptime of the process.

## When it is saved

Checks are collected and written in one batch every 30 seconds (not on every check), when Dunree stops, and before the in-app updater restarts it. If the process is killed hard (power loss, `kill -9`) the last 30 seconds are lost, nothing else.

## Sites that are gone

When a site is removed, renamed or its monitor is switched off, its history is kept until it is older than the retention (so a site you switch back on has its history again). To free the space at once use "Delete the history of sites that are gone" in the same card. It asks first and only touches sites that are not monitored now.

## When something is wrong

- Database errors (disk full, locked file) are written to the log once, the monitor keeps checking, and the writes are retried at the next batch.
- A damaged stored value is logged and that day starts empty, the rest of the history is untouched. Nothing is ever converted or deleted by an upgrade.
- Clock jumps: a check made after the clock went back keeps the time of the previous check, so the graph stays in order. Stored checks dated more than a day in the future are ignored. While the clock is behind the stored data, nothing is deleted.
- Without a database (the monitor used as a library) it works from memory only, as before.

## API (admin only)

| Request | Answer |
| --- | --- |
| `GET /api/utm/retention` | `{"days":90,"default":90,"min":1,"max":3650,"stored":{"targets":..,"entries":..,"bytes":..,"oldest":..,"orphans":..}}` |
| `POST /api/utm/retention` `days=30` | saves the retention |
| `GET /api/utm/history?id=<site>&days=30` | hourly series `[{"hour":..,"checks":..,"up":..,"latencySum":..,"latencyN":..}]` |
| `POST /api/utm/history/cleanup` | `{"removed":3}`: sites whose history was deleted |

Sharing the history between servers (Timescale or Postgres) is not part of this; it is planned separately.
