#!/usr/bin/env python3
"""DEMO DATA ONLY. Writes conf/visitors.json.gz for a throw-away Dunree instance (stopped, or not yet started) so the Visitors page has
several hours of non-loopback visitors, as the Visitors board shows. The visit store is the same gzip JSON the product writes itself
(src/mod/visitors/visitors.go, fileFormat); nothing in the product knows about this file. Never use it on a real instance.

Usage: seed_visitors.py --conf /path/to/instance/conf [--seed 7]
"""
import argparse
import gzip
import json
import os
import random
import time

ap = argparse.ArgumentParser()
ap.add_argument("--conf", required=True)
ap.add_argument("--seed", type=int, default=7)
a = ap.parse_args()
random.seed(a.seed)
now = int(time.time())
H = 3600
HOSTS = ["app.lan", "shop.lan", "api.lan", "blog.lan", "wiki.lan", "git.lan", "files.lan", "nas.lan", "grafana.lan"]
PATHS = ["/", "/login", "/api/items", "/static/app.js", "/search?q=cats", "/wp-login.php", "/admin", "/docs/start", "/feed.xml"]
UAS = ["Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2) Safari/604.1", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
       "curl/8.4.0", "sqlmap/1.7", "Googlebot/2.1 (+http://www.google.com/bot.html)", "python-requests/2.31"]
CTRY = ["SE", "DE", "FR", "GB", "NL", "JP", "BR", "CA", "AU", "US", "ES", "IT", "PL", "IN", "KR"]
IPS = ["203.0.113.44", "198.51.100.7", "203.0.113.9", "198.51.100.21", "203.0.113.10", "203.0.113.11", "198.51.100.22", "203.0.113.12", "198.51.100.23",
       "203.0.113.13", "198.51.100.24", "203.0.113.14"]
BAD = {"198.51.100.7": 12, "203.0.113.9": 3, "198.51.100.22": 6}   # addresses that were refused, with how many times
visitors, visits = [], []
for n, ip in enumerate(IPS):
    c = CTRY[n % len(CTRY)]
    ua = "sqlmap/1.7" if ip in BAD and BAD[ip] > 5 else UAS[n % len(UAS)]
    first = now - random.randint(2, 23) * H - random.randint(0, 3000)
    hits = random.randint(14, 184)
    blocked = BAD.get(ip, 0)
    hs, ps = {}, {}
    mine = []
    for k in range(min(hits, 16)):
        t = random.randint(first, now - 90)
        h = random.choice(HOSTS)
        p = random.choice(PATHS)
        b = k < blocked
        mine.append({"t": t, "ip": ip, "host": h, "method": "GET", "path": p, "status": 403 if b else random.choice([200, 200, 200, 304, 404]), "country": c, "ua": ua,
                     "via": "proxy", "blocked": b, **({"reason": "waf" if k % 3 else "rate-limit"} if b else {})})
        hs[h] = hs.get(h, 0) + 1
        ps[p] = ps.get(p, 0) + 1
    mine.sort(key=lambda v: v["t"])
    if mine:
        mine[0]["new"] = True
    visits += mine
    lv = mine[-1]
    visitors.append({"ip": ip, "first": first, "last": lv["t"], "hits": hits, "blocked": blocked, "country": c, "hosts": hs, "paths": ps, "lastHost": lv["host"],
                     "lastPath": lv["path"], "ua": ua, "status": lv["status"], "via": "proxy", "viaHeader": "X-Forwarded-For", "daily": [{"d": now // 86400, "n": hits}],
                     **({"reasons": {"waf": blocked - blocked // 4, "rate-limit": blocked // 4}} if blocked else {})})
visits.sort(key=lambda v: v["t"])
for i, v in enumerate(visits, 1):
    v["seq"] = i
hourly = []
for h in range(now // H - 23, now // H + 1):
    base = int(160 + 220 * (0.5 + 0.5 * __import__("math").sin((h % 24) / 24 * 6.28))) if h < now // H else 70
    hourly.append({"h": h, "hits": base, "blocked": random.randint(2, 22), "new": random.randint(0, 2)})
ff = {"hourly": hourly, "version": 1, "saved": now, "seq": len(visits), "visitors": visitors, "visits": visits}
os.makedirs(a.conf, exist_ok=True)
with gzip.open(os.path.join(a.conf, "visitors.json.gz"), "wt") as f:
    json.dump(ff, f)
print("wrote %d visitors, %d visits, %d hours" % (len(visitors), len(visits), len(hourly)))
