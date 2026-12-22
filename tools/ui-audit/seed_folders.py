#!/usr/bin/env python3
"""Demo-only: give a throwaway instance two folder paths (one switched off) and a running static web server with a few files, so the
Folders and Static web server boards can be compared with data. Uses the product's own endpoints; the web root is created by the caller.
  seed_folders.py --url http://127.0.0.1:28793 --host app.lan"""
import argparse, http.cookiejar, json, re, urllib.parse, urllib.request
ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True)
ap.add_argument("--host", default="app.lan")
ap.add_argument("--port", type=int, default=5487, help="the web server port; pick a free one")
args = ap.parse_args()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
token = re.search(r'zoraxy.csrf.Token" content="([^"]+)"', opener.open(args.url + "/").read().decode()).group(1)


def api(path, data=None):
    req = urllib.request.Request(args.url + path, data=urllib.parse.urlencode(data).encode() if data is not None else None)
    req.add_header("X-CSRF-Token", token)
    txt = opener.open(req).read().decode()
    try:
        return json.loads(txt)
    except ValueError:
        return txt


for path, dst in (("/files/", "192.0.2.20:8000"), ("/img/", "192.0.2.21:8080"), ("/docs/", "192.0.2.22:3000")):
    print("folder", path, api("/api/proxy/vdir/add", {"type": "host", "endpoint": args.host, "path": path, "domain": dst, "reqTLS": "false", "skipValid": "false"}))
print("switch off /img/", api("/api/proxy/vdir/setEnabled", {"type": "host", "endpoint": args.host, "vdir": "/img/", "enable": "false"}))
print("web server port", api("/api/webserv/setPort", {"port": str(args.port)}))
print("web server", api("/api/webserv/start", {}))
