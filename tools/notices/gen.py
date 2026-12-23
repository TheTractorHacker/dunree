#!/usr/bin/env python3
"""Write THIRD_PARTY_NOTICES.md and its copy in the web interface.

The hand written part is tools/notices/header.md. The Go part is collected from the module cache for every
platform a release is built for, so run `go mod download` first on a machine without the modules.
"""
import collections, os, re, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SRC = os.path.join(ROOT, "src")
PLATFORMS = ["linux/amd64", "linux/386", "linux/arm", "linux/arm64", "linux/riscv64", "linux/mipsle",
             "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64", "freebsd/amd64"]
NAMES = re.compile(r"^(licen[cs]e|copying|notice|patents|copyright)([-._].*)?$", re.I)


def go(args, **env):
    return subprocess.run(["go"] + args, cwd=SRC, env=dict(os.environ, **env), check=True,
                          capture_output=True, text=True).stdout


def modules():
    found = {}  # (path, version) -> set of directories: the module root and the linked packages
    for platform in PLATFORMS:
        goos, goarch = platform.split("/")
        fmt = "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}\t{{end}}{{end}}{{.Dir}}"
        for line in go(["list", "-deps", "-f", fmt, "."], GOOS=goos, GOARCH=goarch, CGO_ENABLED="0").splitlines():
            parts = line.split("\t")
            if len(parts) != 4:
                continue
            path, version, root, pkg = parts
            if not root:
                sys.exit("module %s is not in the module cache: run go mod download" % path)
            dirs = found.setdefault((path, version), {root})
            while pkg.startswith(root) and pkg != root:
                dirs.add(pkg)
                pkg = os.path.dirname(pkg)
    return found


def licence_files(dirs):
    for d in sorted(dirs):
        for name in sorted(os.listdir(d)):
            path = os.path.join(d, name)
            if NAMES.match(name) and os.path.isfile(path) and not name.endswith(".go"):
                yield path


def kind(text):
    t = " ".join(text.split())
    if "Mozilla Public License" in t:
        return "MPL-2.0"
    if "Apache License" in t:
        return "Apache-2.0"
    if "Permission is hereby granted, free of charge" in t:
        return "MIT"
    if "Permission to use, copy, modify, and" in t:
        return "ISC"
    if "Redistribution and use in source and binary forms" in t:
        return "BSD"
    if "CC0" in t or "public domain" in t.lower():
        return "Public domain"
    return "see text"


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().replace("\r\n", "\n").strip("\n")


def fence(text):
    return "~~~~text\n" + text + "\n~~~~\n"


def build():
    out = [read(os.path.join(ROOT, "tools", "notices", "header.md")), ""]
    texts = collections.OrderedDict()  # normalised text -> (text, [users])
    rows = []
    for (path, version), dirs in sorted(modules().items()):
        kinds = []
        files = list(licence_files(dirs))
        if not files:
            sys.exit("no licence file for %s %s" % (path, version))
        root = min(dirs, key=len)
        for f in files:
            body = read(f)
            base = os.path.basename(f)
            if base.lower().startswith(("licen", "copying")):
                k = kind(body)
                if k not in kinds:
                    kinds.append(k)
            key = " ".join(body.split())
            rel = os.path.relpath(f, root)
            texts.setdefault(key, (body, []))[1].append("%s %s (%s)" % (path, version, rel))
        licence = " and ".join(kinds) or "see text"
        note = ""
        if "MPL-2.0" in kinds:
            escaped = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)
            note = "source: https://proxy.golang.org/%s/@v/%s.zip" % (escaped, version)
        rows.append("| %s | %s | %s | %s |" % (path, version, licence, note))

    out += ["## Go modules compiled into the program", "",
            "Every module of every platform a release is built for. Modules under MPL-2.0 are used unchanged;",
            "the source link is where their exact source code can be obtained.", "",
            "| Module | Version | Licence | Source |", "|---|---|---|---|"] + rows + [""]

    out += ["## Licence texts for web files", ""]
    for name in ("web-mit.txt", "zlib.txt"):
        out.append(fence(read(os.path.join(ROOT, "tools", "notices", name))))
    out += ["SIL Open Font License 1.1 (Lato, Font Awesome fonts, Inter):", "",
            fence(read(os.path.join(SRC, "web", "fonts", "inter", "OFL.txt"))),
            "The Font Awesome icons are licensed under CC BY 4.0: https://creativecommons.org/licenses/by/4.0/", ""]

    out += ["## Go licence texts", "", "The Go standard library and runtime:", ""]
    goroot = go(["env", "GOROOT"]).strip()
    out.append(fence(read(os.path.join(goroot, "LICENSE"))))
    for body, users in texts.values():
        out += ["Applies to: " + ", ".join(users), "", fence(body)]
    return "\n".join(out).rstrip("\n") + "\n"


if __name__ == "__main__":
    text = build()
    for target in (os.path.join(ROOT, "THIRD_PARTY_NOTICES.md"), os.path.join(ROOT, "docs", "legal", "THIRD_PARTY_NOTICES.txt"),
                   os.path.join(SRC, "web", "legal", "THIRD_PARTY_NOTICES.txt")):
        with open(target, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print("%d bytes" % len(text.encode()))
