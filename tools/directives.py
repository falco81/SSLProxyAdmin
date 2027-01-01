#!/usr/bin/env python3
"""Makes static/data/directives.json from the documentation and the source of nginx.

  git clone --depth 1 https://github.com/nginx/nginx.org DOCS
  git clone --depth 1 -b release-X.Y.Z https://github.com/nginx/nginx SOURCE
  tools/directives.py DOCS SOURCE

Only directives that the free version really has are kept."""
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

docs, src = sys.argv[1:3]
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sslproxyadmin/static/data/directives.json")
have = set()
for p in glob.glob(src + "/src/**/*.c", recursive=True):
    with open(p, encoding="utf-8", errors="replace") as f:
        have |= set(re.findall(r'\{\s*ngx_string\("([a-z0-9_]+)"\),\s*(?:NGX_|\|)', f.read()))


def text(e):
    return re.sub(r"\s+", " ", "".join(e.itertext())).strip()


out = {}
ent = {"nbsp": " ", "mdash": "-", "ndash": "-", "times": "x", "ge": ">=", "le": "<=", "deg": " deg"}
for p in sorted(glob.glob(docs + "/xml/en/docs/**/*.xml", recursive=True)):
    with open(p, encoding="utf-8") as f:
        t = f.read()
    if "<directive " not in t or "_head.xml" in p:
        continue
    t = re.sub(r"<!DOCTYPE[^>]*>", "", t)
    t = re.sub(r"&(\w+);", lambda m: m.group() if m.group(1) in ("lt", "gt", "amp", "quot", "apos") else ent.get(m.group(1), ""), t)
    try:
        root = ET.fromstring(t)
    except ET.ParseError as e:
        sys.exit(f"{p}: {e}")
    kind = p.split("/docs/")[1].split("/")[0]
    kind = kind if kind in ("http", "stream", "mail") else "core"
    if kind == "mail":
        continue
    mod = os.path.basename(p)[:-4]
    for d in root.iter("directive"):
        n = d.get("name")
        if n not in have:
            continue
        sy = []
        for s in d.findall("syntax"):
            sy.append(n + " " + text(s) + (" { ... }" if s.get("block") == "yes" else ";"))
        df = text(d.find("default")) if d.find("default") is not None else ""
        cx = [c.text.strip() for c in d.findall("context") if c.text]
        pa = [x for x in (text(x) for x in d.findall("para")) if x]
        about = re.split(r"(?<=[a-z0-9)])\.(?:\s|$)", pa[0])[0] + "." if pa else ""
        out.setdefault(n, []).append({"m": mod, "s": sy, "d": df.rstrip(";"), "c": cx, "t": about[:400], "k": kind})
M = "/etc/nginx"
for n, s, c, a in (("modsecurity", "on | off", ["http", "server", "location"], "Turns the WAF on or off."), ("modsecurity_rules_file", "file", ["http", "server", "location"], "File with rules of the WAF."),
                   ("modsecurity_rules", "'rules'", ["http", "server", "location"], "Rules of the WAF written in place."), ("geoip2", "file { ... }", ["http", "stream"], "Database of countries and variables filled from it.")):
    out[n] = [{"m": "", "s": [f"{n} {s}" + ("" if "{" in s else ";")], "d": "", "c": c, "t": a, "k": "http"}]
with open(OUT, "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
print(len(out), "directives,", os.path.getsize(OUT), "bytes; not documented:", " ".join(sorted(x for x in have - set(out) if not x.startswith(("mgr", "smtp", "pop3", "imap", "mail", "auth_http", "xclient")))))
