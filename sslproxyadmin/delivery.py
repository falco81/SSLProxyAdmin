"""How sites and published ports deliver: versions of HTTP, compression, headers, memory of answers, limits of a path and rules
that send some visitors to another group of servers. Everything is ordinary nginx configuration and is read back from it."""
from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit

from .ngx import Node, dump, need, parse, quote

CONF, SNIP = "/etc/nginx/conf.d", "/etc/nginx/snippets"
CACHE, PROXY = CONF + "/05-cache.conf", SNIP + "/proxy.conf"
STORE = "/var/cache/nginx/spa"
SIZE, TIME = re.compile(r"\d{1,6}[kKmMgG]?"), re.compile(r"\d{1,7}(ms|s|m|h|d)?")
HEAD = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,80}")
FIXED = {"content-security-policy", "content-security-policy-report-only", "strict-transport-security", "x-content-type-options", "referrer-policy", "x-frame-options", "permissions-policy",
         "cross-origin-opener-policy", "cross-origin-resource-policy", "cross-origin-embedder-policy", "alt-svc", "x-cache", "x-powered-by"}   # set elsewhere
VARS = ("host", "remote_addr", "geoip2_cc", "scheme", "request_id", "request_uri", "ssl_protocol", "ssl_cipher", "server_port", "server_protocol", "ssl_client_s_dn", "ssl_client_fingerprint", "ssl_client_verify")
TYPES = ("text/plain", "text/css", "text/xml", "text/javascript", "application/javascript", "application/json", "application/manifest+json", "application/xml", "application/rss+xml", "application/atom+xml", "application/wasm", "image/svg+xml", "font/ttf", "font/otf")
FILES = r"\.(?:css|m?js|map|ico|woff2?|ttf|otf|eot|wasm)$"            # parts of an application, the same for everybody
MEDIA = r"\.(?:png|jpe?g|gif|svg|webp|avif|pdf|mp[34]|webm|zip)$"     # may belong to one person, so only without a cookie


def _time(v, what="the time is a number with s, m or h, for example 120s") -> str:
    v = str(v or "").strip()
    need(not v or TIME.fullmatch(v) and int(re.match(r"\d+", v)[0]), what)
    return v


def _size(v) -> str:
    v = str(v or "").strip()
    need(not v or SIZE.fullmatch(v), "the size is a number with k, m or g, for example 100m")
    return v


def groups(files: dict) -> set:
    return {m for p, t in files.items() if t and p.startswith(CONF + "/") and p.endswith(".conf") and not routes_slug(p) for m in re.findall(r"^\s*upstream\s+([\w.-]+)\s*\{", t, re.M)}


# ------------------------------------------------------------------- rules: who goes elsewhere

BY = {"share": "", "country": "", "net": "", "header": "http", "cookie": "cookie", "arg": "arg", "method": "$request_method", "program": "$http_user_agent", "language": "$http_accept_language"}
L4_BY = ("share", "country", "net")


def rules_clean(l, have: set, four=False) -> list[dict]:
    """Rules in their order, the first one that fits decides."""
    out = []
    need(isinstance(l or [], list) and len(l or []) <= 30, "too many rules")
    for r in l or []:
        by, v = str(r.get("by") or ""), str(r.get("value") or "").strip()
        need(by in (L4_BY if four else BY), "unknown condition of a rule")
        need(r.get("group") in have, "choose a group for every rule")
        x = {"by": by, "value": v, "group": r["group"]}
        vals = [a.strip() for a in v.split(",") if a.strip()]
        need(vals, "enter a value for every rule")
        if by == "share":
            need(re.fullmatch(r"\d{1,2}", v) and int(v), "a share is a number from 1 to 99 percent")
        elif by == "country":
            x["value"] = ", ".join(a.upper() for a in vals)
            need(all(re.fullmatch("[A-Za-z]{2}", a) for a in vals), "a country is two letters, for example CZ")
        elif by == "net":
            try:
                x["value"] = ", ".join(str(ipaddress.ip_network(a, strict=False)) for a in vals)
            except ValueError:
                need(False, "a network is for example 192.0.2.0/24")
        else:
            need(len(v) <= 500 and not re.search(r"[\"'\\{};$\x00-\x1f]", v), "a value of a rule has no quotes, backslashes, dollars or braces")
        if by in ("header", "cookie", "arg"):
            x["name"] = str(r.get("name") or "").strip()
            need(HEAD.fullmatch(x["name"]) if by == "header" else re.fullmatch(r"[A-Za-z0-9_]{1,80}", x["name"]), "enter the name of the header, cookie or parameter")
        out.append(x)
    return out


def _like(v: str) -> str:
    return '"~*^' + re.escape(v).replace(r"\*", ".*") + '$"' if v != "*" else '"~."'


def rules_text(v: str, rules: list[dict], default: str, four=False) -> str:
    """Maps that end in $v: a name of a group for each request."""
    t, nxt, name = "", default, (lambda g: "lb_" + g) if four else (lambda g: g)
    for i in range(len(rules), 0, -1):
        r, me = rules[i - 1], v if i == 1 else f"{v}r{i}"
        vals = [a.strip() for a in r["value"].split(",")]
        by = r["by"]
        if by == "share":
            t += f'split_clients "{v}-{i}-$remote_addr{"" if four else "$http_user_agent"}" ${v}p{i} {{\n    {r["value"]}%  1;\n    *    "";\n}}\n'
            src, keys = f"${v}p{i}", ["1"]
        elif by == "net":
            t += f"geo ${v}n{i} {{\n    default 0;\n" + "".join(f"    {a} 1;\n" for a in vals) + "}\n"
            src, keys = f"${v}n{i}", ["1"]
        elif by == "country":
            src, keys = "$l4_cc" if four else "$geoip2_cc", vals
        else:
            src = BY[by] if BY[by][0] == "$" else f"${BY[by]}_" + (r["name"].lower().replace("-", "_") if by == "header" else r["name"])
            keys = [_like(a + "*" if by == "language" and "*" not in a else a) for a in vals]
        t += f"map {src} ${me} {{\n    default {nxt};\n" + "".join(f"    {a} {name(r['group'])};\n" for a in dict.fromkeys(keys)) + "}\n"
        nxt = "$" + me
    return t


def routes_file(slug: str) -> str:
    return f"{CONF}/11-to-{slug}.conf"


def routes_slug(path: str) -> str:
    m = re.fullmatch(re.escape(CONF) + r"/11-to-([\w.-]+)\.conf(?:\.off)?", path)
    return m[1] if m else ""


def routes_read(files: dict, slug: str) -> dict:
    m = re.match(r"#@ (\{.*\})\n", files.get(routes_file(slug)) or files.get(routes_file(slug) + ".off") or "")
    try:
        return json.loads(m[1]) if m else {}
    except ValueError:
        return {}


def _var(slug: str, k) -> str:
    return f"to_{re.sub(r'[^a-z0-9]', '_', slug.lower())}_{k}"


def routes_text(slug: str, d: dict, have: set) -> str | None:
    if not d:
        return None
    t = "#@ " + json.dumps(d, ensure_ascii=True, sort_keys=True) + f"\n# Rules of the site {slug} that send visitors elsewhere - written by SSLProxyAdmin, changes made here are lost\n"
    for k, x in sorted(d.items()):
        v, to = _var(slug, k), x["to"]
        if to not in have:                                       # one server gets a name of its own, so nginx does not ask DNS for every request
            u = urlsplit(f"{x['scheme']}://{to}")
            t += f"upstream {v} {{\n    zone {v} 64k;\n    server {to if u.port else to + (':443' if x['scheme'] == 'https' else ':80')};\n}}\n"
            to = v
        t += rules_text(v, x["rules"], to)
    return t


def routes_rename(files: dict, old: str, new: str) -> dict:
    """The same rules after a group got another name. `files` already has the new one."""
    out = {}
    for p in files:
        slug = routes_slug(p)
        if slug and f'"{old}"' in files[p]:
            d = routes_read(files, slug)
            for x in d.values():
                x["to"] = new if x["to"] == old else x["to"]
                for r in x["rules"]:
                    r["group"] = new if r["group"] == old else r["group"]
            out[p] = routes_text(slug, d, (groups(files) - {old}) | {new})
    return out


# ------------------------------------------------------------------- one path

MIRROR = "/.spa-mirror-"
SIMPLE = {"connect": "proxy_connect_timeout", "send": "proxy_send_timeout", "read": "proxy_read_timeout", "body": "client_max_body_size", "rate": "limit_rate", "after": "limit_rate_after", "http": "proxy_http_version"}
CACHED = ("proxy_cache", "proxy_cache_key", "proxy_cache_valid", "proxy_cache_lock", "proxy_cache_background_update", "proxy_cache_use_stale", "proxy_cache_revalidate", "proxy_cache_bypass", "proxy_no_cache", "proxy_cache_min_uses", "proxy_ignore_headers")


def is_mirror(n: Node) -> bool:
    return len(n.args) == 2 and n.args[1].startswith(MIRROR)


def base(files: dict, slug: str, target: str) -> str:
    """Where a path leads when no rule fits."""
    m = re.fullmatch(r"(https?)://\$to_\w*_(\d+)", target)
    x = routes_read(files, slug).get(m[2]) if m else None
    return f"{x['scheme']}://{x['to']}" if x else target


def loc_read(files: dict, slug: str, s: Node, n: Node) -> dict:
    one = lambda k: (n.get(k) or [""])[0]
    o = {k: one(d) for k, d in SIMPLE.items()}
    o.update(direct=n.get("proxy_request_buffering") == ["off"], alive=n.get("proxy_socket_keepalive") == ["on"], finish=n.get("proxy_ignore_client_abort") == ["on"], rules=[], mirror="", cache={"mode": ""})
    m = re.fullmatch(r"https?://\$to_\w*_(\d+)", one("proxy_pass"))
    if m:
        o["rules"] = (routes_read(files, slug).get(m[1]) or {}).get("rules", [])
    if one("mirror").startswith(MIRROR):
        x = next((x for x in s.all("location") if is_mirror(x) and x.args[1] == one("mirror")), None)
        m = re.match(r"https?://([^/$:]+)", (x.get("proxy_pass") or [""])[0]) if x else None
        o["mirror"] = m[1] if m else ""
    if n.get("proxy_cache"):
        ok = next((v.args[-1] for v in n.all("proxy_cache_valid") if "200" in v.args), "")
        o["cache"] = {"mode": "other" if one("proxy_cache") != "spa" else "files" if "$cache_page" in (n.get("proxy_no_cache") or []) else "all", "time": ok, "stale": n.get("proxy_cache_use_stale") is not None,
                      "force": "Cache-Control" in (n.get("proxy_ignore_headers") or []), "uses": int(one("proxy_cache_min_uses") or 1)}
    return o


def loc_write(files: dict, slug: str, s: Node, n: Node, d: dict, routes: dict, have: set) -> None:
    """`routes` collects rules of the whole site. proxy_pass already holds the address that the form knows."""
    at = {"before": ["proxy_pass"]}

    def flag(name, on, v="on"):
        if on:
            n.put(name, v, **at)
        elif n.get(name) == [v]:
            n.remove(name)
    for k, name in SIMPLE.items():
        if k in d:
            v = str(d[k] or "").strip()
            if v == (n.get(name) or [""])[0]:
                continue
            need(k != "http" or v in ("", "1.0", "1.1", "2"), "unknown version of HTTP")
            v = v if k == "http" else _size(v) if k in ("body", "rate", "after") else _time(v)
            n.put(name, v, **at) if v else n.remove(name)
    for k, name, v in (("direct", "proxy_request_buffering", "off"), ("alive", "proxy_socket_keepalive", "on"), ("finish", "proxy_ignore_client_abort", "on")):
        if k in d:
            flag(name, d[k], v)
    c = d.get("cache")
    was = loc_read(files, slug, s, n)
    if isinstance(c, dict) and c.get("mode") != "other" and c != was["cache"]:
        for k in CACHED:
            n.remove(k)
        if c.get("mode"):
            need(c["mode"] in ("files", "all"), "unknown kind of the memory of answers")
            need(n.get("proxy_buffering") != ["off"] and s.get("proxy_buffering") != ["off"], "answers cannot be remembered when they are sent through without storing")
            t = _time(c.get("time") or "10m")
            skip = ["$cache_page", "$http_authorization"] if c["mode"] == "files" else ["$cache_own"]
            add = lambda *a: n.add(*a, **at)
            add("proxy_cache", "spa")
            add("proxy_cache_key", "$scheme$proxy_host$host$request_uri")
            add("proxy_cache_valid", "200", "206", "301", "302", t)
            add("proxy_cache_valid", "404", "1m")
            add("proxy_cache_lock", "on")
            add("proxy_cache_revalidate", "on")
            add("proxy_cache_bypass", *skip)
            add("proxy_no_cache", *skip)
            uses = int(c.get("uses") or 1)
            need(1 <= uses <= 100, "the number of requests is from 1 to 100")
            if uses > 1:
                add("proxy_cache_min_uses", uses)
            if c.get("stale"):
                add("proxy_cache_use_stale", "error", "timeout", "updating", "http_500", "http_502", "http_503", "http_504")
                add("proxy_cache_background_update", "on")
            if c.get("force"):
                add("proxy_ignore_headers", "Cache-Control", "Expires", "X-Accel-Expires")
    u = urlsplit(n.get("proxy_pass")[0])
    mine = re.fullmatch(re.escape(MIRROR) + r"(\d+)", (n.get("mirror") or [""])[0])
    number = int(mine[1]) if mine else next(k for k in range(1, 999) if str(k) not in routes and not any(x.args[1] == f"{MIRROR}{k}" for x in s.all("location") if is_mirror(x)))
    if d.get("rules"):
        need(u.path == "" or u.path == "/" and n.args[-1] == "/", "rules need an address of the server without a path")
        routes[str(number)] = {"scheme": u.scheme, "to": u.netloc, "rules": rules_clean(d["rules"], have)}
        n.put("proxy_pass", f"{u.scheme}://${_var(slug, number)}")
    to = f"{u.scheme}://{d.get('mirror')}$request_uri"
    if d.get("mirror") and was["mirror"]:
        return next(x for x in s.all("location") if is_mirror(x) and x.args[1] == n.get("mirror")[0]).put("proxy_pass", to) and None
    n.remove("mirror", lambda x: x.args[:1] and x.args[0].startswith(MIRROR))
    if d.get("mirror"):
        need(d["mirror"] in have, "choose a group that gets copies")
        n.add("mirror", f"{MIRROR}{number}", **at)
        x = s.add("location", "=", f"{MIRROR}{number}", block=[], after=["location"])
        x.add("internal")
        if s.get("modsecurity"):
            x.add("modsecurity", "off")
        x.add("proxy_connect_timeout", "3s")
        x.add("proxy_read_timeout", "15s")
        x.add("proxy_pass", to)


# ------------------------------------------------------------------- memory of answers

def cache_read(files: dict) -> dict:
    t = files.get(CACHE) or ""
    g = lambda k, v: (re.search(k + r"=(\w+)", t) or [0, v])[1]
    return {"size": g("max_size", "2g"), "keep": g("inactive", "7d"), "used": bool(t)}


def cache_text(size="2g", keep="7d") -> str:
    need(re.fullmatch(r"\d{1,5}[mg]", str(size)), "the size is a number with k, m or g, for example 100m")
    keep = _time(keep)
    need(keep, "enter how long to remember")
    return f"""# MEMORY OF ANSWERS for sites that use it - written by SSLProxyAdmin
proxy_cache_path {STORE} levels=1:2 keys_zone=spa:20m max_size={size} inactive={keep} use_temp_path=off;
# answers for one person are never remembered
map "$http_authorization$http_cookie" $cache_own {{
    default 1;
    ""      0;
}}
map "$cache_own$uri" $cache_page {{
    default 1;
    "~*{FILES}" 0;
    "~*^0/.*{MEDIA}" 0;
}}
"""


# ------------------------------------------------------------------- the whole site

def _proxy_include(s: Node) -> Node | None:
    return next((n for n in s.all("include") if n.args and re.fullmatch(r"snippets/proxy(-[\w.-]+)?\.conf", n.args[0])), None)


def _mine(files: dict, s: Node) -> dict:
    i = _proxy_include(s)
    m = re.match(r"#@ (\{.*\})\n", files.get("/etc/nginx/" + i.args[0]) or "") if i else None
    try:
        return json.loads(m[1]) if m else {}
    except ValueError:
        return {}


def proxy_text(files: dict, d: dict) -> str:
    """snippets/proxy.conf with what one site wants differently."""
    root = parse(files[PROXY])

    def head(name, v):
        for n in [n for n in root.all("proxy_set_header") if n.args[0].lower() == name.lower()]:
            root.drop(n)
        root.add("proxy_set_header", name, v)
    if d.get("host"):
        head("Host", d["host"])
        root.put("proxy_ssl_name", d["host"])
    if d.get("real") == "append":
        head("X-Forwarded-For", "$proxy_add_x_forwarded_for")
    elif d.get("real") == "hide":
        for k in ("X-Real-IP", "X-Forwarded-For"):
            head(k, "")
    for k, v in d.get("out") or []:
        head(k, v)
    return "#@ " + json.dumps(d, ensure_ascii=True, sort_keys=True) + "\n# Made by SSLProxyAdmin from proxy.conf and the settings of the site, changes made here are lost\n" + dump(root)


def follow(files: dict) -> dict:
    """Own copies follow changes of the common proxy.conf."""
    out = {}
    for p, t in files.items():
        if re.fullmatch(re.escape(SNIP) + r"/proxy-[\w.-]+\.conf", p) and t.startswith("#@ {") and PROXY in files:
            try:
                new = proxy_text(files, json.loads(t[3:t.index("\n")]))
            except ValueError:
                continue
            if new != t:
                out[p] = new
    return out


def site_read(files: dict, s: Node) -> dict:
    one = lambda k: (s.get(k) or [""])[0]
    mine = _mine(files, s)
    add = [[x.args[0], x.args[1]] for x in s.all("add_header") if len(x.args) > 1 and x.args[0].lower() not in FIXED]
    names = {k.lower() for k, _ in add}
    return {"http2": s.get("http2") != ["off"], "http3": any("quic" in x.args for x in s.all("listen")), "gzip": int(one("gzip_comp_level") or 1) if s.get("gzip") == ["on"] else 0, "gzip_min": one("gzip_min_length"),
            "idle": one("keepalive_timeout"), "slow_in": one("client_body_timeout"), "slow_out": one("send_timeout"), "host": mine.get("host", ""), "real": mine.get("real", ""), "out": mine.get("out", []),
            "own": not _proxy_include(s), "gzip_all": bool(re.search(r"^\s*gzip\s+on;", files.get("/etc/nginx/nginx.conf") or "", re.M)), "add": add, "hide": [x.args[0] for x in s.all("proxy_hide_header") if x.args[0].lower() not in FIXED | names]}


def _pairs(l, what) -> list:
    out = []
    for k, v in l or []:
        k, v = str(k).strip(), str(v).strip()
        if not k and not v:
            continue
        need(HEAD.fullmatch(k), f"{k or what} is not a name of a header")
        need(len(v) <= 1000 and not re.search(r"[\"'\\\x00-\x1f]", v), "a value of a header has no quotes or backslashes")
        need(all(a in VARS for a in re.findall(r"\$\{?(\w*)", v)), "only these variables may be in a header: " + ", ".join("$" + a for a in VARS))
        need(k.lower() not in {x[0].lower() for x in out}, f"the header {k} is there twice")
        out.append([k, v])
    return out


def site_write(files: dict, slug: str, s: Node, d: dict) -> dict:
    """Changes the server block and returns other files that belong to it."""
    was, out = site_read(files, s), {}
    v = {**was, **{k: d[k] for k in was if k in d}}
    if bool(v["http2"]) != was["http2"]:
        s.put("http2", "on" if v["http2"] else "off", after=["listen"])
    if bool(v["http3"]) != was["http3"]:
        if v["http3"]:
            for x in [x for x in s.all("listen") if "ssl" in x.args]:
                s.add("listen", x.args[0], "quic", after=["listen"])
            s.add("add_header", "Alt-Svc", 'h3=":443"; ma=86400', "always", after=["add_header", "include"])
        else:
            s.remove("listen", lambda x: "quic" in x.args)
            s.remove("add_header", lambda x: x.args[0].lower() == "alt-svc")
    lv = int(v["gzip"] or 0)
    need(0 <= lv <= 9, "the level of compression is from 1 to 9")
    if (lv, v["gzip_min"]) != (was["gzip"], was["gzip_min"]):
        for k in ("gzip", "gzip_comp_level", "gzip_min_length", "gzip_proxied", "gzip_vary", "gzip_types"):
            s.remove(k)
        if lv:
            for a in (("gzip", "on"), ("gzip_comp_level", lv), ("gzip_min_length", _size(v["gzip_min"]) or "1k"), ("gzip_proxied", "any"), ("gzip_vary", "on"), ("gzip_types", *TYPES)):
                s.add(*a, before=["location"])
    for k, name in (("idle", "keepalive_timeout"), ("slow_in", "client_body_timeout"), ("slow_out", "send_timeout")):
        if v[k] != was[k]:
            s.put(name, _time(v[k]), before=["location"]) if v[k] else s.remove(name)
    add, hide = _pairs(v["add"], "An empty name"), [str(x).strip() for x in v["hide"] or [] if str(x).strip()]
    need(all(HEAD.fullmatch(x) for x in hide), "enter names of headers to hide")
    for k in [*(k for k, _ in add), *hide]:
        need(k.lower() not in FIXED, f"the header {k} is set on the page Security of this site")
    if add != was["add"] or hide != was["hide"]:
        s.remove("add_header", lambda x: x.args[0].lower() not in FIXED)
        s.remove("proxy_hide_header", lambda x: x.args[0].lower() not in FIXED)
        for k, x in add:
            s.add("add_header", k, x, "always", after=["add_header", "include"])
        for k in dict.fromkeys([*(k for k, _ in add), *hide]):
            s.add("proxy_hide_header", k, after=["proxy_hide_header", "add_header", "include"])
    mine = {"host": str(v["host"] or "").strip().lower(), "real": v["real"] or "", "out": _pairs(v["out"], "An empty name")}
    need(not mine["host"] or re.fullmatch(r"[a-z0-9_.-]{1,253}(:\d{1,5})?", mine["host"]), f"{mine['host']} is not a host name")
    need(mine["real"] in ("", "append", "hide"), "unknown way of passing the address of a visitor")
    need(not {k.lower() for k, _ in mine["out"]} & {"host", "connection", "upgrade", "content-length", "transfer-encoding"}, "this header is set by the proxy itself")
    mine, path = {k: x for k, x in mine.items() if x}, f"{SNIP}/proxy-{slug}.conf"
    if mine != _mine(files, s):
        i = _proxy_include(s)
        need(i and PROXY in files, "this site has its own headers for the server in its file, change them there")
        i.set(path[len("/etc/nginx/"):] if mine else "snippets/proxy.conf")
        out[path] = proxy_text(files, mine) if mine else None
    return out


def tidy(s: Node) -> None:
    """Helpers of paths that are not there any more."""
    use = {n.get("mirror", [""])[0] for n in s.all("location")}
    for x in [x for x in s.all("location") if is_mirror(x) and x.args[1] not in use]:
        s.drop(x)
    cached(s)


def cached(s: Node) -> None:
    """Visitors and the log of a browser see whether an answer came from memory."""
    on, have = any(n.get("proxy_cache") == ["spa"] for n in s.all("location")), [x for x in s.all("add_header") if x.args[0].lower() == "x-cache"]
    if on and not have:
        s.add("add_header", "X-Cache", "$upstream_cache_status", "always", after=["add_header", "include"])
    elif not on:
        for x in have:
            s.drop(x)


def quic(files: dict, default: str) -> dict:
    """Packets of HTTP/3 find their worker only when the port is opened once with reuseport; the server for unknown names does it."""
    on = any("quic" in t and re.search(r"^\s*listen\s[^;]*\bquic\b", t, re.M) for p, t in files.items() if t and p.startswith(CONF + "/") and p.endswith(".conf") and p != default)
    root = parse(files.get(default) or "")
    for s in root.all("server"):
        ssl = [x for x in s.all("listen") if "ssl" in x.args and "default_server" in x.args]
        have = [x for x in s.all("listen") if "quic" in x.args]
        if ssl and ([x.args[0] for x in have] != [x.args[0] for x in ssl] if on else have):
            for x in have:
                s.drop(x)
            for x in ssl if on else []:
                wide = re.fullmatch(r"(?:\*:|\[::\]:)?\d+", x.args[0])   # packets for one address come through the socket for all
                s.add("listen", x.args[0], "quic", *(["reuseport"] if wide else []), "default_server", after=["listen"])
            return {default: dump(root)}
        if ssl:
            return {}
    need(not on, "the server for unknown names was not found in " + default)
    return {}
