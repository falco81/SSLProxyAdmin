"""Sites, GeoIP, limits, blocked addresses and WAF settings, read from the files and written back to them.

Everything works on a dictionary {path: text}. Functions that change something return {path: new text or None for a deleted file}.
The files stay the only source of truth, so they can be edited by hand at any time."""
from __future__ import annotations

import ipaddress
import json
import contextlib
import re
import time
from urllib.parse import urlsplit

from . import clientcert, delivery, login, revoked
from .ngx import ModelError, Node, NgxError, dump, need, parse, quote

ETC = "/etc/nginx"
CONF, WAF, SNIP = ETC + "/conf.d", ETC + "/waf", ETC + "/snippets"
GEO, TLS, LIMITS, BLOCK = CONF + "/00-geo.conf", CONF + "/01-tls.conf", CONF + "/02-limits.conf", CONF + "/03-blocklist.conf"
DEFAULT, ADMIN = CONF + "/10-default.conf", CONF + "/15-admin.conf"
COMMON, CUSTOM = SNIP + "/site-common.conf", WAF + "/custom.conf"
NAME = re.compile(r"(?=.{1,253}$)(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}")
SIZE = re.compile(r"\d{1,6}[kKmMgG]?")
TIME = re.compile(r"\d{1,7}(ms|s|m|h|d)?")


def network(s: str) -> str:
    try:
        n = ipaddress.ip_network(str(s).strip(), strict=False)
    except ValueError:
        raise ModelError(f"{s} is not an address or a network") from None
    return str(n)


def note(s) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(s or "")).strip()[:200]


def _find(root: Node, *path) -> Node | None:
    """_find(root, ("map", "$a", "$b")) finds a block by its name and arguments."""
    for n in root.block:
        if (n.name, *n.args) == path:
            return n
    return None


# -------------------------------------------------------------------- GeoIP

GEO_HEAD = """# GEOIP - written by SSLProxyAdmin, edit it there or keep this layout
"""


def geo_read(files: dict) -> dict:
    text = files.get(GEO, "")
    g = {"db": "/usr/share/GeoIP/GeoLite2-Country.mmdb", "trusted": [], "admin": [], "mode": "allow", "countries": [], "sites": {}}
    if not text:
        return g
    root = parse(text)
    for n in root.block:
        if n.name == "geoip2":
            g["db"] = n.args[0]
    for key, var in (("trusted", "$trusted_net"), ("admin", "$admin_net")):
        m = re.search(r"^geo\s+" + re.escape(var) + r"\s*\{(.*?)^\}", text, re.S | re.M)
        for line in (m.group(1).splitlines() if m else []):
            r = re.match(r"\s*(\S+)\s+1;\s*(?:#\s*(.*))?$", line)
            if r and r.group(1) != "default":
                g[key].append({"net": r.group(1), "note": (r.group(2) or "").strip()})

    def rule(var):
        m = _find(root, "map", "$geoip2_cc", var)
        if not m:
            return None
        d = {n.name: (n.args or [""])[0] for n in m.block}
        allow = d.pop("default", "0") == "0"
        return {"mode": "allow" if allow else "block", "countries": sorted(c for c, v in d.items() if v == ("1" if allow else "0"))}
    g.update(rule("$geo_cc_ok") or {})
    m = _find(root, "map", "$host", "$geo_site")
    for n in (m.block if m else []):
        v = (n.args or [""])[0]
        if n.name == "default":
            continue
        if v == "off":
            g["sites"][n.name] = {"mode": "off", "countries": []}
        elif v.startswith("p"):
            r = rule("$geo_" + v)
            if r:
                g["sites"][n.name] = r
    return g


def geo_write(g: dict) -> str:
    def nets(l, default=()):
        seen, out = set(), []
        for x in [*({"net": d, "note": ""} for d in default), *l]:
            n = network(x["net"] if isinstance(x, dict) else x)
            if n not in seen:
                seen.add(n)
                c = note(x.get("note")) if isinstance(x, dict) else ""
                out.append(f"    {n:<28} 1;" + (f"  # {c}" if c else ""))
        return "\n".join(out)

    def rule(var, r):
        need(r["mode"] in ("allow", "block"), "unknown mode of countries")
        c = sorted({str(x).upper() for x in r["countries"]})
        need(all(re.fullmatch(r"[A-Z]{2}", x) for x in c), "a country has two letters")
        a = r["mode"] == "allow"
        return f"map $geoip2_cc {var} {{\n    default  {0 if a else 1};\n" + "".join(f"    {x}       {1 if a else 0};\n" for x in c) + "}\n"
    need(re.fullmatch(r"/[\w./-]+\.mmdb", g["db"]), "wrong path of the GeoIP database")
    local = ["127.0.0.0/8", "::1/128"]
    rules, lines = "", []
    groups: dict = {}
    for host, r in sorted(g["sites"].items()):
        need(NAME.fullmatch(host), f"{host} is not a host name")
        if r["mode"] == "off":
            lines.append(f"    {host:<32} off;")
            continue
        key = (r["mode"], tuple(sorted(set(r["countries"]))))
        if key not in groups:
            groups[key] = f"p{len(groups) + 1}"
            rules += rule("$geo_" + groups[key], r)
        lines.append(f"    {host:<32} {groups[key]};")
    return (GEO_HEAD + f"""
geoip2 {g["db"]} {{
    auto_reload 60m;
    $geoip2_cc default=-- source=$remote_addr country iso_code;
}}

# Own networks: always pass, no limits
geo $trusted_net {{
    default                      0;
{nets(g["trusted"], local)}
}}

# Networks that may open the administration
geo $admin_net {{
    default                      0;
{nets(g["admin"], local)}
}}

# Countries for all sites
{rule("$geo_cc_ok", g)}
# Sites with their own rule
map $host $geo_site {{
    hostnames;
    default  std;
""" + "".join(l + "\n" for l in lines) + "}\n" + rules + """map $geo_site $geo_ok {
    default  $geo_cc_ok;
    off      1;
""" + "".join(f"    {v:<7}  $geo_{v};\n" for v in groups.values()) + """}

# 1 = refuse
map "$pass_net$geo_ok" $geo_block {
    default  0;
    "00"     1;
}
""")


# -------------------------------------------------------- blocked addresses

def block_read(files: dict) -> list[dict]:
    return _addresses(files, "blocked_ip")


def allow_read(files: dict) -> list[dict]:
    """Addresses that are never blocked."""
    return _addresses(files, "allowed_ip")


def _addresses(files: dict, var: str) -> list[dict]:
    out = []
    sec = re.search(r"^geo\s+\$" + var + r"\s*\{(.*?)^\}", files.get(BLOCK, ""), re.S | re.M)
    for line in (sec.group(1) if sec else "").splitlines():
        m = re.match(r"\s*(\S+)\s+1;\s*(?:#@\s*(\{.*\}))?", line)
        if m and m.group(1) != "default":
            try:
                d = json.loads(m.group(2) or "{}")
            except ValueError:
                d = {}
            out.append({"net": m.group(1), "note": str(d.get("note", "")), "until": int(d.get("until") or 0), "by": str(d.get("by", "")), "at": int(d.get("at") or 0), **({"waf": bool(d.get("waf"))} if var == "allowed_ip" else {})})
    return out


ALLOWED = WAF + "/allowed.conf"
PASS = """
# own networks and allowed addresses: every country, no limits, no blocking
map "$trusted_net$allowed_ip" $pass_net {
    default  1;
    "00"     0;
}
"""


def waf_net(n: str) -> str:
    """A network for @ipMatch. ModSecurity refuses a single IPv6 address written with /128."""
    return n.removesuffix("/128")


def allow_write(files: dict, items: list[dict]) -> dict:
    """Allowed addresses; those with waf=True are not checked by the WAF either."""
    free = [network(x["net"]) for x in items if x.get("waf")]
    ch = {BLOCK: block_write([b for b in block_read(files) if not any(inside(b["net"], x["net"]) for x in items)], items),
          ALLOWED: "# ALLOWED ADDRESSES - written by SSLProxyAdmin. The WAF does not check them.\n" + "".join(f'SecRule REMOTE_ADDR "@ipMatch {waf_net(n)}" "id:{19000 + i},phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"\n' for i, n in enumerate(dict.fromkeys(free)))}
    need(len(free) < 900, "too many addresses")
    b = files.get(WAF + "/base.conf", "")
    if free and ALLOWED not in b:
        ch[WAF + "/base.conf"] = b.rstrip("\n") + f"\n# Allowed addresses\nInclude {ALLOWED}\n"
    return ch


def inside(net: str, big: str) -> bool:
    a, b = ipaddress.ip_network(network(net)), ipaddress.ip_network(network(big))
    return a.version == b.version and a.subnet_of(b)


def passing(files: dict) -> dict:
    """Older files know only own networks; here they learn about allowed addresses."""
    ch = {}
    if "$pass_net" not in files.get(BLOCK, ""):
        ch[BLOCK] = block_write(block_read(files), allow_read(files))
    for p, a, b in ((GEO, 'map "$trusted_net$', 'map "$pass_net$'), (LIMITS, "map $trusted_net $limit_key", "map $pass_net $limit_key"), (CONF + "/04-shield.conf", 'map "$trusted_net|', 'map "$pass_net|'), (CONF + "/04-shield.conf", "(bot|crawl|spider", "(bot|crawl|crawler|spider")):
        if a in files.get(p, ""):
            ch[p] = ch.get(p, files[p]).replace(a, b)
    return ch


def block_write(items: list[dict], allowed: list[dict]) -> str:
    return "# BLOCKED ADDRESSES - written by SSLProxyAdmin. They are refused by all sites.\ngeo $blocked_ip {\n    default 0;\n" + _lines(items) + "}\n\n# ALLOWED ADDRESSES, they are never blocked\ngeo $allowed_ip {\n    default 0;\n" + _lines(allowed) + "}\n" + PASS


def _lines(items: list[dict]) -> str:
    out, seen = "", set()
    for x in items:
        n = network(x["net"])
        need(ipaddress.ip_network(n).prefixlen > 3, f"{n} is too large")
        if n in seen:
            continue
        seen.add(n)
        out += f"    {n:<28} 1;  #@ " + json.dumps({"note": note(x.get("note")), "until": int(x.get("until") or 0), "by": note(x.get("by")), "at": int(x.get("at") or time.time()), **({"waf": True} if x.get("waf") else {})}, ensure_ascii=False) + "\n"
    return out


# ------------------------------------------------------------- limits, TLS

def _num(s, lo, hi, what):
    try:
        v = int(s)
    except (TypeError, ValueError):
        raise ModelError(f"{what} must be a number") from None
    need(lo <= v <= hi, f"{what} must be between {lo} and {hi}")
    return v


def limits_read(files: dict) -> dict:
    o = {"web_rate": 0, "web_burst": 0, "login_rate": 0, "conn": 0}
    root = parse(files.get(LIMITS, ""))
    for n in root.block:
        if n.name == "limit_req_zone":
            a = " ".join(n.args)
            m = re.search(r"zone=req_(web|login):\S+\s+rate=(\d+)r/s", a)
            if m:
                o[m.group(1) + "_rate"] = int(m.group(2))
    c = parse(files.get(COMMON, ""))
    for n in c.block:
        if n.name == "limit_req" and "zone=req_web" in n.args:
            o["web_burst"] = next((int(a[6:]) for a in n.args if a.startswith("burst=")), 0)
        if n.name == "limit_conn" and len(n.args) == 2:
            o["conn"] = int(n.args[1])
    return o


def limits_write(files: dict, d: dict) -> dict:
    root, c = parse(files[LIMITS]), parse(files[COMMON])
    for n in root.block:
        if n.name == "limit_req_zone":
            for k in ("web", "login"):
                if any(a.startswith(f"zone=req_{k}:") for a in n.args):
                    r = _num(d[k + "_rate"], 1, 10000, "the number of requests")
                    n.set(*[f"rate={r}r/s" if a.startswith("rate=") else a for a in n.args])
    for n in c.block:
        if n.name == "limit_req" and "zone=req_web" in n.args:
            b = _num(d["web_burst"], 1, 100000, "the burst")
            n.set(*[f"burst={b}" if a.startswith("burst=") else a for a in n.args])
        if n.name == "limit_conn":
            n.set(n.args[0], _num(d["conn"], 1, 100000, "the number of connections"))
    return {LIMITS: dump(root), COMMON: dump(c)}


CIPHERS = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
HSTS = "Strict-Transport-Security"


def tls_read(files: dict) -> dict:
    r, c = parse(files.get(TLS, "")), parse(files.get(COMMON, ""))
    hs = next((n.args[1] for n in c.block if n.name == "add_header" and n.args[:1] == [HSTS]), "")
    m = re.search(r"max-age=(\d+)", hs)
    return {"cert": (r.get("ssl_certificate") or [""])[0], "key": (r.get("ssl_certificate_key") or [""])[0], "protocols": r.get("ssl_protocols") or [],
            "ciphers": (r.get("ssl_ciphers") or [""])[0], "modern": (r.get("ssl_protocols") or []) == ["TLSv1.3"], "hsts": bool(m), "hsts_days": int(m.group(1)) // 86400 if m else 365}


def tls_write(files: dict, d: dict) -> dict:
    r, c = parse(files[TLS]), parse(files[COMMON])
    r.put("ssl_protocols", *(["TLSv1.3"] if d.get("modern") else ["TLSv1.2", "TLSv1.3"]))
    if d.get("ciphers"):
        need(re.fullmatch(r"[A-Za-z0-9:+!@_-]{5,2000}", d["ciphers"]), "wrong list of ciphers")
        r.put("ssl_ciphers", d["ciphers"])
    hs = [n for n in c.block if n.name == "add_header" and n.args[:1] == [HSTS]]
    if d.get("hsts"):
        days = _num(d.get("hsts_days", 365), 1, 730, "the number of days")
        if hs:
            hs[0].set(HSTS, f"max-age={days * 86400}", "always")
        else:
            c.add("add_header", HSTS, f"max-age={days * 86400}", "always", after=["add_header"])
    else:
        for n in hs:
            c.drop(n)
    return {TLS: dump(r), COMMON: dump(c)}


# -------------------------------------------------------------------- sites

def slug_of(path: str) -> str:
    return re.sub(r"^\d+-|\.conf(\.off)?$", "", path.rsplit("/", 1)[1])


def _listens(s: Node) -> list[str]:
    return [" ".join(n.args) for n in s.all("listen")]


def ssl_name(n: Node) -> str:
    """The fixed name that the certificate of a backend is checked for."""
    return next((a for a in n.get("proxy_ssl_name") or [] if "$" not in a), "")


HIDE = ("sub_filter", "sub_filter_once", "sub_filter_types", "proxy_redirect", "proxy_cookie_path")


def _hides(n: Node) -> bool:
    """The path of the backend is replaced in its answers, so visitors do not see it."""
    p = urlsplit((n.get("proxy_pass") or [""])[0]).path
    return len(p) > 1 and any(x.args and x.args[0] == f'"{p}' for x in n.all("sub_filter"))


def _unhide(n: Node) -> None:
    for k in HIDE:
        n.remove(k)
    for x in n.all("if"):
        if x.args[:2] == ["($request_uri", "~"] and [y.name for y in x.block] == ["return"]:
            n.drop(x)


def _old_paths(n: Node, p: str, path: str) -> None:
    """Old addresses with the hidden path lead to the new ones. The "?" makes it another address than the one for which
    a browser may remember a permanent redirect back, so they cannot go round."""
    if p.startswith(path):
        r = n.add("if", "($request_uri", "~", "^" + re.escape(p) + r"(?![/\\])([^?]*)(?:[?](.*))?$", ")", block=[], before=["proxy_pass"])
        r.add("return", "302", path + "$1?$2")


def _hide(server: Node, n: Node, path: str) -> None:
    """A page of an application in /mail/ has links that start with /mail/; they are changed to the path of the site."""
    p = urlsplit(n.get("proxy_pass")[0]).path
    need(p.endswith("/") and path.endswith("/") and p != path, "to hide a path, the address of the backend and the path of the site must end with / and differ")
    _old_paths(n, p, path)
    n.add("proxy_redirect", "default")
    n.add("proxy_redirect", p, path)
    n.add("proxy_cookie_path", p, path)
    n.add("sub_filter_once", "off")
    n.add("sub_filter_types", "application/json")
    for q, a, b in (('"', p, path), ("'", p, path), ('"', p.replace("/", "\\/"), path.replace("/", "\\/"))):
        n.add("sub_filter", q + a, q + b)
    if not any(x.args and x.args[0].lower() == "accept-encoding" for x in server.all("proxy_set_header")):
        server.add("proxy_set_header", "Accept-Encoding", "", before=["location"])   # nginx cannot read a compressed page


OUT_TLS = {"cert": "proxy_ssl_certificate", "key": "proxy_ssl_certificate_key", "protocols": "proxy_ssl_protocols", "ciphers": "proxy_ssl_ciphers"}
OUT_PROTOCOLS = ("", "TLSv1.3", "TLSv1.2")


def out_tls(n: Node) -> dict:
    """The certificate that the proxy shows to a server, and what encryption it offers there. Empty values are the common ones."""
    return {k: " ".join(n.get(d) or []) for k, d in OUT_TLS.items()}


def out_tls_write(n: Node, d: dict, before: str = "proxy_pass") -> None:
    """What was written by hand stays when it is not changed."""
    was = out_tls(n)
    v = {k: str(d.get(k) if d.get(k) is not None else was[k]).strip() for k in was}
    if (v["cert"], v["key"]) != (was["cert"], was["key"]):
        need(bool(v["cert"]) == bool(v["key"]) and (not v["cert"] or CERT_FILE.fullmatch(v["cert"]) and CERT_FILE.fullmatch(v["key"])), "choose a certificate from the list")
    need(v["protocols"] == was["protocols"] or v["protocols"] in OUT_PROTOCOLS, "unknown versions of TLS")
    need(not v["ciphers"] or v["ciphers"] == was["ciphers"] or re.fullmatch(r"[A-Za-z0-9:+!@_-]{5,2000}", v["ciphers"]), "wrong list of ciphers")
    for k, name in OUT_TLS.items():
        if v[k] != was[k]:
            if v[k]:
                n.put(name, *v[k].split(), before=[before])
            else:
                n.remove(name)


def _loc(n: Node, i: int) -> dict:
    a = n.args
    mod, path = (a[0], a[1]) if len(a) > 1 else ("", a[0] if a else "/")
    o = {"i": i, "mod": mod, "path": path, "kind": "other", "target": "", "code": "", "waf_off": n.get("modsecurity") == ["off"],
         "login": any("zone=req_login" in x.args for x in n.all("limit_req")), "nobuffer": n.get("proxy_buffering") == ["off"],
         "ssl_name": ssl_name(n), "hide": _hides(n), "out": out_tls(n)}
    if n.get("proxy_pass"):
        from . import monitor                                    # it needs this module first
        o.update(kind="proxy", target=n.get("proxy_pass")[0], monitor=monitor.read(n))
    elif n.get("return"):
        r = n.get("return")
        if r[0] in ("301", "302", "307", "308") and len(r) > 1:
            o.update(kind="redirect", code=r[0], target=r[1])
        else:
            o.update(kind="return", code=r[0], target=" ".join(r[1:]))
    return o


def _path(files: dict, slug: str, s: Node, n: Node, i: int) -> dict:
    o = _loc(n, i)
    if o["kind"] == "proxy":
        o.update(target=delivery.base(files, slug, o["target"]), more=delivery.loc_read(files, slug, s, n))
    return o


PLAIN = re.compile(r"\n[ \t]*#@ http off[ \t]*(?=\n)")           # a site without the way from http to https


def _http(s: Node) -> bool:
    return not any(PLAIN.search(n.pre) for n in s.all("server_name"))


def _http_write(s: Node, on: bool) -> None:
    for n in s.all("server_name"):
        n.pre = PLAIN.sub("", n.pre)
    if not on:
        n = s.all("server_name")[0]
        i = n.pre.rfind("\n")
        n.pre = n.pre[:i] + "\n" + s.indent() + "#@ http off" + (n.pre[i:] if i >= 0 else "\n" + s.indent())


def sites(files: dict) -> list[dict]:
    from . import vip
    g, out, va = geo_read(files), [], vip.read(files)
    for path in sorted(files):
        if not re.fullmatch(re.escape(CONF) + r"/[\w.-]+\.conf(\.off)?", path):
            continue
        try:
            root = parse(files[path])
        except NgxError:
            continue
        for i, s in enumerate(n for n in root.block if n.name == "server"):
            names = s.get("server_name") or []
            ls = _listens(s)
            if not any("ssl" in l.split() for l in ls) or names in ([], ["_"]):
                continue
            inc = [n.args[0] for n in s.all("include")]
            rules = (s.get("modsecurity_rules_file") or [""])[0]
            slug = slug_of(path)
            w = waf_site(files, slug) if rules else {"mode": "off", "pl": 0, "exceptions": []}
            if s.get("modsecurity", ["off"]) != ["on"]:
                w["mode"] = "off"
            out.append({"id": slug, "file": path, "index": i, "names": names, "enabled": not path.endswith(".off"), "admin": path == ADMIN, "http": _http(s),
                        "locations": [_path(files, slug, s, n, k) for k, n in enumerate(s.all("location")) if not delivery.is_mirror(n)], "deliver": delivery.site_read(files, s), "mtls": bool(_asks(s)), "signin": login.of_site(files, s, slug), **_cert(files, s), "tls": site_tls(files, s), "common": "snippets/site-common.conf" in inc,
                        "waf": w["mode"], "pl": w["pl"], "exceptions": len(w["exceptions"]), "geo": g["sites"].get(names[0], {"mode": "inherit", "countries": []}),
                        "body": (s.get("client_max_body_size") or ["16m"])[0], "buffering": s.get("proxy_buffering") != ["off"],
                        "timeout": (s.get("proxy_read_timeout") or ["120s"])[0], "verify": s.get("proxy_ssl_verify") == ["on"], "ca": (s.get("proxy_ssl_trusted_certificate") or [CA_BUNDLE])[0], "ssl_name": ssl_name(s), "log": (s.get("access_log") or [""])[0],
                        "vips": vip.of_site(s, va) or [vip.MAIN], "source": va["src"].get(slug, ""), "leaves": sorted({(n.get("proxy_bind") or [""])[0] for n in s.all("location") if n.get("proxy_pass")})})
    return out


def site_tls(files: dict, s: Node) -> dict:
    """What a site has of its own; empty values are the same as for all sites."""
    one = lambda k: (s.get(k) or [""])[0]
    m = next((MTLS.fullmatch(n.args[0]) for n in _asks(s)), None)
    return {"cert": one("ssl_certificate"), "key": one("ssl_certificate_key"), "protocols": " ".join(s.get("ssl_protocols") or []), "ciphers": one("ssl_ciphers"), "dh": one("ssl_dhparam"),
            "ca": ca_of(files.get("/etc/nginx/" + m[0], "")) if m and m[2] or m and m[3] and "#@ ca own" in files.get("/etc/nginx/" + m[0], "") else ""}


PROTOCOLS = ("", "TLSv1.3", "TLSv1.2 TLSv1.3")
DHE = "DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256"


def site_tls_write(files: dict, s: Node, d: dict) -> None:
    """Certificate, versions, ciphers and Diffie-Hellman of one site. What was written by hand stays when it is not changed."""
    was = site_tls(files, s)
    v = {k: str(d.get(k) if d.get(k) is not None else was[k]).strip() for k in was}
    if (v["cert"], v["key"]) != (was["cert"], was["key"]):
        need(bool(v["cert"]) == bool(v["key"]) and (not v["cert"] or CERT_FILE.fullmatch(v["cert"]) and CERT_FILE.fullmatch(v["key"])), "choose a certificate from the list")
        for k in ("cert", "key"):
            _toggle(s, "ssl_certificate" + ("_key" if k == "key" else ""), v[k], v[k], after=["ssl_certificate", "server_name"])
    if v["protocols"] != was["protocols"]:
        need(v["protocols"] in PROTOCOLS, "unknown versions of TLS")
        s.put("ssl_protocols", *v["protocols"].split(), after=["ssl_certificate_key", "server_name"]) if v["protocols"] else s.remove("ssl_protocols")
    if v["dh"] != was["dh"]:
        need(not v["dh"] or re.fullmatch(r"/etc/nginx/dh/[a-z0-9][a-z0-9-]{0,40}\.pem", v["dh"]), "wrong name of parameters")
        _toggle(s, "ssl_dhparam", v["dh"], v["dh"], after=["ssl_protocols", "ssl_certificate_key", "server_name"])
    c = v["ciphers"]
    need(not c or c == was["ciphers"] or re.fullmatch(r"[A-Za-z0-9:+!@_-]{5,2000}", c), "wrong list of ciphers")
    if v["dh"] != was["dh"] or c != was["ciphers"]:              # parameters are used only with ciphers of the DHE family
        if v["dh"] and "DHE-RSA" not in re.sub(r"ECDHE-\w+", "", c):
            c = ":".join(dict.fromkeys([*(c or tls_read(files)["ciphers"] or CIPHERS).split(":"), *DHE.split(":")]))
        elif not v["dh"] and was["dh"] and c == was["ciphers"]:
            c = ":".join(x for x in c.split(":") if x not in DHE.split(":"))
            c = "" if c == tls_read(files)["ciphers"] else c
        _toggle(s, "ssl_ciphers", c, c, after=["ssl_protocols", "ssl_certificate_key", "server_name"])


def tls_default(files: dict, cert: str, key: str) -> dict:
    """Another certificate for all sites that do not have their own."""
    need(CERT_FILE.fullmatch(cert) and CERT_FILE.fullmatch(key), "choose a certificate from the list")
    r = parse(files[TLS])
    r.put("ssl_certificate", cert)
    r.put("ssl_certificate_key", key, after=["ssl_certificate"])
    return {TLS: dump(r)}


def ca_default(files: dict, ca: str) -> dict:
    """Another authority for all sites that do not have their own."""
    need(CA_FILE.fullmatch(ca), "choose an authority from the list")
    p = SNIP + "/mtls.conf"
    need(len(CA_LINE.findall(files.get(p, ""))) == 1, "snippets/mtls.conf was changed by hand in a way this application does not know")
    out = {p: CA_LINE.sub(lambda m: f"{m[1]}{ca};", files[p])}
    out.update(again({**files, **out}))
    return {k: t for k, t in out.items() if files.get(k) != t}


# a client certificate for everything except links that were shared with the public
LINKS = "snippets/mtls-links.conf"
OPEN = r"""# ownCloud Infinite Scale: what a shared link opens, nothing else. Signing in, files of users and all other interfaces need the certificate.
if ($uri ~ "^/(?:s|files/link/public|files/upload)/[A-Za-z0-9]+(?:/|$)") { set $without_cert 1; }
# editors and viewers, built in or added as plugins: /name-of-the-application/public/link/file; names of services are left out
if ($uri ~ "^/(?!(?:authelia|auth|oidc|idp|konnect|signin|graph|ocs|dav|api|app|data|archiver|settings|webfinger|ocm|sciencemesh|collaboration)/)(?:[a-z0-9][a-z0-9_-]*/){1,3}public/[A-Za-z0-9]+(?:/|$)") { set $without_cert 1; }
if ($uri ~ "^/(?:js|css|assets|fonts|icons|images|img|themes|branding)/.") { set $without_cert 1; }
if ($uri ~ "^/[A-Za-z0-9_.-]+\.(?:m?js|css|svg|png|ico|woff2?|wasm|webmanifest)$") { set $without_cert 1; }
if ($uri ~ "^/(?:\.spa-guard|config\.json|favicon\.ico|manifest\.json|robots\.txt|app/list|app/open|app/open-with-web|app/new|ocs/v[12]\.php/cloud/capabilities)$") { set $without_cert 1; }
if ($uri ~ "^/ocs/v[12]\.php/apps/files_sharing/api/v1/tokeninfo/(?:un)?protected/[A-Za-z0-9]+$") { set $without_cert 1; }
if ($uri ~ "^/(?:remote\.php/)?dav/public-files/[A-Za-z0-9]+(?:/|$)") { set $without_cert 1; }
if ($uri ~ "^/data/[A-Za-z0-9_.-]+$") { set $without_cert 1; }
if ($request_uri ~ "^/archiver\?(?:.*&)?public-token=[A-Za-z0-9]+(?:&|$)") { set $without_cert 1; }
# the backend gets the address as it was written, so a written way around is refused
if ($request_uri ~* "^[^?]*(?:/\.{1,2}(?:[/?]|$)|//|%2e|%2f|%5c|%00|\\\\)") { set $without_cert ""; }
# accounts need the certificate everywhere; only the password of a link is let through, its user is always "public" (the web client writes "undefined" when it uploads without one)
if ($http_authorization !~ "^(?:(?:undefined)?$|Basic cHVibGljO[g-v])") { set $without_cert ""; }
if ($args ~* "(?:^|&)(?:oc-credential|oc-signature|access_token)=") { set $without_cert ""; }
if ($ssl_client_verify = SUCCESS) { set $without_cert 1; }
if ($uri = /.spa-login/check) { set $without_cert 1; }
if ($without_cert = "") { return 403; }
"""


# snippets that ask for a client certificate: of the common authority, or of another one from the folder client-ca
MTLS = re.compile(r"snippets/mtls(-links)?(?:-ca-([\w.-]+))?\.conf|snippets/mtls-site-([\w.-]+)\.conf")
CA_FILE = re.compile(r"/etc/nginx/client-ca/[A-Za-z0-9][\w.-]*\.(?:pem|crt|cer)")
CERT_FILE = re.compile(r"/etc/nginx/cert/[A-Za-z0-9][\w.-]*\.(?:pem|crt|cer|key)")
CA_LINE = re.compile(r"(?m)^(\s*ssl_client_certificate\s+)([^\s;]+);")


def ca_of(t: str) -> str:
    m = CA_LINE.search(t)
    return m[2] if m else ""


def _rules(s: Node) -> bool:
    """Own rules for client certificates, which say the result in $cert_ok."""
    return any(MTLS.fullmatch(n.args[0])[3] for n in _asks(s))


def _asks(s: Node) -> list[Node]:
    return [n for n in s.all("include") if n.args and MTLS.fullmatch(n.args[0])]


def ca_snippet(files: dict, ca: str) -> str:
    """mtls.conf with another authority."""
    need(CA_FILE.fullmatch(ca), "choose an authority from the list")
    t = files.get(SNIP + "/mtls.conf", "")
    need(len(CA_LINE.findall(t)) == 1, "snippets/mtls.conf was changed by hand in a way this application does not know")
    t = revoked.OURS.sub("", t)
    t = re.sub(r"(?m)^(\s*ssl_verify_depth\s+)1;", r"\g<1>2;", CA_LINE.sub(lambda m: f"{m[1]}{ca};", t))
    return "# Written by SSLProxyAdmin from mtls.conf, with another authority\n" + re.sub(r"\A(?:#[^\n]*\n)+", "", t)


def _cert(files: dict, s: Node) -> dict:
    """Public links of ownCloud and own rules for client certificates."""
    m = next((MTLS.fullmatch(n.args[0]) for n in _asks(s)), None)
    t = files.get("/etc/nginx/" + m[0], "") if m and m[3] else ""
    return {"links": bool(m and (m[1] or "#@ links" in t)), "cert": clientcert.settings(t)}


def _optional(files: dict, ca: str = "") -> str:
    """The same authority as in mtls.conf, which may have been edited by hand, or another one. The decision is left to what follows."""
    t = ca_snippet(files, ca) if ca else files.get(SNIP + "/mtls.conf", "")
    t, n = re.subn(r"(?m)^(\s*ssl_verify_client\s+)on;", r"\1optional;", t)
    t, k = re.subn(r"(?m)^\s*if \(\$ssl_client_verify != SUCCESS\)\s*\{[^}]*\}[^\n]*\n?", "", t)
    need(n == 1 and k == 1, "snippets/mtls.conf was changed by hand in a way this application does not know")
    return t


def links_snippet(files: dict, ca: str = "") -> str:
    return "# Written by SSLProxyAdmin from mtls.conf\n" + _optional(files, ca).rstrip("\n") + '\nset $without_cert "";\n' + OPEN


def cert_files(files: dict, slug: str, c: dict, ca: str, links: bool, log: bool) -> dict:
    """Both files of own rules of a site."""
    need(not links or c["scope"] == "all", "public links of ownCloud need the certificate for the whole site")
    need(re.fullmatch(r"[\w.-]{1,60}", slug), "this name of a site is too long")
    t = re.sub(r"\A(?:#[^\n]*\n)+", "", _optional(files, ca))
    opened = OPEN[:OPEN.index("if ($ssl_client_verify = SUCCESS)")] if links else ""
    s = clientcert.snippet(c, slug, ("#@ ca own\n" if ca else "") + ("#@ links\n" if links else "") + t, opened, log)
    return {clientcert.snippet_path(slug): s, clientcert.outer_path(slug): clientcert.outer(c, slug)}


def again(files: dict) -> dict:
    """An upgrade writes the parts of saved sites that this application makes again, so corrections reach them without saving every site."""
    out = {}
    for p, t in files.items():
        m = MTLS.fullmatch(p[len("/etc/nginx/"):])
        if m and m[3]:
            with contextlib.suppress(ModelError):
                out.update(cert_files(files, m[3], clientcert.settings(t), ca_of(t) if "#@ ca own" in t else "", "#@ links" in t, "\naccess_log " in t))
        elif m and (m[1] or m[2]):
            with contextlib.suppress(ModelError):                # mtls.conf edited by hand stays as it was
                ca = ca_of(t) if m[2] else ""
                out[p] = links_snippet(files, ca) if m[1] else ca_snippet(files, ca)
    for p, t in files.items():                                   # the sign-in before sites
        for s in parse(t).all("server") if p.startswith(CONF + "/") and "snippets/login-" in t else []:
            m = next((m for n in s.all("include") if n.args and (m := login.INC.fullmatch(n.args[0]))), None)
            o = login.settings(files.get(login.path(m[1]), "")) if m else None
            if o and o["on"]:
                with contextlib.suppress(ModelError):
                    out.update({login.path(m[1]): login.snippet(o, m[1], bool(_asks(s)), _rules(s), login.limited(files)), **login.companions({**files, **out})})
    for p, t in files.items():
        if not p.startswith(CONF + "/") or "sub_filter" not in t:
            continue
        root = parse(t)
        for s in root.all("server"):
            for n in s.all("location"):
                if _hides(n) and not n.all("if"):
                    with contextlib.suppress(ModelError):
                        _old_paths(n, urlsplit(n.get("proxy_pass")[0]).path, n.args[-1])
        out[p] = dump(root)
    return {p: t for p, t in out.items() if files.get(p) != t}


def _target(s: str) -> str:
    s = str(s).strip()
    try:
        u = urlsplit(s)
        ok = u.scheme in ("http", "https") and u.hostname and not u.username and (u.port or 1)
    except ValueError:
        ok = False
    need(ok and re.fullmatch(r"[!-~]{8,500}", s) and not re.search(r"[;{}\"'\\]", s), f"{s or 'The backend'} is not an address like https://192.168.1.10:8443")
    return s


def _names(l) -> list[str]:
    l = [str(x).strip().lower().rstrip(".") for x in (l or []) if str(x).strip()]
    need(l, "enter at least one host name")
    for x in l:
        need(NAME.fullmatch(x), f"{x} is not a host name")
    return list(dict.fromkeys(l))


def _apply_loc(server: Node, n: Node | None, d: dict, order: list):
    path, mod = str(d.get("path", "")).strip(), str(d.get("mod", ""))
    need(mod in ("", "=", "^~", "~", "~*"), "unknown type of a path")
    need(path and not re.search(r"[\s;{}\"'\x00-\x1f]", path) if mod in ("", "=", "^~") else path and "\n" not in path and len(path) < 500, f"wrong path {path}")
    need(path.startswith("/") or mod in ("~", "~*"), "a path starts with /")
    if n is None:
        # a ready-made filter goes first: of patterns nginx takes the first one that fits
        n = server.add("location", *([mod] if mod else []), path, block=[], **({"before": ["location"]} if d.get("first") and server.all("location") else {"after": ["location"]}))
    else:
        n.set(*([mod] if mod else []), path)
    kind, hid = d.get("kind"), _hides(n)
    if kind != "other" and hid:
        _unhide(n)
    if kind == "proxy":
        n.remove("return")
        n.put("proxy_pass", _target(d.get("target")))
    elif kind == "redirect":
        n.remove("proxy_pass")
        need(str(d.get("code")) in ("301", "302", "307", "308"), "unknown code of a redirect")
        t = str(d.get("target", "")).strip()
        need(re.fullmatch(r"(https?://|/)[!-~]{0,900}", t) and not re.search(r"[;{}\"'\\\s]", t), "enter where to redirect, for example https://example.com/")
        n.put("return", d["code"], t)
    elif kind == "return":
        n.remove("proxy_pass")
        need(re.fullmatch(r"[1-5]\d\d", str(d.get("code"))), "enter a code between 100 and 599")
        n.put("return", *([d["code"]] + ([str(d["target"])] if d.get("target") else [])))
    if kind != "other":
        if d.get("waf_off"):
            n.put("modsecurity", "off", before=["proxy_pass", "return"])
        else:
            n.remove("modsecurity")
        lim = [x for x in n.all("limit_req") if "zone=req_login" in x.args]
        if d.get("login") and not lim:
            n.add("limit_req", "zone=req_login", "burst=10", "nodelay", before=["proxy_pass", "return"])
        elif not d.get("login"):
            for x in lim:
                n.drop(x)
        if d.get("nobuffer"):
            n.put("proxy_buffering", "off", before=["proxy_pass"])
        else:
            n.remove("proxy_buffering")
        # the name that the certificate of the backend is checked for; without it nginx takes the name of the site
        name, was = str(d.get("ssl_name") or "").strip().lower(), ssl_name(n)
        if kind == "proxy" and "ssl_name" in d and name != was.lower():
            need(not name or NAME.fullmatch(name) and "*" not in name, f"{name} is not a host name")
            _toggle(n, "proxy_ssl_name", name, name, before=["proxy_pass"])
        if kind == "proxy" and isinstance(d.get("out"), dict):
            out_tls_write(n, d["out"] if n.get("proxy_pass")[0].lower().startswith("https:") else dict.fromkeys(OUT_TLS, ""))
        if kind == "proxy" and d.get("hide"):
            need(not n.all("sub_filter"), "this path already changes pages with sub_filter, edit it in the file")
            _hide(server, n, path)
    from . import monitor
    if kind not in ("proxy", "other"):
        monitor.put(n, None)
    elif kind == "proxy" and "monitor" in d:
        monitor.put(n, d["monitor"])
    order.append(n)


def _toggle(s: Node, name, on, value, **where):
    if on:
        s.put(name, value, **where)
    else:
        s.remove(name)


TEMPLATE = """# {name}
server {{
    listen      443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name {name};
    access_log  /var/log/nginx/{name}.log main;

    include snippets/site-common.conf;
    modsecurity on;
    modsecurity_rules_file /etc/nginx/waf/site-{slug}.conf;

    include snippets/proxy.conf;
}}
"""
CA_BUNDLE = "/etc/pki/tls/certs/ca-bundle.crt"


def site_save(files: dict, sid: str | None, d: dict) -> tuple[dict, str]:
    """Creates (sid None) or changes a site. Returns changed files and the id of the site."""
    out: dict = {}
    f = dict(files)
    names = _names(d.get("names"))
    every = sites(files)
    for s in every:
        if s["id"] != sid and set(s["names"]) & set(names):
            raise ModelError(f"{(set(s['names']) & set(names)).pop()} already belongs to another site")
    if sid is None:
        slug = re.sub(r"[^a-z0-9-]", "-", names[0].replace("*.", "any-").split(".")[0]) or "site"
        if any(s["id"] == slug for s in every) or f"{WAF}/site-{slug}.conf" in files:
            slug = re.sub(r"[^a-z0-9-]", "-", names[0].replace("*", "any"))
        need(f"{WAF}/site-{slug}.conf" not in files, "files of a site with this name already exist")
        path, old = f"{CONF}/20-{slug}.conf", None
        f[path] = TEMPLATE.format(name=names[0], slug=slug)
        if "listen [::]" not in files.get(DEFAULT, ""):          # a server without IPv6
            f[path] = f[path].replace("    listen [::]:443 ssl;\n", "")
        out.update({p: t if f"{WAF}/ips.conf" in files else t.replace(f"Include {WAF}/ips.conf\n", "") for p, t in waf_files(slug, names[0]).items()})
        f.update(out)
        idx = 0
    else:
        old = next((s for s in every if s["id"] == sid), None)
        need(old, "the site does not exist any more")
        need(not old["admin"], "the site of this administration is changed in Settings")
        slug, path, idx = sid, old["file"], old["index"]
    root = parse(f[path])
    s = [n for n in root.block if n.name == "server"][idx]
    s.put("server_name", *names)
    if d.get("http") is not None and bool(d["http"]) != _http(s):
        _http_write(s, bool(d["http"]))
    # client certificate: must be before site-common, nginx does not mind, people do
    inc, own = _asks(s), d.get("tls") if isinstance(d.get("tls"), dict) else {}
    ca = str(own.get("ca") if own.get("ca") is not None else site_tls(files, s)["ca"])
    ca = "" if ca == ca_of(files.get(SNIP + "/mtls.conf", "")) else ca
    which = LINKS if d.get("links") else "snippets/mtls.conf"
    if ca and d.get("mtls"):
        which = which[:-5] + "-ca-" + re.sub(r"\.\w+$", "", ca.rsplit("/", 1)[1]) + ".conf"
    own_rules = clientcert.clean(d["cert"], names) if d.get("cert") is not None else _cert(files, s)["cert"]
    if d.get("mtls") and not clientcert.plain(own_rules):
        which = clientcert.snippet_path(slug)[len("/etc/nginx/"):]
        out.update(cert_files(files, slug, own_rules, ca, bool(d.get("links")), bool(s.get("access_log"))))
    elif d.get("mtls") and (d.get("links") or ca):
        t = links_snippet(files, ca) if d.get("links") else ca_snippet(files, ca)
        if files.get("/etc/nginx/" + which) != t:
            out["/etc/nginx/" + which] = t
    site_tls_write(files, s, own)
    from . import vip                                            # it needs this module first
    t, now = vip.read(files), vip.read(files)
    was = vip.of_site(s, t)
    ids = vip.chosen(files, d["vips"]) if d.get("vips") is not None else was
    if ids and ids != was:
        vip.put_site(s, ids, t, now, "listen [::]" in files.get(DEFAULT, ""))
    if d.get("source") is not None:
        out.update(vip.set_source(files, slug, str(d["source"])))
    if d.get("mtls") and inc:
        if inc[0].args != [which]:
            inc[0].set(which)
    elif d.get("mtls"):
        s.add("include", which, before=["include"])
        s.add("ssl_session_cache", f"shared:TLS_{re.sub(r'[^a-z0-9]', '_', slug)}:5m", after=["include"]) if not s.get("ssl_session_cache") else None
    elif not d.get("mtls"):
        for n in inc:
            s.drop(n)
        s.remove("ssl_session_cache", lambda n: "shared:TLS_" in " ".join(n.args))
    who = login.clean(d["signin"]) if d.get("signin") is not None else login.of_site(files, s, slug)
    body, tmo = str(d.get("body") or "16m").strip(), str(d.get("timeout") or "120s").strip()
    need(SIZE.fullmatch(body), "the size is a number with k, m or g, for example 100m")
    need(TIME.fullmatch(tmo), "the time is a number with s, m or h, for example 120s")
    at = {"after": ["modsecurity_rules_file", "include"]}
    if body.lower() != "16m" or s.get("client_max_body_size"):
        s.put("client_max_body_size", body)
    if tmo != "120s" or s.get("proxy_read_timeout"):
        s.put("proxy_read_timeout", tmo)
        if s.get("proxy_send_timeout"):
            s.put("proxy_send_timeout", tmo)
    if bool(d.get("buffering", True)) != (s.get("proxy_buffering") != ["off"]):
        _toggle(s, "proxy_buffering", not d.get("buffering", True), "off")
        _toggle(s, "proxy_request_buffering", not d.get("buffering", True), "off")
    if d.get("verify"):
        s.put("proxy_ssl_verify", "on")
        s.get("proxy_ssl_verify_depth") or s.add("proxy_ssl_verify_depth", "3", after=["proxy_ssl_verify"])
        s.get("proxy_ssl_trusted_certificate") or s.add("proxy_ssl_trusted_certificate", CA_BUNDLE, after=["proxy_ssl_verify_depth"])
    else:
        for k in ("proxy_ssl_verify", "proxy_ssl_verify_depth", "proxy_ssl_trusted_certificate"):
            s.remove(k)
    # locations
    have, want, order = s.all("location"), d.get("locations") or [], []
    need(want, "a site needs at least one path")
    keep = {int(l["i"]) for l in want if l.get("i") is not None and 0 <= int(l["i"]) < len(have)}
    for k, n in enumerate(have):
        if k not in keep and not delivery.is_mirror(n):
            s.drop(n)
    if isinstance(d.get("deliver"), dict):
        out.update(delivery.site_write(files, slug, s, d["deliver"]))
    seen, routes, groups = set(), {}, delivery.groups(files)
    for l in want:
        k = (l.get("mod", ""), str(l.get("path", "")).strip())
        need(k not in seen, f"the path {k[1]} is there twice")
        seen.add(k)
        i = l.get("i")
        n = have[int(i)] if i is not None and int(i) in keep else None
        more = l.get("more") if isinstance(l.get("more"), dict) else delivery.loc_read(files, slug, s, n) if n and n.get("proxy_pass") else {}
        _apply_loc(s, n, l, order)
        if l.get("kind") == "proxy":
            delivery.loc_write(files, slug, s, order[-1], more, routes, groups)
        else:
            order[-1].remove("mirror", lambda x: x.args[:1] and x.args[0].startswith(delivery.MIRROR))
    delivery.tidy(s)
    p, on = delivery.routes_file(slug), bool(d.get("enabled", True))
    for x, use in ((p, on), (p + ".off", not on)):
        if use and routes or x in files:
            out[x] = delivery.routes_text(slug, routes, groups) if use else None
    out.update(login.site_write({**files, **{k: v for k, v in out.items() if v}}, s, slug, who, bool(_asks(s)), _rules(s)))
    # WAF of the site
    mode = d.get("waf", "on")
    need(mode in ("on", "detect", "off"), "unknown mode of the WAF")
    if s.get("modsecurity_rules_file"):
        s.put("modsecurity", "on" if mode != "off" else "off")
        w = waf_site(f, slug)
        w.update(mode="detect" if mode == "detect" else "on", pl=_num(d.get("pl") or 0, 0, 4, "the level"))
        out.update(waf_site_write(f, slug, w))
    else:
        need(mode == "off" or not old, "this site has no WAF rules file, add it in the file")
    # GeoIP of the site
    g = geo_read(files)
    for h in (old["names"] if old else []):
        g["sites"].pop(h, None)
    r = d.get("geo") or {"mode": "inherit"}
    if r.get("mode") != "inherit":
        need(r.get("mode") in ("allow", "block", "off"), "unknown mode of countries")
        for h in names:
            if "*" not in h:
                g["sites"][h] = {"mode": r["mode"], "countries": r.get("countries") or []}
    if g != geo_read(files):
        out[GEO] = geo_write(g)
    on = bool(d.get("enabled", True))
    new = re.sub(r"\.off$", "", path) + ("" if on else ".off")
    if new != path and path in files:
        out[path] = None
    out[new] = dump(root)
    f.update(out)
    out.update(redirects({k: v for k, v in f.items() if v is not None}))
    every = "\n".join(t for p, t in f.items() if t and p.startswith(CONF + "/"))
    for p in f:                                                  # an authority that no site uses any more
        m = MTLS.fullmatch(p[len("/etc/nginx/"):])
        if m and (m[2] or m[3]) and p in files and m[0] not in every:
            out[p] = None
            if m[3]:
                out.pop(clientcert.outer_path(m[3]), None)
                if clientcert.outer_path(m[3]) in files:
                    out[clientcert.outer_path(m[3])] = None
    return {p: t for p, t in out.items() if files.get(p) != t}, slug


def site_delete(files: dict, sid: str) -> dict:
    s = next((s for s in sites(files) if s["id"] == sid), None)
    need(s and not s["admin"], "the site does not exist any more")
    root = parse(files[s["file"]])
    sv = [n for n in root.block if n.name == "server"]
    out: dict = {}
    if len(sv) == 1:
        out[s["file"]] = None
        for p in (f"{WAF}/site-{sid}.conf", f"{WAF}/before-{sid}.conf", f"{WAF}/after-{sid}.conf", clientcert.snippet_path(sid), login.path(sid), clientcert.outer_path(sid), delivery.routes_file(sid), delivery.routes_file(sid) + ".off", f"{SNIP}/proxy-{sid}.conf"):
            if p in files:
                out[p] = None
    else:
        root.drop(sv[s["index"]])
        out[s["file"]] = dump(root)
    g = geo_read(files)
    if any(g["sites"].pop(h, None) for h in s["names"]):
        out[GEO] = geo_write(g)
    f = {k: v for k, v in {**files, **out}.items() if v is not None}
    out.update(redirects(f))
    return out


def redirects(files: dict) -> dict:
    """Every switched-on site is redirected from http to https, unless it has this turned off; then port 80 closes the connection as for an unknown name. The administration has its own redirect in 15-admin.conf, only for own networks."""
    names = [n for s in sites(files) if s["enabled"] and not s["admin"] and s["http"] for n in s["names"]] or ["none.invalid"]
    root = parse(files.get(DEFAULT, ""))
    for s in root.block:
        ls = _listens(s) if s.name == "server" else []
        if ls and not any("ssl" in l.split() or "default_server" in l.split() for l in ls) and any(l.split()[0].endswith("80") for l in ls):
            if set(s.get("server_name") or []) != set(names):
                s.put("server_name", *list(dict.fromkeys(names)))
                return {DEFAULT: dump(root)}
            return {}
    raise ModelError("the server that redirects http to https was not found in " + DEFAULT)


# ---------------------------------------------------------------------- WAF

MARK, END = "# >>> SSLProxyAdmin, edit in the web", "# <<< SSLProxyAdmin"


def waf_files(slug: str, name: str) -> dict:
    return {f"{WAF}/site-{slug}.conf": f"# WAF of {name}\n" + "".join(f"Include /etc/nginx/waf/{x}\n" for x in (
        "base.conf", "crs/crs-setup.conf", "crs-local.conf", f"before-{slug}.conf", "ips.conf", "crs/rules/*.conf", "custom.conf", f"after-{slug}.conf")),
        f"{WAF}/before-{slug}.conf": f"# {name}: before the rules\n", f"{WAF}/after-{slug}.conf": f"# {name}: after the rules\n"}


def _split(text: str) -> tuple[str, str]:
    """Own text of the file and the part managed by the web."""
    m = re.search(r"\n?" + re.escape(MARK) + r"\n(.*?)" + re.escape(END) + r"\n?", text, re.S)
    return (text[:m.start()] + text[m.end():], m.group(1)) if m else (text, "")


def _join(own: str, managed: str) -> str:
    return (own.rstrip("\n") + "\n" if own.strip("\n") else own if not managed else "") + (f"\n{MARK}\n{managed}{END}\n" if managed else "")


def waf_site(files: dict, slug: str) -> dict:
    b = _split(files.get(f"{WAF}/before-{slug}.conf", ""))[1]
    a = _split(files.get(f"{WAF}/after-{slug}.conf", ""))[1]
    o = {"mode": "detect" if "SecRuleEngine DetectionOnly" in b else "on", "pl": 0, "exceptions": []}
    m = re.search(r"tx\.blocking_paranoia_level=(\d)", b)
    o["pl"] = int(m.group(1)) if m else 0
    for m in re.finditer(r"^#@ (\{.*\})$", b + a, re.M):
        try:
            o["exceptions"].append(json.loads(m.group(1)))
        except ValueError:
            pass
    o["exceptions"].sort(key=lambda e: e.get("id", 0))
    m = re.search(r"^#api (\[.*\])$", b, re.M)
    o["api"] = json.loads(m.group(1)) if m else []
    return o


TARGET = re.compile(r"(ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|FILES|FILES_NAMES|XML|REQUEST_BODY|REQUEST_URI|REQUEST_FILENAME|REQUEST_BASENAME|QUERY_STRING|REQUEST_LINE)(:[^\s,;|\"'\\]{1,200})?")


def waf_site_write(files: dict, slug: str, w: dict) -> dict:
    """An exception: {rule, path, target, ip, note}. Without a rule it needs an address, for which nothing is checked."""
    before, after = "", ""
    if w["mode"] == "detect":
        before += "SecRuleEngine DetectionOnly\n"
    if w["pl"]:
        before += f'SecAction "id:19990,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level={w["pl"]},setvar:tx.detection_paranoia_level={min(4, w["pl"] + 1)}"\n'
    if w.get("api"):
        from . import shield
        l = shield.api_clean(w["api"])
        before += "#api " + json.dumps(l, ensure_ascii=False) + "\n" + shield.api_rules(l)
    ids = set()
    for e in w["exceptions"]:
        rule, path, target, ip = str(e.get("rule") or ""), str(e.get("path") or ""), str(e.get("target") or ""), str(e.get("ip") or "").strip()
        if ip:
            try:
                net = ipaddress.ip_network(ip, strict=False)
            except ValueError:
                raise ModelError(f"{ip} is not an address or a network") from None
            need(net.prefixlen >= 8, "this network is too large for an exception")
            ip = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        need(re.fullmatch(r"\d{3,7}", rule) or not rule and ip, "a rule is a number")
        need(rule or not target, "choose a rule, only then a part of the request can be left out")
        need(not path or re.fullmatch(r"/[^\s\"'\\\x00-\x1f]{0,300}", path), "a path starts with / and has no spaces or quotes")
        need(not target or TARGET.fullmatch(target), f"{target} is not a part of a request that can be left out")
        need(path or target or rule not in ("949110", "959100"), "switching off this rule would stop all blocking, make an exception for the rule that raised the score")
        need(rule not in ("949110", "959100"), "make an exception for the rule that raised the score, not for the final evaluation")
        i = int(e.get("id") or 0)
        while not i or i in ids:
            i = max([0, *ids, *(int(x.get("id") or 0) for x in w["exceptions"])]) + 1
        need(i < 10000, "too many exceptions")
        ids.add(i)
        m = {"id": i, "rule": int(rule or 0), "path": path, "target": target, **({"ip": ip} if ip else {}), "note": note(e.get("note")), "by": note(e.get("by")), "at": int(e.get("at") or time.time()), "msg": note(e.get("msg"))}
        meta = "#@ " + json.dumps(m, ensure_ascii=False) + "\n"
        act = "ctl:ruleEngine=Off" if not rule else f"ctl:ruleRemoveTargetById={rule};{target}" if target else f"ctl:ruleRemoveById={rule}"
        if ip:
            before += meta + f'SecRule REMOTE_ADDR "@ipMatch {waf_net(ip)}" "id:{20000 + i},phase:1,pass,nolog,t:none,' + (f'chain"\n  SecRule REQUEST_FILENAME "@beginsWith {path}" "t:none,{act}"\n' if path else f'{act}"\n')
        elif path:
            before += meta + f'SecRule REQUEST_FILENAME "@beginsWith {path}" "id:{20000 + i},phase:1,pass,nolog,t:none,{act}"\n'
        elif target:
            after += meta + f'SecRuleUpdateTargetById {rule} "!{target}"\n'
        else:
            after += meta + f"SecRuleRemoveById {rule}\n"
    b, a = f"{WAF}/before-{slug}.conf", f"{WAF}/after-{slug}.conf"
    return {b: _join(_split(files.get(b, ""))[0], before), a: _join(_split(files.get(a, ""))[0], after)}


def waf_off(files: dict) -> list[dict]:
    """Rules switched off on all sites. They are kept in a part of custom.conf, which every site includes after the rules."""
    return [json.loads(m.group(1)) for m in re.finditer(r"^#@ (\{.*\})$", _split(files.get(CUSTOM, ""))[1], re.M)]


def waf_off_write(files: dict, l: list[dict]) -> dict:
    t, seen = "", set()
    for e in sorted(l, key=lambda e: int(e["rule"])):
        rule = int(e["rule"])
        need(100 <= rule <= 9999999, "a rule is a number")
        need(rule not in (949110, 959100, 980170), "switching off this rule would stop all blocking, make an exception for the rule that raised the score")
        if rule not in seen:
            seen.add(rule)
            t += "#@ " + json.dumps({"rule": rule, "msg": note(e.get("msg")), "note": note(e.get("note")), "by": note(e.get("by")), "at": int(e.get("at") or time.time())}, ensure_ascii=False) + f"\nSecRuleRemoveById {rule}\n"
    return {CUSTOM: _join(_split(files.get(CUSTOM, ""))[0], t)}


def waf_custom(files: dict, text: str | None = None):
    """Own rules without the part managed by the web; with a text the new content of the file."""
    own, managed = _split(files.get(CUSTOM, ""))
    return own if text is None else {CUSTOM: _join(text.replace("\r", "").rstrip("\n") + "\n", managed)}


# ------------------------------------------------------- page with a number

REFUSED, REFUSED_SNIP = CONF + "/05-refused.conf", SNIP + "/refused.conf"
_REFUSED = {"en": ("The request was refused", "The protection of this site considered the request dangerous. If you were doing nothing unusual, send this number to the administrator of the site.", "Number of the request"),
            "cs": ("Požadavek byl odmítnut", "Ochrana této stránky považovala požadavek za nebezpečný. Pokud jste nedělali nic neobvyklého, pošlete toto číslo správci stránky.", "Číslo požadavku"),
            "sk": ("Požiadavka bola odmietnutá", "Ochrana tejto stránky považovala požiadavku za nebezpečnú. Ak ste nerobili nič neobvyklé, pošlite toto číslo správcovi stránky.", "Číslo požiadavky")}


def refused(files: dict) -> dict:
    """A visitor refused by the proxy sees a number. The same number is in the record of the WAF and in the log of requests."""
    m = lambda name, i: f"map $spa_lang ${name} {{\n    default  \"{_REFUSED['en'][i]}\";\n" + "".join(f"    {k}  \"{_REFUSED[k][i]}\";\n" for k in ("cs", "sk")) + "}\n"
    t = "# PAGE FOR REFUSED REQUESTS - written by SSLProxyAdmin\n" + r"""map $request_id $spa_id {
    default  $request_id;
    "~^(?<spa_a>.{4})(?<spa_b>.{4})(?<spa_c>.{4})"  "$spa_a-$spa_b-$spa_c";
}
map $http_accept_language $spa_lang {
    default  en;
    "~*^cs"  cs;
    "~*^sk"  sk;
}
""" + m("spa_title", 0) + m("spa_text", 1) + m("spa_label", 2) + "modsecurity_transaction_id $spa_id;\n"
    page = ('<!doctype html><html lang="$spa_lang"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>$spa_title</title><style>'
            ':root{color-scheme:light dark;--g:#e7f0ee;--i:#0c2b2e;--d:#4a6c6d;--c:#fbfefd;--s:#c4442f}@media(prefers-color-scheme:dark){:root{--g:#0e2529;--i:#ecf7f3;--d:#abcac5;--c:#143034;--s:#ff8570}}'
            'body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--g);color:var(--i);font:17px/1.55 system-ui,sans-serif}main{max-width:27rem;padding:2rem}h1{font-size:1.5rem;line-height:1.25;margin:0 0 .6rem}p{margin:0;color:var(--d)}'
            'dl{margin:1.6rem 0 0;padding:1rem 1.2rem;border-radius:12px;background:var(--c);border-left:4px solid var(--s)}dt{font-size:.85rem;color:var(--d)}dd{margin:.15rem 0 0;font:600 1.35rem/1.3 ui-monospace,monospace;user-select:all}</style></head>'
            '<body><main><h1>$spa_title</h1><p>$spa_text</p><dl><dt>$spa_label</dt><dd>$spa_id</dd></dl></main></body></html>')
    out = {REFUSED: t, REFUSED_SNIP: "# PAGE FOR REFUSED REQUESTS - written by SSLProxyAdmin, part of every site\nerror_page 403 @spa_refused;\nlocation @spa_refused {\n    modsecurity off;\n    default_type \"text/html; charset=utf-8\";\n    return 403 '" + page + "';\n}\n"}
    c = files.get(COMMON, "")
    if "snippets/refused.conf" not in c:
        n = re.sub(r"(?m)^(if \(\$geo_block\).*\n(?:include snippets/shield\.conf;\n)?)", r"\1include snippets/refused.conf;\n", c, count=1)
        need(n != c, f"{COMMON} has no line with $geo_block")
        out[COMMON] = n
    m = files.get("/etc/nginx/nginx.conf", "")
    if "id=$spa_id" not in m:
        n = re.sub(r"(us=\$upstream_status sh=\$shield)'", r"\1 id=$spa_id'", m, count=1)
        if n != m:
            out["/etc/nginx/nginx.conf"] = n
    return {p: x for p, x in out.items() if files.get(p) != x}


TIMES = " ts=$msec vh=$host rq=$request_length rtt=$tcpinfo_rtt uc=$upstream_connect_time uh=$upstream_header_time ut=$upstream_response_time ci=$ssl_cipher"


def timings(files: dict) -> dict:
    """The log of requests also says how long the backend needed, apart from the whole answer to the visitor."""
    p = "/etc/nginx/nginx.conf"
    m = files.get(p, "")
    n = m if "ut=$upstream_response_time" in m else re.sub(r"( id=\$spa_id)'", lambda x: x[1] + TIMES + "'", m, count=1)
    return {p: n} if n != m else {}


def waf_global(files: dict) -> dict:
    t = files.get(WAF + "/crs-local.conf", "")
    g = lambda k, d: int((re.search(r"tx\." + k + r"=(\d+)", t) or [0, d])[1])
    return {"pl": g("blocking_paranoia_level", 1), "detect_pl": g("detection_paranoia_level", 1), "inbound": g("inbound_anomaly_score_threshold", 5), "outbound": g("outbound_anomaly_score_threshold", 4)}


def waf_global_write(files: dict, d: dict) -> dict:
    p = WAF + "/crs-local.conf"
    pl, dl = _num(d["pl"], 1, 4, "the level"), _num(d["detect_pl"], 1, 4, "the level")
    need(dl >= pl, "the level that is only recorded cannot be lower than the level that blocks")
    t = files[p]
    for k, v in (("blocking_paranoia_level", pl), ("detection_paranoia_level", dl), ("inbound_anomaly_score_threshold", _num(d["inbound"], 3, 1000, "the score")),
                 ("outbound_anomaly_score_threshold", _num(d["outbound"], 3, 1000, "the score"))):
        t, n = re.subn(r"(tx\." + k + r"=)\d+", r"\g<1>" + str(v), t)
        need(n, f"tx.{k} was not found in {p}")
    return {p: t}
