"""Sign-in of visitors before a website: settings of one site, what they mean for nginx, and checks of connectors.

nginx asks the service signin.py about every request (auth_request). Settings of a site are the first line of snippets/login-<site>.conf,
so they are in the history and in backups with everything else of nginx. Connectors hold passwords and are kept by the helper."""
from __future__ import annotations

import ipaddress
import json
import re

from .ngx import Node, need

SNIP, CONF = "/etc/nginx/snippets", "/etc/nginx/conf.d"
UPSTREAM = CONF + "/04-login.conf"
KEY = "/etc/nginx/login-key.conf"                                # only for root, it is not shown in the web
PORT = 8449
AT = "/.spa-login"
MARK = re.compile(r"(?m)^#@ login (\{.*\})$")
INC = re.compile(r"snippets/login-([\w.-]+)\.conf")
STEPS = ("dir", "otp_dir", "otp")
LIMIT = "    limit_req zone=req_login burst=40 nodelay;\n"
CERT = ("", "same", "password", "all")
MAPS = ("upn", "mail", "name")
LANGS = ("en", "cs", "auto")                                     # auto: what the browser asks for
PASS = {"user": "X-Remote-User", "name": "X-Remote-Name", "mail": "X-Remote-Email", "groups": "X-Remote-Groups"}
DEFAULT = {"on": False, "steps": "dir", "dir": "", "otp": "", "groups": [], "cert": "", "map": "upn", "strong": False, "switch": False, "typed": False, "lang": "en", "free": [], "nets": [], "idle": 60, "max": 12, "bind": False, "pass": [], "title": "", "note": ""}
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")
CTRL = re.compile(r"[\x00-\x1f\x7f]+")


def path(slug: str) -> str:
    return f"{SNIP}/login-{slug}.conf"


def num(v, a: int, b: int) -> int:
    need(re.fullmatch(r"\d{1,6}", str(v)) and a <= int(v) <= b, f"enter a number between {a} and {b}")
    return int(v)


def texts(v, n: int, size: int) -> list[str]:
    need(isinstance(v, list) and len(v) <= n and all(isinstance(x, str) for x in v), "the list is too long")
    l = list(dict.fromkeys(x.strip() for x in v if x.strip()))
    need(all(len(x) <= size and not CTRL.search(x) for x in l), "a value is too long")
    return l


def net(x: str) -> str:
    try:
        n = ipaddress.ip_network(x, strict=False)
    except ValueError:
        need(False, f"{x} is not an address or a network")
    need(n.prefixlen, "this would let everybody in without signing in")
    return str(n)


def clean(d: dict) -> dict:
    need(isinstance(d, dict), "wrong settings of the sign-in")
    d = {**DEFAULT, **{k: v for k, v in d.items() if k in DEFAULT and v is not None}}
    o = {**d, **{k: bool(d[k]) for k in ("on", "strong", "switch", "typed", "bind")}}
    need(o["steps"] in STEPS and o["cert"] in CERT and o["map"] in MAPS and o["lang"] in LANGS, "wrong settings of the sign-in")
    for k in ("dir", "otp"):
        need(o[k] == "" or ID.fullmatch(str(o[k])), "unknown connector")
    o["groups"], o["nets"] = texts(o["groups"], 50, 500), list(dict.fromkeys(net(x) for x in texts(o["nets"], 200, 60)))
    o["free"] = texts(o["free"], 100, 300)
    for p in o["free"]:
        need(re.fullmatch(r"/[^\s;{}\"'\\?#%]{0,300}", p) and "//" not in p and not re.search(r"/\.\.?(/|$)", p), f"wrong path {p}")
        need(p != "/", "the path / is the whole site")
    o["idle"], o["max"] = num(o["idle"], 5, 43200), num(o["max"], 1, 720)
    o["pass"] = [k for k in PASS if k in (o["pass"] or [])]
    o["title"], o["note"] = CTRL.sub(" ", str(o["title"])).strip()[:80], CTRL.sub(" ", str(o["note"])).strip()[:300]
    if o["steps"] == "dir":
        o["otp"] = ""
    o["switch"] = o["switch"] and o["steps"] == "otp_dir"
    o["typed"] = o["typed"] and (o["cert"] == "same" or o["cert"] == "password" and o["steps"] != "dir")
    if o["on"]:
        need(o["steps"] == "otp" or o["dir"], "choose a directory")
        need(o["steps"] == "dir" or o["otp"], "choose a server of one-time codes")
        need(o["dir"] or not (o["groups"] or o["cert"]), "groups and certificates need a directory")
    return {k: o[k] for k in DEFAULT}


def settings(text: str) -> dict | None:
    """Settings from a snippet, None when they cannot be read. Then nobody gets in."""
    m = MARK.search(text or "")
    try:
        return clean(json.loads(m[1])) if m else None
    except Exception:
        return None


def of_site(files: dict, s: Node, slug: str) -> dict:
    for n in s.all("include"):
        m = INC.fullmatch(n.args[0]) if n.args else None
        if m:
            return settings(files.get("/etc/nginx/" + n.args[0], "")) or {**DEFAULT, "on": True}
    return {**(settings(files.get(path(slug), "")) or DEFAULT), "on": False}


def needs_again(o: dict) -> str:
    """A change of any of these means that people sign in again."""
    return json.dumps([o[k] for k in ("steps", "dir", "otp", "groups", "cert", "map", "strong")] + [k for k in ("switch", "typed") if o[k]])


def _ask(slug: str, part: str, cert: bool, ok: str) -> str:
    """What the service gets. Every header is always set, so nothing can come from a visitor."""
    h = {"X-Login-Admin": '""', "Host": "$host", "Connection": '""', "X-Real-IP": "$remote_addr", "X-Login-Site": slug, "X-Login-Part": part, "X-Login-Uri": "$request_uri",
         "X-Login-Cert-Ok": f'"$ssl_client_verify:{ok}"' if cert else '""', "X-Login-Fp": "$ssl_client_fingerprint" if cert else '""', "X-Login-Cert": "$ssl_client_escaped_cert" if cert and part == "page" else '""'}
    L = ["    auth_request off;", *([] if part == "page" else ["    modsecurity off;"]), "    gzip off;", "    proxy_bind off;", "    proxy_cache off;", "    proxy_intercept_errors off;", "    proxy_http_version 1.1;", "    proxy_connect_timeout 3s;", "    proxy_read_timeout 60s;", f"    client_max_body_size {0 if part == 'check' else '16k'};",        # the question is asked also about large uploads, their body does not go there
         "    proxy_request_buffering on;"]
    if part != "page":
        L += ["    proxy_pass_request_body off;", '    proxy_set_header Content-Length "";']
    return "\n".join([*L, f"    include {KEY};", *(f"    proxy_set_header {k} {v};" for k, v in h.items())])


# The WAF and the IPS watch the page too. A password may hold anything, so the general rules do not read it, and the way back was checked in the request before.
# The page also has rules of its own: it knows exactly what its form sends, so everything else is an attack. A message holds what was read, so none of them that writes one reads a password or a code.
FIELDS = ("csrf", "to", "step", "user", "name", "password", "code", "lang")
RULES = [                                                        # (number, message, phase, what is read, what is wrong, transformations)
    (10191, "AAA: method that the sign-in page does not have", 1, "REQUEST_METHOD", "!@rx ^(?:GET|HEAD|POST)$", ""),
    (10192, "AAA: unknown address of the sign-in page", 1, "REQUEST_FILENAME", f"!@rx ^{AT}/(?:out|again)?$", ""),
    (10193, "AAA: form of the sign-in page in another format", 1, "REQUEST_HEADERS:Content-Type", "!@rx ^application/x-www-form-urlencoded(?:;|$)", "t:lowercase,"),
    (10194, "AAA: field that the sign-in form does not have", 2, "ARGS_NAMES", f"!@rx ^(?:{'|'.join(FIELDS)})$", ""),
    (10195, "AAA: field of the sign-in form sent more than once", 2, "|".join("&ARGS:" + x for x in FIELDS), "@gt 1", ""),
    (10196, "AAA: wrong step or token of the sign-in form", 2, "ARGS:step|ARGS:csrf|ARGS:lang", "!@rx ^(?:password|code|challenge|en|cs|[0-9a-f]{40})$", ""),
    (10197, "AAA: characters of an attack in the name of a user", 2, "ARGS:user|ARGS:name", "@rx [[:cntrl:]<>|*;=]|[)][ ]*[(]|^.{257}", ""),
    (10198, "AAA: password or code longer than allowed", 2, "TX:aaa_long", "@eq 1", ""),
    (10199, "AAA: sign-in page used to lead visitors elsewhere", 2, "ARGS:to", "@rx ^[^/]|^/[/]|[[:cntrl:]]", ""),
]
OWNRULES = "\n".join(f"""        SecRule {v} "{op}" "id:{i},phase:{ph},t:none,{tr}deny,status:403,log,msg:\\'{msg}\\',tag:\\'sslproxyadmin/aaa\\',severity:\\'CRITICAL\\'" """.rstrip() for i, msg, ph, v, op, tr in RULES)
WAFRULE = f"""    modsecurity_rules '
        SecRule REQUEST_FILENAME "@beginsWith {AT}/" "id:10190,phase:1,pass,nolog,t:none,{','.join('ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:' + x for x in ('password', 'code', 'to'))}"
        SecRule ARGS:password|ARGS:code "@gt 1024" "id:10189,phase:2,pass,nolog,t:none,t:length,setvar:tx.aaa_long=1"
{OWNRULES}
    ';"""


def snippet(o: dict, slug: str, asks: bool, rules: bool, limit: bool) -> str:
    """asks: the site asks for a client certificate. rules: it has own rules for them, which set $cert_ok."""
    need(re.fullmatch(r"[\w.-]{1,60}", slug), "this name of a site is too long")
    need(not o["cert"] or asks, "turn on client certificates of this site first, they can also be only asked for")
    cert, ok = bool(o["cert"]), "$cert_ok" if rules else "1"
    L = ["# SIGN-IN BEFORE THE SITE - written by SSLProxyAdmin from the settings of the site, changes made here are lost",
         "#@ login " + json.dumps(o, ensure_ascii=True, sort_keys=True),
         f"auth_request {AT}/check;", "error_page 401 = @spa_login;"]
    for k in o["pass"]:
        L += [f"auth_request_set $login_{k} $upstream_http_x_login_{k};", f"proxy_set_header {PASS[k]} $login_{k};"]
    if o["pass"]:                                                # a visitor cannot send the ones that are not passed on
        L += [f'proxy_set_header {h} "";' for k, h in PASS.items() if k not in o["pass"]]
    L.append(f"location = {AT}/check {{\n    internal;\n{_ask(slug, 'check', cert, ok)}\n    proxy_pass http://spa_login/check;\n}}")
    L.append(f"location ^~ {AT}/ {{\n{_ask(slug, 'page', cert, ok)}\n{WAFRULE}\n{LIMIT if limit else ''}    proxy_pass http://spa_login;\n}}")
    L.append(f"location @spa_login {{\n{_ask(slug, 'entry', cert, ok)}\n    proxy_pass http://spa_login;\n}}")
    return "\n".join(L) + "\n"


def limited(files: dict) -> bool:
    return "zone=req_login:" in files.get("/etc/nginx/conf.d/02-limits.conf", "")


def site_write(files: dict, s: Node, slug: str, o: dict, asks: bool, rules: bool) -> dict:
    """Changes the server of a site and returns files that have to be with it. A switched-off sign-in keeps its settings."""
    inc = [n for n in s.all("include") if n.args and INC.fullmatch(n.args[0])]
    for n in inc:
        s.drop(n)
    if not o["on"]:
        t = None if o == DEFAULT else "# SIGN-IN BEFORE THE SITE, switched off - written by SSLProxyAdmin\n#@ login " + json.dumps(o, ensure_ascii=True, sort_keys=True) + "\n"
        return {path(slug): t} if t or path(slug) in files else {}
    for n in s.all("location") if o["pass"] else []:
        need(not n.all("proxy_set_header") and not any("proxy" in i.args[0] for i in n.all("include") if i.args), f"the path {n.args[-1]} has own headers for the server in its file, so names of people cannot be passed on")
    s.add("include", path(slug)[len("/etc/nginx/"):], after=["include", "server_name"])
    return {path(slug): snippet(o, slug, asks, rules, limited(files)), **companions(files)}


def companions(files: dict) -> dict:
    out = {UPSTREAM: upstream()}
    for p in (SNIP + "/shield.conf", SNIP + "/refused.conf"):
        if p in files:
            out[p] = opened(files[p])
    return {p: t for p, t in out.items() if files.get(p) != t}


def upstream() -> str:
    return f"# THE SERVICE THAT SIGNS VISITORS IN - written by SSLProxyAdmin\nupstream spa_login {{\n    server 127.0.0.1:{PORT};\n    keepalive 32;\n    keepalive_timeout 20s;\n}}\n"


OWN = re.compile(r"(?m)^(location (?:@spa_guard|@spa_refused|= /\.spa-guard) \{\n)(?!\s*auth_request)")


def opened(text: str) -> str:
    """Pages of the proxy itself, shown to those who have not signed in yet."""
    return OWN.sub(r"\1    auth_request off;\n", text)


# --------------------------------------------------------------- connectors

DIR = {"id": "", "name": "", "kind": "ad", "servers": [], "tls": "ldaps", "verify": True, "ca": "", "source": "", "base": "", "user": "", "password": "", "domain": "", "by": "", "groups": [], "mail": False}
OTP = {"id": "", "name": "", "servers": [], "secret": "", "send": "sam", "suffix": "", "timeout": 4, "tries": 2, "signed": True, "nas": "sslproxyadmin", "source": ""}
GUARD = {"tries": 5, "minutes": 15, "ip_tries": 30, "recheck": 10}
SECRET = {"dirs": "password", "otps": "secret"}


def servers(v) -> list[str]:
    l = texts(v, 10, 260)
    for s in l:
        m = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]{1,253})(?::(\d{1,5}))?", s)
        need(m and (not m[2] or 0 < int(m[2]) < 65536), f"{s} is not a server, write for example dc1.example.com or 192.0.2.10:636")
    need(l, "enter at least one server")
    return l


def source(v) -> str:
    try:
        return str(ipaddress.ip_address(str(v))) if v else ""
    except ValueError:
        need(False, f"{v} is not an address")


def connector(kind: str, d: dict, old: dict | None, ids: set) -> dict:
    """Checks a connector from the web. An empty password keeps the stored one, but it never goes to other servers."""
    need(kind in SECRET and isinstance(d, dict), "unknown connector")
    base, sec = (DIR, "password") if kind == "dirs" else (OTP, "secret")
    o = {**base, **(old or {}), **{k: d[k] for k in base if k in d and k not in ("id", sec) and d[k] is not None}}
    o["name"] = CTRL.sub(" ", str(o["name"])).strip()[:60]
    need(o["name"], "enter a name")
    o["servers"], o["source"] = servers(o["servers"]), source(o["source"])
    new = str(d.get(sec) or "")
    need(len(new) <= 256 and not CTRL.search(new), "the password is too long")
    moved = old and (o["servers"] != old["servers"] or any(k in o and o[k] != old[k] for k in ("tls", "verify", "ca")))
    need(new or not moved, "the servers or their encryption were changed, enter the password again")
    o[sec] = new or (old or {}).get(sec, "")
    need(o[sec], "enter the password" if kind == "dirs" else "enter the shared secret")
    if kind == "dirs":
        need(o["kind"] in ("ad", "ldap") and o["tls"] in ("ldaps", "starttls", "plain"), "wrong settings of a directory")
        o["verify"], o["mail"], o["groups"] = bool(o["verify"]), bool(o["mail"]), texts(o["groups"], 50, 500)
        for k in ("base", "user", "domain", "by"):
            o[k] = str(o[k]).strip()
            need(len(o[k]) <= 300 and not CTRL.search(o[k]), "a value is too long")
        need(o["user"], "enter the account that looks people up")
        need(re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,40}|", o["by"]), "wrong name of an attribute")
        o["ca"] = "\n".join(re.findall(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", str(o["ca"])[:200000]))
        need(o["ca"] or not str(d.get("ca") or "").strip(), "this is not a certificate in PEM")
    else:
        need(o["send"] in ("sam", "upn", "typed", "suffix"), "wrong settings of a server of codes")
        o["suffix"] = str(o["suffix"]).strip().lstrip("@")
        need(o["send"] != "suffix" or re.fullmatch(r"[A-Za-z0-9.-]{1,200}", o["suffix"]), "enter what comes after @")
        o["timeout"], o["tries"], o["signed"] = num(o["timeout"], 1, 20), num(o["tries"], 1, 5), bool(o["signed"])
        o["nas"] = CTRL.sub("", str(o["nas"])).strip()[:60] or "sslproxyadmin"
    if old:
        o["id"] = old["id"]
    else:
        b = re.sub(r"[^a-z0-9]+", "-", o["name"].lower()).strip("-")[:30] or "connector"
        o["id"] = next(x for x in (b, *(f"{b}-{i}" for i in range(2, 1000))) if x not in ids)
    return o


def guard(d: dict) -> dict:
    top = {"tries": (2, 100), "minutes": (1, 1440), "ip_tries": (3, 10000), "recheck": (1, 1440)}
    return {k: num(d.get(k, GUARD[k]), *v) for k, v in top.items()}


def in_use(c: dict) -> bool:
    return any((c.get("login") or {}).get(k) for k in ("dirs", "otps"))


def shown(c: dict) -> dict:
    """Connectors for the web, without passwords."""
    return {"guard": {**GUARD, **(c.get("guard") or {})}, **{k: [{**{a: b for a, b in x.items() if a != s}, "stored": bool(x.get(s))} for x in c.get(k) or []] for k, s in SECRET.items()}}
