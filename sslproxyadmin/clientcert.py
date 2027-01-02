"""Rules for client certificates of one site: where they are needed, which ones get in and what the others see.

Everything ends in two files that this application makes again on every change: snippets/mtls-site-<site>.conf with the decision, and
conf.d/04-cert-<site>.conf with what nginx wants outside of the site. The settings are kept as a comment in the first one.
A site without own rules does not use any of this and has snippets/mtls.conf as before."""
from __future__ import annotations

import functools
import ipaddress
import json
import re

from .ngx import ModelError, need

ETC = "/etc/nginx"
LOG = "/var/log/nginx/client-certs.log"
MARK = re.compile(r"(?m)^#@ cert (\{.*\})$")
MORE = re.compile(r"(?m)^#@ cert\+ (.*)$")
LONG = 3000                                                      # nginx refuses a word or a comment over 4 kB
DEFAULT = {"scope": "all", "paths": [], "rules": [], "block": [], "nets": [], "deny": "403", "days": 0, "depth": 0, "pass": [], "log": False, "list": False, "known": []}
SCOPES = ("all", "only", "except", "ask")
# attributes of the name of a certificate as OpenSSL writes them
DN = {"cn": "CN", "email": "emailAddress", "o": "O", "ou": "OU", "l": "L", "st": "ST", "c": "C"}
KINDS = (*DN, "issuer", "serial", "fp")
HEADERS = {"verify": "X-SSL-Client-Verify", "cn": "X-SSL-Client-CN", "email": "X-SSL-Client-Email", "dn": "X-SSL-Client-S-DN", "issuer": "X-SSL-Client-I-DN", "serial": "X-SSL-Client-Serial", "fp": "X-SSL-Client-Fingerprint", "end": "X-SSL-Client-Not-After"}
START = r"(?:^|(?<!\\)(?:\\\\)*[,+])"                            # a comma after a backslash belongs to a value
VALUE = r"(?:[^,+\\]|\\.)"


def snippet_path(slug: str) -> str:
    return f"{ETC}/snippets/mtls-site-{slug}.conf"


def outer_path(slug: str) -> str:
    return f"{ETC}/conf.d/04-cert-{slug}.conf"


def _list(v, n: int = 100) -> list[str]:
    need(isinstance(v, list) and len(v) <= n, "the list is too long")
    return list(dict.fromkeys(str(x).strip() for x in v if str(x).strip()))


def _num(v, a: int, b: int) -> int:
    need(re.fullmatch(r"\d{1,4}", str(v or 0)) and (not int(v or 0) or a <= int(v) <= b), f"enter a number between {a} and {b}")
    return int(v or 0)


def clean(d: dict, names: list | None = None) -> dict:
    """Checks settings from the web. Unknown keys are left out."""
    need(isinstance(d, dict), "wrong settings of client certificates")
    o = {"scope": str(d.get("scope") or "all"), "log": bool(d.get("log"))}
    need(o["scope"] in SCOPES, "wrong settings of client certificates")
    o["paths"] = _list(d.get("paths") or []) if o["scope"] in ("only", "except") else []
    for p in o["paths"]:
        need(re.fullmatch(r"/[^\s;{}\"'\\?#\x00-\x1f]{0,300}", p) and "//" not in p and not re.search(r"/\.\.?(/|$)", p), f"wrong path {p}")
        need(p != "/", "the path / is the whole site")
    need(o["scope"] not in ("only", "except") or o["paths"], "enter at least one path")
    o["rules"] = []
    need(isinstance(d.get("rules") or [], list) and len(d.get("rules") or []) <= 20, "the list is too long")
    for r in d.get("rules") or []:
        need(isinstance(r, dict) and r.get("k") in KINDS, "unknown attribute of a certificate")
        v = _list(r.get("v") or [], 500)
        need(v, "a rule needs at least one value")
        for i, x in enumerate(v):
            need(len(x) <= 200 and not re.search(r"[\x00-\x1f\x7f]", x), "a value of a rule is too long")
            if r["k"] in ("serial", "fp"):
                v[i] = _hex(x, r["k"])
        o["rules"].append({"k": r["k"], "not": bool(r.get("not")), "v": list(dict.fromkeys(v))})
    o["block"] = _certs(d.get("block") or [], 500)
    o["list"] = bool(d.get("list"))                              # only the chosen certificates get in
    o["known"] = _certs(d.get("known") or [], 2000) if o["list"] else []
    need(not o["list"] or o["known"], "allow at least one certificate")
    o["nets"] = []
    for x in _list(d.get("nets") or []):
        try:
            n = str(ipaddress.ip_network(x, strict=False))
        except ValueError:
            raise ModelError(f"{x} is not an address or a network") from None
        need(not n.endswith("/0"), "this would let everybody in without a certificate")
        o["nets"].append(n)
    o["nets"] = list(dict.fromkeys(o["nets"]))
    o["deny"] = str(d.get("deny") or "403").strip()
    if o["deny"] not in ("403", "444"):
        m = re.fullmatch(r"https?://([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(:\d{1,5})?(/[!-~]*)?", o["deny"])
        need(m and len(o["deny"]) < 500 and not re.search(r"[;{}\"'\\$]", o["deny"]), "enter where to redirect, for example https://example.com/")
        need(m[1].lower() not in [n.lower() for n in names or []], "a redirect to the same site would go round and round")
    o["days"], o["depth"] = _num(d.get("days"), 1, 365), _num(d.get("depth"), 1, 9)
    o["pass"] = [k for k in HEADERS if k in (d.get("pass") or [])]
    return {k: o[k] for k in DEFAULT}


def _certs(l, n: int) -> list[dict]:
    need(isinstance(l, list) and len(l) <= n, "the list is too long")
    out: dict = {}
    for b in l:
        need(isinstance(b, dict), "wrong settings of client certificates")
        fp = _hex(str(b.get("fp") or ""), "fp")
        out.setdefault(fp, {"fp": fp, "name": re.sub(r"[\x00-\x1f\x7f]", " ", str(b.get("name") or ""))[:120]})
    return list(out.values())


def _hex(x: str, k: str) -> str:
    x = re.sub(r"^0[xX]", "", re.sub(r"[\s:]", "", x))
    need(re.fullmatch(r"[0-9a-fA-F]{40}" if k == "fp" else r"[0-9a-fA-F]{1,64}", x), "a serial number is written with digits and letters A to F" if k == "serial" else "a fingerprint is SHA-1, 40 digits and letters A to F")
    return x.lower() if k == "fp" else x.upper().lstrip("0") or "0"


def settings(text: str) -> dict:
    """Settings from a snippet; nothing means the default ones."""
    m = MARK.search(text or "")
    try:
        j = m[1] if m else "".join(MORE.findall(text or ""))
        return clean(json.loads(j)) if j else dict(DEFAULT)
    except (ValueError, ModelError):
        return dict(DEFAULT)


def plain(c: dict) -> bool:
    return c == DEFAULT


# ------------------------------------------------------------------ patterns

def _value(x: str) -> str:
    """A pattern for a value as it is written in a name by RFC 2253. A star stands for anything."""
    out, last = [], len(x) - 1
    for i, ch in enumerate(x):
        if ch == "*":
            out.append(VALUE + "*")
        elif ord(ch) > 126:
            out.append("".join(rf"\\{b:02X}" for b in ch.encode()))
        else:
            out.append((r"\\" if ch in ',+"\\<>;' or i == 0 and ch in "# " or i == last and ch == " " else "") + re.escape(ch))
    return "".join(out)


def pattern(k: str, values: list[str]) -> str:
    if k == "serial":
        return "^0*(?:" + "|".join(values) + ")$"
    if k == "fp":
        return "^(?:" + "|".join(values) + ")$"
    return START + DN.get(k, "CN") + "=(?:" + "|".join(_value(v) for v in values) + r")(?:[,+]|$)"


VAR = {"issuer": "ssl_client_i_dn", "serial": "ssl_client_serial", "fp": "ssl_client_fingerprint"}
FIELD = {"issuer": "issuer", "serial": "serial", "fp": "fp"}


def verdict(c: dict, cert: dict) -> dict:
    """The same decision as nginx makes, for the web: {ok, why}. cert: subject, issuer, serial, fp, days."""
    for i, r in enumerate(c["rules"]):
        hit = bool(re.search(pattern(r["k"], r["v"]), str(cert.get(FIELD.get(r["k"], "subject")) or "")))
        if hit == r["not"]:
            return {"ok": False, "why": "rule", "rule": i}
    if any(b["fp"] == cert.get("fp") for b in c["block"]):
        return {"ok": False, "why": "blocked"}
    if c["list"] and not any(b["fp"] == cert.get("fp") for b in c["known"]):
        return {"ok": False, "why": "unknown"}
    if (cert.get("days") or 0) < 0:
        return {"ok": False, "why": "expired"}
    if c["days"] and (cert.get("days") or 0) < c["days"]:
        return {"ok": False, "why": "days"}
    return {"ok": True}


@functools.lru_cache(20000)
def parts(dn: str) -> tuple:
    """Parts of a name by RFC 2253, without backslashes: ((attribute, value), ...)."""
    out = []
    for m in re.finditer(r"([^=,+]+)=((?:[^,+\\]|\\[0-9A-Fa-f]{2}|\\.)*)", dn or "", re.S):
        v = re.sub(rb"\\([0-9A-Fa-f]{2})|\\(.)", lambda x: bytes.fromhex(x[1].decode()) if x[1] else x[2], m[2].encode(), flags=re.S)
        out.append((m[1], v.decode("utf-8", "replace")))
    return tuple(out)


def value(c: dict, k: str) -> str:
    """One attribute of a certificate, as rules name them."""
    if k in ("serial", "fp"):
        return str(c.get(k) or "")
    return next((v for a, v in parts(str(c.get("issuer" if k == "issuer" else "subject") or "")) if a == DN.get(k, "CN")), "")


STATES = ("in", "out", "blocked", "expired")
SORTS = {"new": lambda c: -c["t"], "old": lambda c: c["t"], "name": lambda c: (value(c, "cn") or value(c, "email") or c["serial"]).casefold(), "end": lambda c: c["to"], "often": lambda c: -c["n"]}


def choose(l: list[dict], c: dict | None, now: float, q: str = "", state: str = "", sort: str = "new") -> tuple[list[dict], dict]:
    """Certificates of a list with the decision of the rules `c`, filtered and sorted, and how many are in every state."""
    block, words, out, count = {b["fp"] for b in (c or {}).get("block", [])}, q.casefold().split(), [], dict.fromkeys(("all", *STATES), 0)
    for x in l:
        days = int((x["to"] - now) // 86400) if x["to"] else 0
        x = {**x, "r": verdict(c, {**x, "days": days}) if c and not x.get("lost") else None}
        x["state"] = "blocked" if x["fp"] in block else "expired" if days < 0 else "in" if not x["r"] or x["r"]["ok"] else "out"
        text = " ".join([v for _, v in parts(x["subject"])] + [x["serial"], x["fp"], x["ip"], x.get("name", "")]).casefold()
        if not all(w in text for w in words):
            continue
        count["all"] += 1
        count[x["state"]] += 1
        if not state or x["state"] == state:
            out.append(x)
    return sorted(out, key=SORTS[sort]), count


def q(s: str) -> str:
    """Text in quotation marks the way nginx reads it."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _var(slug: str) -> str:
    return re.sub(r"[^a-z0-9]", "_", slug.lower())


# a written way around: the backend gets the address as it was written
ROUND = r"^[^?]*(?:/(?:\.|%2e){1,2}(?:[/?;]|%2f|$)|//|%5c|\\|%00|%25(?:2e|2f|5c)|/\.\.?;)"


def _split(k: str, values: list[str]) -> list[list[str]]:
    """Values of one rule in parts that nginx can read, each at most LONG characters."""
    out, size = [[]], 0
    for x in values:
        n = len(q(_value(x))) + 1
        if out[-1] and size + n > LONG:
            out.append([])
            size = 0
        out[-1].append(x)
        size += n
    return out


def snippet(c: dict, slug: str, tls: str, links: str = "", log: bool = True) -> str:
    """tls: what says which authority is trusted, with the verification optional. links: conditions of public links, each sets $without_cert."""
    v, L = _var(slug), []
    a = L.append
    a("# WHO GETS IN WITH A CLIENT CERTIFICATE - written by SSLProxyAdmin from the settings of the site, changes made here are lost")
    j = json.dumps(c, ensure_ascii=True, sort_keys=True)
    L += ["#@ cert " + j] if len(j) <= LONG else ["#@ cert+ " + j[i:i + LONG] for i in range(0, len(j), LONG)]
    if c["depth"]:
        tls = re.sub(r"(?m)^(\s*ssl_verify_depth\s+)\d+;", rf"\g<1>{c['depth']};", tls) if "ssl_verify_depth" in tls else tls.rstrip("\n") + f"\nssl_verify_depth {c['depth']};\n"
    L += tls.strip("\n").splitlines()
    a("\n# a certificate of the authority that meets all rules")
    a("set $cert_ok 0;")
    a("if ($ssl_client_verify = SUCCESS) { set $cert_ok 1; }")
    for r in c["rules"]:
        p, x = [q(pattern(r["k"], part)) for part in _split(r["k"], r["v"])], VAR.get(r["k"], "ssl_client_s_dn")
        if len(p) == 1 or r["not"]:
            L += [f"if (${x} {'~' if r['not'] else '!~'} {y}) {{ set $cert_ok 0; }}" for y in p]
        else:
            a("set $cert_hit 0;")
            L += [f"if (${x} ~ {y}) {{ set $cert_hit 1; }}" for y in p]
            a("if ($cert_hit = 0) { set $cert_ok 0; }")
    if c["list"]:
        a(f"if ($cert_known_{v} = 0) {{ set $cert_ok 0; }}")
    for b in c["block"]:
        a(f"if ($ssl_client_fingerprint = {b['fp']}) {{ set $cert_ok 0; }}")
    if c["days"]:
        a(f"if ($ssl_client_v_remain ~ {q('^(?:' + '|'.join(str(i) for i in range(c['days'])) + ')$')}) {{ set $cert_ok 0; }}")
    if c["scope"] != "ask":
        a("\n# who does not need it")
        free = c["scope"] == "only"
        a(f'set $without_cert {"1" if free else q("")};')
        if free:
            a(f"if ($uri ~* {q('^(?:' + '|'.join(re.escape(p) for p in c['paths']) + ')')}) {{ set $without_cert \"\"; }}")
        elif c["paths"]:
            a(f"if ($uri ~ {q('^(?:' + '|'.join(re.escape(p) + ('' if p.endswith('/') else '(?:/|$)') for p in c['paths']) + '|/[.]spa-guard$)')}) {{ set $without_cert 1; }}")
        if c["paths"]:
            a(f"if ($request_uri ~* {q(ROUND)}) {{ set $without_cert \"\"; }}")
        if links:
            L += links.strip("\n").splitlines()
        if c["nets"]:
            a(f"if ($cert_net_{v}) {{ set $without_cert 1; }}")
        a("if ($cert_ok) { set $without_cert 1; }")
        a("if ($uri = /.spa-login/check) { set $without_cert 1; }          # a question of nginx itself, the request was let in already")
        a('if ($without_cert = "") { return ' + (c["deny"] if c["deny"] in ("403", "444") else "302 " + q(c["deny"])) + "; }")
    if c["pass"]:
        a("\n# what the backend learns; headers with these names from visitors are always replaced")
        src = {"verify": "SUCCESS", "cn": f"$cert_cn_{v}", "email": f"$cert_email_{v}", "dn": "$ssl_client_s_dn", "issuer": "$ssl_client_i_dn", "serial": "$ssl_client_serial", "fp": "$ssl_client_fingerprint", "end": "$ssl_client_v_end"}
        for k in c["pass"]:
            a(f'set $cert_h_{k} {"NONE" if k == "verify" else q("")};')
            a(f"if ($cert_ok) {{ set $cert_h_{k} {src[k]}; }}")
            a(f"proxy_set_header {HEADERS[k]} $cert_h_{k};")
    if log:
        a("\n# certificates that came, for the list in the application")
        a(f"access_log {LOG} cert_{v} if=$cert_new_{v};")
    return "\n".join(L) + "\n"


def outer(c: dict, slug: str) -> str:
    v = _var(slug)
    L = ["# CLIENT CERTIFICATES OF ONE SITE - written by SSLProxyAdmin from the settings of the site, changes made here are lost",
         f"log_format cert_{v} escape=json '{{\"t\":\"$msec\",\"site\":\"{slug}\",\"ip\":\"$remote_addr\",\"dn\":\"$ssl_client_s_dn\",\"issuer\":\"$ssl_client_i_dn\",\"serial\":\"$ssl_client_serial\",\"fp\":\"$ssl_client_fingerprint\",\"end\":\"$ssl_client_v_end\",\"ok\":\"$cert_ok\",\"ua\":\"$http_user_agent\"}}';",
         "# one line for a connection",
         f'map "$connection_requests:$ssl_client_fingerprint" $cert_new_{v} {{\n    default 0;\n    "~^1:." 1;\n}}']
    for k, a in (("cn", "CN"), ("email", "emailAddress")):
        if k in c["pass"]:
            L.append(f'map $ssl_client_s_dn $cert_{k}_{v} {{\n    default "";\n    {q("~" + START + a + "=(?<cert_v>" + VALUE + "*)")} $cert_v;\n}}')
    if c["list"]:
        L.append(f"# only these get in\nmap $ssl_client_fingerprint $cert_known_{v} {{\n    default 0;\n" + "".join(f"    {x['fp']} 1;\n" for x in c["known"]) + "}")
    if c["nets"]:
        L.append(f"geo $cert_net_{v} {{\n    default 0;\n" + "".join(f"    {n} 1;\n" for n in c["nets"]) + "}")
    return "\n".join(L) + "\n"
