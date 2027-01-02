"""Lists of revoked client certificates (CRL) of authorities.

snippets/crl-<authority>.conf says in its first line whether an authority is checked and where its lists come from; nginx reads the directive
ssl_crl from it. Every place that names the authority includes this file, but only while the check is on, so without it nothing changes.
client-ca/<authority>.crl holds the lists themselves: one for each certificate of the authority, nginx wants all of them."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import quote, unquote, urlsplit

ETC = "/etc/nginx"
OFF = {"on": False, "stale": "refuse", "src": {}}
CA = re.compile(re.escape(ETC) + r"/client-ca/([A-Za-z0-9][\w.-]*)\.(?:pem|crt|cer)")
ASKS = re.compile(r"(?m)^([ \t]*)([^#\n]*?)\bssl_client_certificate\s+([^\s;{}]+)\s*;")
OURS = re.compile(r"\n[ \t]*include snippets/crl-[\w.-]+\.conf;")
CACHE = re.compile(r"(\bssl_session_cache\s+(?:builtin(?::\d+)?\s+)?shared:)([\w-]+?)(?:_r(\d+))?(?=:)")
PEM = re.compile(rb"-----BEGIN X509 CRL-----([A-Za-z0-9+/=\s]+?)-----END X509 CRL-----")
CERT = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
MOST = 20 << 20


class CrlError(ValueError):
    pass


def need(ok, text: str) -> None:
    if not ok:
        raise CrlError(text)


# ------------------------------------------------------------------- nginx

def conf(i: str) -> str:
    return f"{ETC}/snippets/crl-{i}.conf"


def store(i: str) -> str:
    return f"{ETC}/client-ca/{i}.crl"


def settings(files: dict, i: str) -> dict:
    m = re.match(r"#@ (\{.*\})\n", files.get(conf(i), ""))
    try:
        return {**OFF, **(json.loads(m[1]) if m else {})}
    except ValueError:
        return dict(OFF)


def active(files: dict, i: str) -> bool:
    """nginx checks the lists now: the check is on and did not step aside because of an outdated list."""
    return bool(re.search(r"(?m)^ssl_crl ", files.get(conf(i), "")))


def text(i: str, s: dict, good: bool) -> str:
    """good: every list is here and valid. Without it the check steps aside when the owner chose so, otherwise nginx refuses everybody."""
    t = "#@ " + json.dumps({k: s[k] for k in OFF}, sort_keys=True) + "\n# Revoked client certificates, written by SSLProxyAdmin from Certificates, Client authorities\n"
    if not s["on"]:
        return t + "# the check is off\n"
    return t + (f"ssl_crl {store(i)};\n" if good or s["stale"] != "skip" else "# not checked now: a list is missing or outdated\n")


def plain(t: str) -> str:
    """The text of a file as it would be without this module."""
    return CACHE.sub(r"\1\2", OURS.sub("", t)) if "snippets/crl-" in t or "_r" in t else t


def _web(p: str) -> bool:
    return bool(re.fullmatch(re.escape(ETC) + r"/(?:nginx\.conf|(?:conf\.d|snippets|stream\.d)/[\w.-]+\.conf(?:\.off)?)", p)) and not p.startswith(ETC + "/snippets/crl-")


def apply(files: dict) -> dict:
    """Changes that put the check everywhere the authority is used, and nowhere else."""
    on = {p[len(ETC) + 14:-5] for p in files if p.startswith(ETC + "/snippets/crl-") and p.endswith(".conf") and files[p]}
    on = {i for i in on if settings(files, i)["on"]}
    out = {}
    for p, t in files.items():
        if not t or not _web(p) or "ssl_client_certificate" not in t and "snippets/crl-" not in t:
            continue
        def put(m):
            c = CA.fullmatch(m[3])
            return m[0] + (f"\n{m[1]}include snippets/crl-{c[1]}.conf;" if c and c[1] in on else "")
        n = ASKS.sub(put, OURS.sub("", t))
        if n != t:
            out[p] = n
    return out


def forget(files: dict) -> dict:
    """Changes that make browsers show their certificates again. A session of TLS goes on for an hour without them, so a certificate revoked
    in the meantime would still get in. Sessions live in shared memory, and a new name of it starts empty."""
    out = {}
    for p, t in files.items():
        if t and _web(p) and "ssl_session_cache" in t:
            n = CACHE.sub(lambda m: f"{m[1]}{m[2]}_r{int(m[3] or 0) % 999 + 1}", t)
            if n != t:
                out[p] = n
    return out


# ------------------------------------------------------------------- lists

def _tlv(b: bytes, i: int = 0) -> tuple[int, int, int]:
    """(tag, start of the content, its end)"""
    need(i + 2 <= len(b), "this is not a list of revoked certificates")
    tag, n, i = b[i], b[i + 1], i + 2
    if n & 128:
        k = n & 127
        need(0 < k <= 4 and i + k <= len(b), "this is not a list of revoked certificates")
        n, i = int.from_bytes(b[i:i + k], "big"), i + k
    need(i + n <= len(b), "this is not a list of revoked certificates")
    return tag, i, i + n


def _items(b: bytes) -> list[tuple[int, bytes, bytes]]:
    """Every part of a sequence: (tag, content, whole)"""
    out, i = [], 0
    while i < len(b):
        tag, a, z = _tlv(b, i)
        out.append((tag, b[a:z], b[i:z]))
        i = z
    return out


def _when(tag: int, b: bytes) -> int:
    t = b.decode("ascii", "replace")
    try:
        return int(datetime.strptime(t, "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        raise CrlError("this is not a list of revoked certificates") from None


NUMBER, DELTA, FRESH, POINTS = b"\x55\x1d\x14", b"\x55\x1d\x1b", b"\x55\x1d\x2e", b"\x55\x1d\x1f"
COMMON, TURN = b"\x55\x04\x03", b"\x2b\x06\x01\x04\x01\x82\x37\x15\x01"          # the name of an authority, how many times Windows renewed it


def _extensions(b: bytes) -> dict:
    out = {}
    for _, e, _ in _items(_items(b)[0][1]):
        l = _items(e)
        out[l[0][1]] = l[-1][1]
    return out


def parse(der: bytes) -> dict:
    """issuer: its name as bytes; from, to: validity; n: how many certificates are revoked; digest changes with them; fresh: small lists are issued between the full ones."""
    tag, a, z = _tlv(der)
    need(tag == 0x30 and z == len(der), "this is not a list of revoked certificates")
    whole = _items(der[a:z])
    need(len(whole) == 3 and whole[0][0] == 0x30, "this is not a list of revoked certificates")
    l = _items(whole[0][1])
    if l and l[0][0] == 2:
        l = l[1:]
    need(len(l) >= 3 and l[0][0] == 0x30 and l[1][0] == 0x30 and l[2][0] in (0x17, 0x18), "this is not a list of revoked certificates")
    o = {"issuer": l[1][2], "from": _when(l[2][0], l[2][1]), "to": 0, "n": 0, "number": 0, "delta": False, "fresh": False, "digest": hashlib.sha256(b"").hexdigest()}
    for tag, b, _ in l[3:]:
        if tag in (0x17, 0x18):
            o["to"] = _when(tag, b)
        elif tag == 0x30:
            o["n"] = len(_items(b))
            o["digest"] = hashlib.sha256(b).hexdigest()
        elif tag == 0xA0:
            e = _extensions(b)
            o.update(delta=DELTA in e, fresh=FRESH in e, number=int.from_bytes(_items(e[NUMBER])[0][1], "big") if NUMBER in e else 0)
    return o


def lists(data: bytes) -> list[bytes]:
    """Every list in a file: text with one or more of them, the binary form, or Base64 alone."""
    need(len(data) <= MOST, "the file is too large")
    if b"-----BEGIN" in data:
        return [base64.b64decode(re.sub(rb"\s", b"", m)) for m in PEM.findall(data)]
    if re.fullmatch(rb"[A-Za-z0-9+/=\s]{60,}", data):
        try:
            data = base64.b64decode(re.sub(rb"\s", b"", data), validate=True)
        except ValueError:
            return []
    return [data] if data[:1] == b"\x30" else []


def pem(der: bytes) -> str:
    return "-----BEGIN X509 CRL-----\n" + base64.encodebytes(der).decode() + "-----END X509 CRL-----\n"


def _cert(pem_: str) -> dict:
    """Names, and addresses of lists that a certificate mentions: {subject, issuer, urls}"""
    b = base64.b64decode(re.sub(r"-----[^-]+-----|\s", "", pem_))
    try:
        tag, a, z = _tlv(b)
        l = _items(_items(b[a:z])[0][1])
        l = l[1:] if l[0][0] == 0xA0 else l                      # the version
        e = next((_extensions(x[1]) for x in l if x[0] == 0xA3), {})
        urls: list = []
        def walk(x: bytes) -> None:
            for tag, c, _ in _items(x):
                if tag == 0x86:
                    urls.append(c.decode("utf-8", "replace"))
                elif tag in (0x30, 0xA0):
                    walk(c)
        if POINTS in e:
            walk(e[POINTS])
        return {"issuer": l[2][2], "subject": l[4][2], "urls": [u for u in urls if address(u)], "name": _name(l[4][1]), "turn": int.from_bytes(_items(e[TURN])[0][1], "big") >> 16 if TURN in e else 0}
    except (CrlError, IndexError):
        raise CrlError("the certificate cannot be read") from None


def _name(subject: bytes) -> str:
    out = ""
    for _, rdn, _ in _items(subject):
        for _, a, _ in _items(rdn):
            k, v = _items(a)[:2]
            if k[1] == COMMON:
                out = v[1].decode("utf-16-be" if v[0] == 0x1E else "utf-8", "replace")
    return out


def said(cert: str) -> tuple[str, list]:
    """What a certificate says about the list of who issued it: (mark of the issuer, addresses)"""
    c = _cert(cert)
    return mark(c["issuer"]), c["urls"][:10]


def mark(name: bytes) -> str:
    return hashlib.sha256(name).hexdigest()


def guesses(ca: list[dict], x: dict) -> list[str]:
    """Where the list of a certificate could be when nothing says it: beside the lists of the others, under its own name, as authorities of Windows do it.
    A wrong guess does no harm, a list is used only when the authority signed it."""
    out = []
    for y in ca:
        for u in y["suggest"] if y is not x and y["name"] and x["name"] else []:
            p = u.rsplit("/", 1)
            if not u.startswith("http") or len(p) < 2 or y["name"] not in unquote(p[1]):
                continue
            for k in dict.fromkeys((x["turn"], 0, 1, 2)):
                out.append(p[0] + "/" + quote(re.sub(re.escape(y["name"]) + r"(\(\d+\))?", lambda _: x["name"] + (f"({k})" if k else ""), unquote(p[1]), count=1), safe="()+,"))
    return [u for u in dict.fromkeys(out) if address(u)]


def place(d: str) -> str:
    """The address of a list stored in a directory."""
    return "ldap:///" + quote(d, safe="=,") + "?certificateRevocationList?base?objectClass=cRLDistributionPoint"


def address(u: str) -> str:
    """Where a list can be downloaded: http, https or ldap, otherwise nothing."""
    u = str(u or "").strip()
    try:
        p = urlsplit(u)
        if len(u) > 1000 or re.search(r"[\x00-\x20\x7f]", u if p.scheme != "ldap" else u.replace(" ", "")):
            return ""
        if p.scheme in ("http", "https"):
            return u if p.hostname and not p.username and (p.port or 1) else ""
        return u if p.scheme == "ldap" and dn(u) else ""
    except ValueError:
        return ""


def dn(u: str) -> str:
    return unquote(u.split("://", 1)[1].split("?", 1)[0].split("/", 1)[-1]).strip() if "=" in u.split("?", 1)[0] else ""


def parts(ca: str) -> list[dict]:
    """Certificates of an authority: {pem, sha, subject, suggest}. suggest: addresses of its own list, written in certificates that it issued."""
    l = [{"pem": c, "sha": hashlib.sha256(ssl_der(c)).hexdigest(), **_cert(c)} for c in CERT.findall(ca)]
    for x in l:
        x["suggest"] = list(dict.fromkeys(u for y in l if y["issuer"] == x["subject"] for u in y["urls"]))
    return l


def ssl_der(c: str) -> bytes:
    return base64.b64decode(re.sub(r"-----[^-]+-----|\s", "", c))


def _openssl(*a: str, data: bytes) -> str:
    try:
        r = subprocess.run(["openssl", *a], input=data, capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (r.stdout + r.stderr).decode("utf-8", "replace")


def signed(der: bytes, ca: str) -> bool:
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(ca + "\n")
        f.flush()
        return "verify OK" in _openssl("crl", "-noout", "-CAfile", f.name, data=pem(der).encode())


def choose(data: bytes, x: dict, now: float | None = None, have: bytes | None = None) -> bytes:
    """The list of one certificate of an authority from downloaded data. It has to be signed by it, so an attacker on the way changes nothing."""
    now, why = time.time() if now is None else now, "this is not a list of revoked certificates"
    for d in lists(data):
        try:
            o = parse(d)
        except CrlError:
            continue
        if o["issuer"] != x["subject"] or not signed(d, x["pem"]):
            why = "the list was issued by another authority"
        elif o["delta"]:
            why = "this is only a list of changes (delta), the full one is needed"
        elif not o["to"] or o["to"] <= now:
            why = "the list is outdated"
        elif o["from"] > now + 300:
            why = "the list is not valid yet, check the clock of the server"
        elif have and parse(have)["from"] > o["from"]:
            why = "the list is older than the one in use"
        else:
            return d
    raise CrlError(why)


def stored(t: str, ca: list[dict]) -> dict:
    """{sha: list} of those in the file that belong to certificates of the authority."""
    out: dict = {}
    for d in lists(t.encode()) if t else []:
        try:
            o = parse(d)
        except CrlError:
            continue
        for x in ca:
            if x["sha"] not in out and o["issuer"] == x["subject"] and signed(d, x["pem"]):
                out[x["sha"]] = d
    return out


def check(cert: str, ca: str, crl: str) -> str:
    """What nginx would say about one certificate: good, revoked, or another reason."""
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as a, tempfile.NamedTemporaryFile("w", suffix=".pem") as b:
        a.write(ca + "\n")
        b.write(crl)
        a.flush()
        b.flush()
        t = _openssl("verify", "-no-CApath", "-no-CAstore", "-crl_check_all", "-CAfile", a.name, "-CRLfile", b.name, data=cert.encode())
    if "certificate revoked" in t:
        return "revoked"
    if re.search(r"(?m): OK$", t):
        return "good"
    return "foreign" if re.search(r"unable to get (local )?issuer|self.signed", t) else "expired" if "certificate has expired" in t else "unknown"


def clean(a: dict, ca: list[dict], ways: list) -> dict:
    """Settings from the web."""
    need(a.get("stale", "refuse") in ("refuse", "skip"), "unknown setting")
    src = {}
    for x in ca:
        s = (a.get("src") or {}).get(x["sha"]) or {}
        u, via = str(s.get("url") or "").strip(), str(s.get("via") or "")
        need(not u or address(u), "the address of a list starts with http://, https:// or ldap:///")
        need(not u.startswith("ldap:") or via in ways, "choose the directory from which the list is read")
        if u:
            src[x["sha"]] = {"url": u, **({"via": via} if u.startswith("ldap:") else {})}
    return {"on": bool(a.get("on")), "stale": a.get("stale", "refuse"), "src": src}
