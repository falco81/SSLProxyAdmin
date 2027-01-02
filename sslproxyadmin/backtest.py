"""A real request to a backend, made the same way as nginx makes it, with an explanation of what is wrong.

Nothing is changed and the page itself is not returned, only its code, a few headers and the title.
"""
from __future__ import annotations

import html
import ipaddress
import os
import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from .ngx import ModelError

CONNECT, ANSWER, MOST = 5, 15, 8
# nginx refuses an answer with these headers twice; others it only ignores
ONCE = ("content-length", "transfer-encoding")


def covers(pattern: str, host: str) -> bool:
    """The name of a certificate against a host, one level for an asterisk, as OpenSSL does it in nginx."""
    p, h = pattern.lower().rstrip("."), host.lower().rstrip(".")
    return p == h or p.startswith("*.") and "." in h and h.split(".", 1)[1] == p[2:] and h.split(".", 1)[0] != ""


def connect(addr: tuple, wait: float, bind: dict | None = None):
    """create_connection from a chosen address. bind: {4: address, 6: address}, a missing one leaves it to the system."""
    if not bind:
        return socket.create_connection(addr[:2], wait)
    last = None
    for fam, _, _, _, a in socket.getaddrinfo(*addr[:2], type=socket.SOCK_STREAM):
        v = bind.get(6 if fam == socket.AF_INET6 else 4)
        try:
            return socket.create_connection(a[:2], wait, (v, 0) if v else None)
        except OSError as e:
            last = e
    raise last or OSError("no address")


def is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def better_name(names: list, target: str, host: str) -> str:
    """A name that the certificate would pass with."""
    if not is_ip(target) and any(covers(n, target) for n in names):
        return target
    plain = [n for n in names if not n.startswith("*.") and not is_ip(n)]
    if plain:
        return plain[0]
    wild = [n for n in names if n.startswith("*.")]
    return host.split(".")[0] + wild[0][1:] if wild else ""


def uri(target: str, loc: str, mod: str, path: str) -> str:
    """The address that the backend gets: a path in the target replaces the path of the location."""
    u = urlsplit(target)
    if u.path and mod not in ("~", "~*") and path.startswith(loc):
        return u.path + path[len(loc):] or "/"
    return path


def resolve(host: str, port: int) -> tuple[list, int, str]:
    t = time.monotonic()
    try:
        l = list(dict.fromkeys(x[4][0] for x in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
        return [(a, port) for a in l], int((time.monotonic() - t) * 1000), ""
    except OSError as e:
        return [], int((time.monotonic() - t) * 1000), str(e.strerror or e)


ALERT = re.compile(r"(?i)certificate.required|alert.(?:bad|unknown|unsupported|certificate|no)[ _](?:certificate|ca|expired|revoked|unknown)")   # the server wants another client certificate


def context(ca: str | None, out: dict | None = None) -> ssl.SSLContext:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.verify_mode = ssl.CERT_REQUIRED if ca else ssl.CERT_NONE
    if ca:
        c.load_verify_locations(ca)
    offer(c, out or {})
    return c


def offer(c: ssl.SSLContext, out: dict) -> None:
    """The client certificate, versions and ciphers of a connection to a server, the same as nginx has."""
    try:
        c.set_ciphers(out.get("ciphers") or "DEFAULT")
    except ssl.SSLError:
        raise ModelError("OpenSSL does not know any of these ciphers") from None
    if out.get("protocols"):
        c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1_3 if out["protocols"] == "TLSv1.3" else ssl.TLSVersion.TLSv1_2
    if out.get("cert"):
        try:
            c.load_cert_chain(out["cert"], out["key"])
        except (OSError, ssl.SSLError):
            raise ModelError("the certificate for the server cannot be used, its file or key is wrong") from None


def _request(s, o: dict) -> dict:
    """Sends the request and reads the headers and the start of the page."""
    h = {"Host": o["host"], "X-Real-IP": "127.0.0.1", "X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https", "X-Forwarded-Host": o["host"],
         "User-Agent": o["agent"], "Accept": "*/*", "Connection": "close"}
    t = time.monotonic()
    s.settimeout(ANSWER)
    s.sendall((f"GET {o['uri']} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode("ascii"))
    b, ms = b"", 0
    while time.monotonic() - t < ANSWER and len(b) < 1 << 18:
        end = re.search(rb"\r?\n\r?\n", b)
        if end and (len(b) > end.end() + 65536 or b"</title>" in b[end.end():].lower()):
            break
        try:
            x = s.recv(16384)
        except (socket.timeout, OSError):
            if not b:
                raise
            break
        if not x:
            break
        ms = ms or int((time.monotonic() - t) * 1000)
        b += x
    end = re.search(rb"\r?\n\r?\n", b)
    m = re.match(rb"HTTP/1\.[01] (\d{3})[ \r\n]", b)
    if not m or not end:
        return {"ms": ms, "bad": "empty" if not b else "http"}
    head = b[:end.start()].decode("latin-1").splitlines()
    hs = [(k.strip().lower(), v.strip()) for k, _, v in (l.partition(":") for l in head[1:])]
    g = lambda k: next((v for n, v in hs if n == k), "")
    ti = re.search(rb"<title[^>]*>(.*?)</title>", b[end.end():], re.S | re.I)
    return {"ms": ms, "code": int(m.group(1)), "size": end.end(), "type": g("content-type")[:100], "server": g("server")[:100], "location": g("location")[:500],
            "title": html.unescape(ti.group(1).decode("utf-8", "replace")).strip()[:120] if ti else "",
            "twice": [k for k in ONCE if sum(n == k for n, _ in hs) > 1], "ask": bool(re.search(rb"No required SSL certificate|SSL certificate error", b[end.end():])), "tls": bool(re.search(rb"HTTPS port|SSL-enabled|TLS-enabled|HTTP request to an HTTPS", b[end.end():])), "both": all(any(n == k for n, _ in hs) for k in ONCE)}


def one(addr: tuple, o: dict) -> dict:
    """Everything about one address. o: https, host, name (checked and sent in TLS), verify, ca, uri, agent, buffer, info (reads a certificate)."""
    r: dict = {"addr": f"[{addr[0]}]:{addr[1]}" if ":" in addr[0] else f"{addr[0]}:{addr[1]}", "ip": addr[0], "level": "ok", "steps": [], "problems": []}

    def step(k, state, ms=0, **x):
        r["steps"].append({"k": k, "state": state, "ms": ms, **x})

    def problem(code, level, step, fixes=(), **x):
        r["problems"].append({"code": code, "level": level, "step": step, "fixes": list(fixes), "args": x})
        if level == "bad" or level == "warn" and r["level"] == "ok":
            r["level"] = level
    t = time.monotonic()
    ms = lambda: int((time.monotonic() - t) * 1000)
    try:
        s = connect(addr, CONNECT, o.get("bind"))
    except OSError as e:
        why = "timeout" if isinstance(e, socket.timeout) or e.errno in (110,) else "refused" if isinstance(e, ConnectionRefusedError) else "unreachable"
        step("connect", "bad", ms(), error=str(e.strerror or e))
        problem(why, "bad", "connect", port=addr[1])
        return r
    try:
        step("connect", "ok", ms())
        if o["https"]:
            t = time.monotonic()
            try:
                s = context(None, o.get("out")).wrap_socket(s, server_hostname=None if is_ip(o["name"]) else o["name"])
            except (OSError, ValueError) as e:
                step("tls", "bad", ms(), error=str(getattr(e, "reason", None) or e)[:200])
                plain = "WRONG_VERSION_NUMBER" in str(e) or "HTTP_REQUEST" in str(e)
                problem("plain" if plain else "need_cert" if ALERT.search(str(e)) else "tls", "bad", "tls", [{"do": "scheme", "v": "http"}] if plain else [], have=bool((o.get("out") or {}).get("cert")), e=str(getattr(e, "reason", None) or e)[:200])
                return r
            step("tls", "ok", ms(), proto=s.version(), cipher=s.cipher()[0])
            _cert(addr, s, o, step, problem)
        t = time.monotonic()
        try:
            p = _request(s, o)
        except OSError as e:
            slow = isinstance(e, socket.timeout)
            step("page", "bad", ms(), error=str(e.strerror or e)[:200])
            problem("need_cert" if ALERT.search(str(e)) else "silent" if slow else "closed", "bad", "page", n=ANSWER, have=bool((o.get("out") or {}).get("cert")))
            return r
        _page(p, o, step, problem)
        if p.get("ask"):
            r["problems"] = [x for x in r["problems"] if x["step"] != "page"]
            problem("need_cert", "bad", "page", have=bool((o.get("out") or {}).get("cert")))
    finally:
        s.close()
    return r


def _cert(addr, s, o, step, problem):
    t = time.monotonic()
    c = o["info"](ssl.DER_cert_to_PEM_cert(s.getpeercert(True)))
    err = ""
    try:
        with connect(addr, CONNECT, o.get("bind")) as x, context(o["ca"], o.get("out")).wrap_socket(x, server_hostname=None if is_ip(o["name"]) else o["name"]):
            pass
    except ssl.SSLCertVerificationError as e:
        err = "expired" if e.verify_code == 10 else "self" if e.verify_code in (18, 19, 20, 21) else e.verify_message
    except OSError as e:
        err = str(e.strerror or e)
    names = c.get("names") or ([m.group(1)] if (m := re.search(r"CN=([^,]+)", c.get("subject", ""))) else [])
    match = any(covers(n, o["name"]) for n in names)
    good = match and not err
    step("cert", "ok" if good else "bad" if o["verify"] else "off", int((time.monotonic() - t) * 1000), names=names[:12], issuer=c.get("issuer", ""), to=c.get("to", 0), match=match, trust=err or "ok", name=o["name"], checked=o["verify"])
    off = {"do": "verify", "v": False}
    if not o["verify"]:
        if good:
            problem("could_verify", "tip", "cert", [{"do": "verify", "v": True}])
        return
    if err:
        problem("cert_" + err if err in ("expired", "self") else "cert_other", "bad", "cert", [off], e=err)
    elif not match:
        n = better_name(names, o["target"], o["host"])
        problem("cert_name", "bad", "cert", ([{"do": "ssl_name", "v": n}] if n else []) + [off], name=o["name"], names=", ".join(names[:4]))


def _page(p, o, step, problem):
    if p.get("bad"):
        step("page", "bad", p["ms"])
        problem("closed" if p["bad"] == "empty" else "not_http", "bad", "page")
        return
    c, bad = p["code"], []
    if p["size"] > o["buffer"]:
        bad.append(("big", dict(n=round(p["size"] / 1024), m=o["buffer"] // 1024)))
    if p["twice"] or p["both"]:
        bad.append(("twice", dict(h=", ".join(p["twice"] or ONCE))))
    for code, x in bad:
        problem(code, "bad", "page", **x)
    if c == 400 and not o["https"] and p["tls"]:
        problem("need_https", "bad", "page", [{"do": "scheme", "v": "https"}])
    elif c >= 500:
        problem("behind" if c in (502, 503, 504) else "own_5xx", "bad", "page", c=c)
    elif c == 421:
        problem("misdirected", "bad", "page", [{"do": "ssl_name", "v": ""}] if o["name"] != o["host"] else [], name=o["name"], host=o["host"])
    elif c == 404:
        problem("missing", "warn", "page", u=o["uri"])
    elif c == 403:
        problem("forbidden", "warn", "page", u=o["uri"])
    elif c == 405:
        problem("method", "tip", "page")
    elif c == 400:
        problem("refuses", "warn", "page", host=o["host"])
    elif c in (301, 302, 303, 307, 308):
        u = urlsplit(p["location"])
        if u.hostname and u.hostname != o["host"]:
            problem("elsewhere", "warn", "page", h=u.hostname)
        elif u.scheme in ("", "https") and (u.path or "/") + ("?" + u.query if u.query else "") == o["path"]:
            problem("loop", "bad", "page", u=p["location"])
    if p["ms"] > 3000:
        problem("slow", "warn", "page", n=p["ms"])
    state = "bad" if bad or c >= 500 or c == 421 or c == 400 and p["tls"] else "warn" if c in (400, 403, 404) or p["ms"] > 3000 else "ok"
    step("page", state, p["ms"], **{k: p[k] for k in ("code", "size", "type", "server", "location", "title")}, uri=o["uri"])


def run(target: str, o: dict, group: list | None = None) -> dict:
    """target: checked address of the backend. group: servers of a group with this name instead of DNS."""
    u = urlsplit(target)
    port = u.port or (443 if u.scheme == "https" else 80)
    out: dict = {"host": u.hostname, "port": port, "https": u.scheme == "https", "name": o["name"], "level": "ok", "problems": [], "dns": None, "targets": []}
    of: dict = {}                                                # address -> server of the group
    if group is not None:
        addrs = []
        for g in group:
            h, _, p = g.rpartition(":")
            l = [(h[1:-1], int(p))] if h.startswith("[") else [(h, int(p))] if is_ip(h) else resolve(h, int(p))[0]
            addrs += l
            of.update({a: g for a in l})
    elif is_ip(u.hostname):
        addrs = [(u.hostname, port)]
    else:
        addrs, ms, err = resolve(u.hostname, port)
        out["dns"] = {"ms": ms, "state": "ok" if addrs else "bad", "error": err}
        if ms > 1000 and addrs:
            out["dns"]["state"] = "warn"
            out["problems"].append({"code": "dns_slow", "level": "warn", "step": "dns", "fixes": [], "args": {"n": ms}})
    if not addrs:
        out["level"] = "bad"
        out["problems"].append({"code": "dns" if group is None else "group_empty", "level": "bad", "step": "dns", "fixes": [], "args": {"h": u.hostname}})
        return out
    o = {**o, "https": out["https"], "target": u.hostname}
    with ThreadPoolExecutor(MOST) as ex:
        out["targets"] = [{**x, "server": of.get(a, f"{u.hostname if not is_ip(u.hostname) or ':' not in u.hostname else '[' + u.hostname + ']'}:{port}")} for a, x in zip(addrs, ex.map(lambda a: one(a, o), addrs[:MOST]))]
    alive = [x for x in out["targets"] if x["steps"][0]["state"] == "ok"]
    dead = [x for x in out["targets"] if x not in alive]
    if alive and dead:
        for x in dead:                                           # nginx takes turns, so a part of requests waits for the next one
            x["level"] = "warn"
            x["problems"] = []
        ip = alive[0]["ip"]
        fix = [{"do": "target", "v": f"{u.scheme}://{'[' + ip + ']' if ':' in ip else ip}{':' + str(u.port) if u.port else ''}{u.path}"}] if group is None and len(alive) == 1 else []
        out["problems"].append({"code": "some_dead", "level": "warn", "step": "connect", "fixes": fix, "args": {"l": ", ".join(x["addr"] for x in dead)}})
    levels = [x["level"] for x in out["targets"]] + [p["level"] for p in out["problems"]]
    out["level"] = "bad" if any(x["level"] == "bad" for x in alive or dead) else "warn" if "warn" in levels else "ok"
    return out


# ------------------------------------------------ servers of published ports

WAIT = 1.5
STUN = b"\0\1\0\0\x21\x12\xa4\x42SSLProxyTest"
# what to send so that a UDP service has a reason to answer; to others an empty packet, which still shows a closed port
HELLO = {53: b"\x53\x50\1\0\0\1\0\0\0\0\0\0\0\0\2\0\1", 123: b"\x23" + bytes(47), 3478: STUN, 5349: STUN, 10000: STUN}


def ping(ip: str, wait: float = 0, bind: dict | None = None) -> int | None:
    """Milliseconds of an answer to ping, -1 without an answer, None when it cannot be asked."""
    v6, to = ":" in ip, ipaddress.ip_address(ip.split("%")[0])
    head = lambda c: struct.pack("!BBHHH", 128 if v6 else 8, 0, c, 0x5350, 1)
    body = b"SSLProxy" + os.urandom(8)                           # every question has its own mark: a raw socket can also get answers to others
    c = sum(struct.unpack("!12H", head(0) + body))
    c = (c >> 16) + (c & 0xffff)
    try:
        with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP) as s:
            if (bind or {}).get(6 if v6 else 4):
                s.bind((bind[6 if v6 else 4], 0))
            s.connect((ip, 0))
            s.send(head(~(c + (c >> 16)) & 0xffff) + body)
            t = time.monotonic()
            while time.monotonic() - t < (wait or WAIT):
                s.settimeout(max(.01, (wait or WAIT) - (time.monotonic() - t)))
                b, sender = s.recvfrom(2048)
                b = b if v6 else b[(b[0] & 15) * 4:]
                if b[:1] == (b"\x81" if v6 else b"\0") and b[8:24] == body and ipaddress.ip_address(sender[0].split("%")[0]) == to:
                    return int((time.monotonic() - t) * 1000)
    except PermissionError:
        return None
    except OSError:
        pass
    return -1


def _why(e: OSError) -> str:
    return "timeout" if isinstance(e, socket.timeout) or e.errno == 110 else "refused" if isinstance(e, ConnectionRefusedError) else "unreachable"


def _secure(s, name: str, info, out=None) -> dict:
    """Encryption with a service, without a check of the certificate, as nginx does it for ports."""
    c = context(None, out)
    with c.wrap_socket(s, server_hostname=name or None) as x:
        i = info(ssl.DER_cert_to_PEM_cert(x.getpeercert(True)))
        return {"proto": x.version(), "names": (i.get("names") or [])[:4], "to": i.get("to", 0)}


def _tcp(a: tuple, o: dict, step, problem) -> None:
    t = time.monotonic()
    ms = lambda: int((time.monotonic() - t) * 1000)
    try:
        s = connect(a, CONNECT, o.get("bind"))
    except OSError as e:
        step("connect", "bad", ms(), error=str(e.strerror or e))
        problem(_why(e), "bad", port=a[1])
        return
    with s:
        step("connect", "ok", ms())
        if o["pp"]:
            s.sendall(b"PROXY UNKNOWN\r\n")
        if o["tls"]:
            t = time.monotonic()
            try:
                step("tls", "ok", ms(), **_secure(s, "", o["info"], o.get("out")))
            except (OSError, ValueError) as e:
                e = str(getattr(e, "reason", None) or e)[:200]
                plain = "WRONG_VERSION_NUMBER" in e
                step("tls", "bad", ms(), error=e)
                problem("port_plain" if plain else "tls", "bad", [{"do": "tls_backend", "v": False}] if plain else [], e=e)
            return
        t, b = time.monotonic(), None
        s.settimeout(WAIT)
        try:
            b = s.recv(256)
        except socket.timeout:
            pass
        except OSError:
            b = b""
        if b:
            text = re.sub(r"[^ -~]+", " ", b.split(b"\n")[0].decode("latin-1")).strip()
            step("answer", "ok", ms(), text=text[:80] if len(text) > 3 else "")
            return
        if b == b"":
            step("answer", "warn", ms())
            problem("port_closes", "warn")
            return
    try:                                                         # many services wait for the visitor, some of them for encryption
        with connect(a, CONNECT, o.get("bind")) as s:
            s.settimeout(WAIT)
            if o["pp"]:
                s.sendall(b"PROXY UNKNOWN\r\n")
            step("answer", "ok", ms(), tls=_secure(s, o["name"], o["info"]))
    except (OSError, ValueError):
        step("answer", "ok", 0, waits=True)


def _udp(a: tuple, o: dict, step, problem) -> None:
    bind = o.get("bind") or {}
    p = ping(a[0], bind=bind)
    on = p is not None and p >= 0
    if p is not None:                                            # only a help: a server may refuse ping on purpose
        step("ping", "ok" if on else "off", max(p, 0))
    t = time.monotonic()
    ms = lambda: int((time.monotonic() - t) * 1000)
    try:
        with socket.socket(socket.AF_INET6 if ":" in a[0] else socket.AF_INET, socket.SOCK_DGRAM) as s:
            if bind.get(6 if ":" in a[0] else 4):
                s.bind((bind[6 if ":" in a[0] else 4], 0))
            s.connect(a)
            for _ in range(2):
                s.send(HELLO.get(a[1], b""))
                s.settimeout(WAIT / 2)
                try:
                    step("answer", "ok", ms(), size=len(s.recv(2048)))
                    return
                except socket.timeout:
                    pass
    except OSError as e:
        step("answer", "bad", ms(), error=str(e.strerror or e))
        problem("udp_closed" if isinstance(e, ConnectionRefusedError) else "unreachable", "bad", port=a[1])
        return
    step("answer", "ok", 0, silent=True)
    problem("udp_silent" if on else "udp_unknown", "tip", port=a[1])


def _port(a: tuple, server: str, dns: dict | None, o: dict) -> dict:
    r: dict = {"server": server, "addr": f"[{a[0]}]:{a[1]}" if ":" in a[0] else f"{a[0]}:{a[1]}", "level": "ok", "steps": [{"k": "dns", **dns}] if dns else [], "problems": []}

    def problem(code, level, fixes=(), **x):
        r["problems"].append({"code": code, "level": level, "fixes": list(fixes), "args": x})
        if level == "bad" or level == "warn" and r["level"] == "ok":
            r["level"] = level
    (_udp if o["proto"] == "udp" else _tcp)(a, o, lambda k, state, ms=0, **x: r["steps"].append({"k": k, "state": state, "ms": ms, **x}), problem)
    return r


def ports(servers: list, o: dict) -> dict:
    """servers: checked addresses with ports. o: proto, tls, pp (PROXY protocol), name (for encryption), info (reads a certificate)."""
    jobs, out = [], []
    for s in servers:
        h, _, p = s.rpartition(":")
        h = h.strip("[]")
        if is_ip(h):
            jobs.append(((h, int(p)), s, None))
            continue
        l, ms, err = resolve(h, int(p))
        jobs += [(a, s, {"state": "ok", "ms": ms}) for a in l]
        if not l:
            out.append({"server": s, "addr": s, "level": "bad", "steps": [{"k": "dns", "state": "bad", "ms": ms, "error": err}], "problems": [{"code": "dns", "level": "bad", "fixes": [], "args": {"h": h}}]})
    with ThreadPoolExecutor(MOST) as x:
        out += x.map(lambda j: _port(*j, o), jobs[:MOST])
    bad = sum(t["level"] == "bad" for t in out)
    return {"proto": o["proto"], "tls": o["tls"], "targets": out, "level": "bad" if bad == len(out) else "warn" if bad or any(t["level"] == "warn" for t in out) else "ok"}
