"""Active monitors of groups of servers: regular checks with a chosen request and expected answer.

The settings of a monitor are a comment in its group, so they live in /etc/nginx with everything else. A server that fails
gets `down` there and comes back when it works again. A group never loses its last server: when all fail, all stay in use.
"""
from __future__ import annotations

import collections
import contextlib
import http.client
import json
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from . import backtest, balance, model
from . import vip
from .model import CERT_FILE, NAME, OUT_PROTOCOLS, ModelError, _num, need

TYPES = ("http", "https", "tcp", "udp", "ping")
METHODS = ("GET", "HEAD", "POST", "OPTIONS")
DEFAULT = {"type": "http", "method": "GET", "path": "/", "host": "", "headers": [], "body": "", "codes": "200-399", "has": "", "hasnt": "", "verify": False, "tls": False, "cert": "", "key": "", "protocols": "", "ciphers": "", "days": 0, "port": "", "send": "", "expect": "", "pp": False,
           "interval": 10, "timeout": 5, "fall": 3, "rise": 2, "act": True}
TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}")
READ = 256 << 10


def codes(s: str) -> list[tuple[int, int]]:
    out = []
    for x in str(s).replace(",", " ").split():
        m = re.fullmatch(r"([1-5]\d\d)(?:-([1-5]\d\d))?", x)
        need(m and int(m[1]) <= int(m[2] or m[1]), "enter codes like 200-399 or 200, 401")
        out.append((int(m[1]), int(m[2] or m[1])))
    need(out, "enter codes like 200-399 or 200, 401")
    return out


def raw(s: str) -> bytes:
    """Text with \\r, \\n, \\t, \\0, \\xNN for data that cannot be typed."""
    def one(m):
        x = m[1]
        return {"r": "\r", "n": "\n", "t": "\t", "0": "\0", "\\": "\\"}.get(x) or chr(int(x[1:], 16))
    need(not re.search(r"(?<!\\)(?:\\\\)*\\(?![rnt0\\]|x[0-9a-fA-F]{2})", s), "after a backslash there can be r, n, t, 0, \\ or x with two digits")
    b = b""
    for k, part in enumerate(re.split(r"\\([rnt0\\]|x[0-9a-fA-F]{2})", s)):
        b += one([0, part]).encode("latin-1") if k % 2 else part.encode()
    return b


def _probe(d: dict) -> dict:
    """What one check asks for and expects, without what its kind does not use."""
    need(isinstance(d, dict), "wrong request")
    o = {**DEFAULT, **{k: v for k, v in d.items() if k in DEFAULT and v is not None}}
    need(o["type"] in TYPES, "unknown kind of a check")
    web = o["type"] in ("http", "https")
    text = lambda k, n: str(o[k])[:n + 1]
    for k, n in (("path", 1000), ("body", 4000), ("has", 300), ("hasnt", 300), ("send", 1000), ("expect", 300)):
        need(len(text(k, n)) <= n, "a text of the check is too long")
        o[k] = str(o[k])
    r = {"type": o["type"]}
    if web:
        need(o["method"] in METHODS, "unknown method of a request")
        need(re.fullmatch(r"/[!-~]*", o["path"]), "the address starts with a slash and has no spaces")
        host = str(o["host"]).strip().lower()
        need(not host or NAME.fullmatch(host), f"{host} is not a host name")
        hs = []
        for h in o["headers"][:20] if isinstance(o["headers"], list) else []:
            n, v = str(h[0]).strip(), str(h[1]).strip()
            if n or v:
                need(TOKEN.fullmatch(n) and len(v) <= 1000 and v.isprintable() and v.isascii(), "a header has a name without spaces and a value on one line")
                need(n.lower() not in ("host", "content-length", "transfer-encoding", "connection"), f"the header {n} is set by the check itself")
                hs.append([n, v])
        codes(o["codes"])
        r.update(method=o["method"], path=o["path"], host=host, headers=hs, codes=str(o["codes"]).strip(), has=o["has"] if o["method"] != "HEAD" else "", hasnt=o["hasnt"] if o["method"] != "HEAD" else "")
        if o["method"] == "POST":
            r["body"] = o["body"]
    elif o["type"] in ("tcp", "udp"):
        raw(o["send"]), raw(o["expect"])
        r.update(send=o["send"], expect=o["expect"])
        if o["type"] == "tcp" and o["tls"]:
            host = str(o["host"]).strip().lower()
            need(not host or NAME.fullmatch(host), f"{host} is not a host name")
            r.update(tls=True, host=host)
    if r["type"] == "https" or r.get("tls"):
        r["verify"] = bool(o["verify"])
        if o["cert"]:
            need(CERT_FILE.fullmatch(str(o["cert"])) and CERT_FILE.fullmatch(str(o["key"])), "choose a certificate from the list")
            r.update(cert=o["cert"], key=o["key"])
        need(o["protocols"] in OUT_PROTOCOLS, "unknown versions of TLS")
        need(len(str(o["ciphers"])) <= 2000 and all(re.fullmatch(r"[A-Za-z0-9_-]{3,60}", x) for x in str(o["ciphers"]).split(":") if x), "wrong list of ciphers")
        r.update({k: o[k] for k in ("protocols", "ciphers") if o[k]})
        days = _num(o["days"] or 0, 0, 365, "the number of days")
        if days:
            r["days"] = days
    if o["type"] != "ping":
        r["port"] = str(_num(o["port"], 1, 65535, "the port")) if o["port"] not in ("", 0) else ""
    if o["type"] in ("http", "https", "tcp") and o["pp"]:
        r["pp"] = True
    return r


def clean(d: dict) -> dict:
    """Settings as they are kept: the check, more checks of the same server, and when a server goes out and returns."""
    r, o = _probe(d), {**DEFAULT, **{k: v for k, v in d.items() if k in DEFAULT and v is not None}}
    r.update(interval=_num(o["interval"], 2, 3600, "the interval"), timeout=_num(o["timeout"], 1, 60, "the time limit"), fall=_num(o["fall"], 1, 20, "the number of checks"), rise=_num(o["rise"], 1, 20, "the number of checks"), act=bool(o["act"]))
    more = d.get("more") or []
    need(isinstance(more, list) and len(more) <= 5, "a server can have at most 6 checks")
    if more:
        r["more"] = [_probe(x) for x in more]
        enough = _num(d.get("enough") or 0, 0, len(more) + 1, "the number of checks")
        if 0 < enough <= len(more):
            r["enough"] = enough
    for k, hi, what in (("idle", 3600, "the interval"), ("wait", 3600, "the time")):
        if d.get(k):
            r[k] = _num(d[k], 2 if k == "idle" else 1, hi, what)
    if d.get("manual"):
        r["manual"] = True
    if d.get("src"):                                             # empty: the address of the services that use the group
        need(d["src"] == "system" or vip.ID.fullmatch(str(d["src"])), "choose a virtual address from the list")
        r["src"] = str(d["src"])
    need(r["act"] or not r.get("manual"), "a return by hand needs checks that take broken servers out of use")
    return r


def watch(d) -> dict | None:
    """A check of one server of a website or of a port. Nobody can take its place, so the result is only shown."""
    return clean({**d, "act": False, "manual": False}) if d else None


expiry = None                                                    # reads when a certificate ends, set by the agent


def secure(s, m: dict, name: str, end: float):
    """Encryption with a server as the monitor wants it: who we are, which versions and ciphers, a certificate that does not end soon."""
    c, want = ssl.create_default_context(), [x for x in m.get("ciphers", "").split(":") if x]
    if not m["verify"]:
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    old = [x for x in want if not x.startswith("TLS_")]          # names of TLS 1.2, those of 1.3 cannot be offered one by one
    only = m.get("protocols") or ("TLSv1.3" if want and not old else "TLSv1.2" if want and len(old) == len(want) else "")
    backtest.offer(c, {"cert": m.get("cert"), "key": m.get("key"), "protocols": only, "ciphers": ":".join(old)})
    s.settimeout(_left(end))
    s = c.wrap_socket(s, server_hostname=name)
    try:
        if want and s.cipher()[0] not in want:
            raise Bad("cipher", got=s.cipher()[0])
        if m.get("days") and expiry:
            left = int((expiry(s.getpeercert(True)) - time.time()) // 86400)
            if left < m["days"]:
                raise Bad("expires", days=left)
    except Bad:
        s.close()
        raise
    return s


class Bad(Exception):
    """A check that did not pass: the reason and details."""
    def __init__(self, why, **more):
        super().__init__(why)
        self.d = {"why": why, **more}


def _left(end: float) -> float:
    n = end - time.monotonic()
    if n <= 0:
        raise Bad("timeout")
    return n


def _until(s, end: float, want: bytes, most=READ) -> bytes:
    """Reads until the wanted text comes, the server closes or the time is over."""
    b = b""
    while len(b) < most:
        try:
            s.settimeout(_left(end))
            x = s.recv(65536)
        except (Bad, socket.timeout):
            if b:
                break
            raise Bad("silent") from None
        if not x:
            break
        b += x
        if not want or want in b:
            break
    return b


def _web(s, m: dict, host: str, end: float) -> dict:
    body = m.get("body", "").encode()
    h = [f"{m['method']} {m['path']} HTTP/1.1", f"Host: {host}", "Connection: close"]
    have = {x[0].lower() for x in m["headers"]}
    h += [x for x in ("User-Agent: SSLProxyAdmin-monitor", "Accept: */*") if x.split(":")[0].lower() not in have] + [f"{a}: {b}" for a, b in m["headers"]]
    if m["method"] == "POST":
        h += ([] if "content-type" in have else ["Content-Type: application/x-www-form-urlencoded"]) + [f"Content-Length: {len(body)}"]
    s.settimeout(_left(end))
    s.sendall("\r\n".join(h).encode("latin-1") + b"\r\n\r\n" + body)
    r = http.client.HTTPResponse(s, method=m["method"])
    try:
        s.settimeout(_left(end))
        r.begin()
        if not any(a <= r.status <= b for a, b in codes(m["codes"])):
            if r.status == 400 and m["type"] == "https" and re.search(rb"No required SSL certificate|SSL certificate error", r.read1(4096)):
                raise Bad("need_cert")
            raise Bad("code", code=r.status)
        if m.get("has") or m.get("hasnt"):
            b = b""
            while len(b) < READ:
                s.settimeout(_left(end))
                x = r.read1(65536)
                if not x:
                    break
                b += x
            t = b.decode("utf-8", "replace")
            if m["has"] and m["has"] not in t:
                raise Bad("text", code=r.status)
            if m["hasnt"] and m["hasnt"] in t:
                raise Bad("forbidden", code=r.status)
        return {"code": r.status}
    except http.client.HTTPException:
        raise Bad("not_http") from None
    finally:
        r.close()


def check(addr: str, m: dict) -> dict:
    """The result for a server. With more checks it is good when all of them pass, or at least `enough`."""
    l = [m, *({**x, "timeout": m["timeout"], "bind": m.get("bind")} for x in m.get("more", []))]
    if len(l) == 1:
        return one(addr, m)
    with ThreadPoolExecutor(len(l)) as ex:
        rs = list(ex.map(lambda x: one(addr, x), l))
    good, ok = [r for r in rs if r["ok"]], sum(r["ok"] for r in rs) >= (m.get("enough") or len(l))
    return {**(good[0] if ok else next(r for r in rs if not r["ok"])), "ms": max(r["ms"] for r in rs), "checks": rs}


def into(r: dict, key: str, res: dict, code: str = "monitor") -> dict:
    """Puts results of active monitors into the test of servers. They decide: a server that does not pass is down in the test too.
    r: {targets, level}. key: what a target is known by. res: that value -> (settings, result of check())."""
    hit = False
    for t in r["targets"]:
        m, c = res.get(t.get(key)) or (None, None)
        if not m:
            continue
        one_by_one = list(zip([m, *m.get("more", [])], c.get("checks") or [c]))
        step = [{"k": "ping" if p["type"] == "ping" else "monitor", "state": "ok" if x["ok"] else "warn" if c["ok"] else "bad", "ms": x["ms"], "must": True,
                 "r": {k: v for k, v in x.items() if k != "checks"}, "m": {k: p.get(k, "") for k in ("type", "method", "host", "path", "expect", "port")}} for p, x in one_by_one]
        pings = [s for s in step if s["k"] == "ping"]
        old = [s for s in t["steps"] if not (pings and s["k"] == "ping")]
        at = 1 if old and old[0]["k"] == "dns" else 0
        t["steps"] = old[:at] + pings + old[at:] + [s for s in step if s["k"] != "ping"]
        quiet = [p for p in t["problems"] if p["code"] in ("udp_silent", "udp_unknown")]
        if c["ok"]:
            for p in quiet:
                if any(s["state"] == "ok" for s in step):
                    p["code"] = "udp_silent"
            continue
        hit = True
        t["level"] = "bad"
        t["problems"] = [p for p in t["problems"] if p not in quiet]
        for s in t["steps"]:
            if s.get("silent"):                                  # without an answer nobody knows whether the service runs
                s["state"] = "off"
        bad = next(s for s in step if s["state"] == "bad")
        t["problems"].append({"code": code, "level": "bad", "fixes": [], "args": {"type": bad["m"]["type"], "act": bool(m.get("act")), "r": bad["r"]}})
    if hit:
        r["level"] = "bad" if all(t["level"] == "bad" for t in r["targets"]) else "bad" if r["level"] == "bad" else "warn"
    return r


def refused(where: tuple, m: dict, name: str) -> dict | None:
    """Why a server closed an encrypted connection. Its message can be lost when our question crosses it, so now nothing is asked."""
    end = time.monotonic() + min(2, m["timeout"])
    with contextlib.suppress(Bad, ModelError, OSError):
        with backtest.connect(where[:2], _left(end), m.get("bind")) as s:
            if m.get("pp"):
                s.sendall(b"PROXY UNKNOWN\r\n")
            try:
                with secure(s, {**m, "days": 0}, name, end) as c:
                    c.settimeout(_left(end))
                    c.recv(1)
            except ssl.SSLError as e:
                if backtest.ALERT.search(str(e)):
                    return {"why": "need_cert", "got": str(e.reason or "").replace("_", " ").lower()[:80]}
    return None


def one(addr: str, m: dict) -> dict:
    """{ok, ms} and why it failed, code of the answer or the first words of a service."""
    t, end = time.monotonic(), time.monotonic() + m["timeout"]
    host, port = balance.SERVER.fullmatch(addr).groups()
    host, port = host.strip("[]"), int(m.get("port") or port)
    out = {}
    try:
        try:
            fam, _, _, _, where = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0]
        except OSError:
            raise Bad("dns") from None
        if m["type"] == "ping":
            r = backtest.ping(where[0], m["timeout"], m.get("bind"))
            if r is None or r < 0:
                raise Bad("silent")
        elif m["type"] == "udp":
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                own = (m.get("bind") or {}).get(6 if fam == socket.AF_INET6 else 4)
                if own:
                    s.bind((own, 0))
                s.connect(where)
                s.send(raw(m["send"]))
                b = _until(s, end, b"")
                if raw(m["expect"]) not in b:
                    raise Bad("text", got=_show(b))
                out["got"] = _show(b)
        else:
            with backtest.connect(where[:2], _left(end), m.get("bind")) as s:
                if m.get("pp"):
                    s.sendall(b"PROXY UNKNOWN\r\n")
                if m["type"] == "https" or m.get("tls"):
                    s = secure(s, m, m.get("host") or host, end)
                    out["tls"] = f"{s.version()} {s.cipher()[0]}"
                if m["type"] == "tcp":
                    if m["send"]:
                        s.sendall(raw(m["send"]))
                    if m["expect"]:
                        b = _until(s, end, raw(m["expect"]))
                        if raw(m["expect"]) not in b:
                            raise Bad("text" if b else "closed", got=_show(b))
                        out["got"] = _show(b)
                else:
                    out.update(_web(s, m, m["host"] or addr, end))
                if m["type"] == "https" or m.get("tls"):
                    s.close()
        out["ok"] = True
    except Bad as e:
        out = {"ok": False, **e.d}
    except ssl.SSLCertVerificationError as e:
        out = {"ok": False, "why": "cert", "got": str(e.verify_message)[:120]}
    except ModelError:
        out = {"ok": False, "why": "own_cert"}
    except ssl.SSLError as e:
        out = {"ok": False, "why": "need_cert" if backtest.ALERT.search(str(e)) else "tls", "got": str(e.reason or "").replace("_", " ").lower()[:80]}
    except OSError as e:
        out = {"ok": False, "why": "timeout" if isinstance(e, socket.timeout) else "closed" if isinstance(e, (ConnectionResetError, BrokenPipeError)) else backtest._why(e)}
        if out["why"] == "closed" and (m["type"] == "https" or m.get("tls")):
            out.update(refused(where, m, m.get("host") or host) or {})
    return {**out, "ms": int((time.monotonic() - t) * 1000)}


def _show(b: bytes) -> str:
    return "".join(c if c.isprintable() else " " for c in b[:80].decode("utf-8", "replace")).strip()


class Monitors:
    """Runs the checks and decides. files(): texts of nginx. put(changes, files): tries, writes and loads them, without a record in the history."""

    def __init__(self, files, put, keep=None):
        self.files, self.put, self.keep = files, put, keep or (lambda *r: None)    # keep(name, server, what happened, result): the log
        self.state: dict = {}                                    # (group, server) -> what is known
        self.events = collections.deque(maxlen=300)
        self.lock, self.pool = threading.Lock(), ThreadPoolExecutor(24, "monitor")
        self.error, self.next, self.seen, self.done, self.groups, self.bound, self.binds = "", 0.0, None, None, [], None, {}
        self.sites, self.ports, self.alone = [], [], []          # websites and ports that watch their own server

    def step(self) -> None:
        """Called every second."""
        now, f = time.monotonic(), self.files()
        mine = {p: t for p, t in f.items() if "#@ " in t and "upstream" in t or p in (balance.POOLS, balance.GROUPS, balance.SCOMMON) or p.startswith(balance.STREAM) or "#@ monitor " in t}
        if mine != self.seen:
            self.seen, self.groups = mine, balance.pools(f)
            self.sites = [s for s in model.sites(f) if s["enabled"] and any(l.get("monitor") for l in s["locations"])]
            self.ports = [p for p in balance.ports(f) if p["enabled"] and p.get("monitor")]
        if f is not self.bound:                                  # addresses for checks, the same as services have
            self.bound, t = f, vip.read(f)
            ps = [{**p, "uses": balance.port_groups(p)} for p in balance.ports(f)] if t["l"] else []
            self.binds = {g["name"]: vip.bind(vip.source(t, None, g["monitor"]["src"]) if g["monitor"].get("src") else vip.of_group(f, g["name"], ps)) for g in self.groups if g["monitor"]} if t["l"] else {}
            self.alone = single(f, self.sites, self.ports, t)
        want = {}
        for g in [*self.groups, *self.alone]:
            m = g["monitor"]
            if m and self.binds.get(g["name"]):
                m = {**m, "bind": self.binds[g["name"]]}
            for s in g["servers"] if m else []:
                k = (g["name"], s["addr"])
                want[k] = x = self.state.get(k)
                if not x or x["m"] != m:
                    x = want[k] = {"m": m, "ok": False if s["out"] else None, "streak": 0, "good": 0.0, "ready": False, "since": int(time.time()), "due": 0.0, "busy": False, "hist": collections.deque(maxlen=60), "url": s.get("url"), **({k2: x[k2] for k2 in ("ok", "since", "hist")} if x else {})}
                if x["due"] <= now and not x["busy"]:
                    x.update(busy=True, due=now + (m.get("idle") or m["interval"] if x["ok"] is False else m["interval"]))
                    self.pool.submit(self._one, k, x)
        with self.lock:
            self.state = want
        if now >= self.next:
            self.apply(f)

    def _one(self, k, x) -> None:
        try:
            r = check(k[1], x["m"])
        except Exception as e:                                   # noqa: BLE001
            r = {"ok": False, "why": "error", "got": str(e)[:120], "ms": 0}
        with self.lock:
            x["hist"].append([r["ok"], r["ms"]])
            x.update(at=int(time.time()), last=r, busy=False)
            if r["ok"] == x["ok"]:
                x.update(streak=0, good=0.0, ready=False)
                return
            m, now = x["m"], time.monotonic()
            x["streak"] += 1
            x["good"] = x["good"] or now
            if x["ok"] is None and r["ok"]:
                x.update(ok=True, streak=0, good=0.0, since=int(time.time()))
                self._log(k, "up", r)
            elif x["streak"] < (m["rise"] if r["ok"] else m["fall"]) or r["ok"] and now - x["good"] < m.get("wait", 0):
                if not r["ok"]:
                    self._log(k, "fail", r)
                return                                           # not enough yet
            elif r["ok"] and m.get("manual"):
                if not x["ready"]:
                    x["ready"] = True
                    self._say(k, {"ok": True, "why": "ready"})
            else:
                self._turn(k, x, r)

    def _turn(self, k, x, r) -> None:
        x.update(ok=r["ok"], streak=0, good=0.0, ready=False, since=int(time.time()))
        self._say(k, r)

    def back(self, group: str, addr: str) -> None:
        """A person returns a server that waits for it."""
        with self.lock:
            x = self.state.get((group, addr))
            need(x and x["ready"], "this server does not wait for a return")
            self._turn((group, addr), x, {"ok": True})
        self.next = 0.0

    def _log(self, k, act, r) -> None:
        """A website or a port is known by its name, so its server is written as it was asked. Servers of a group keep their own address."""
        m = self.state.get(k, {}).get("m")
        self.keep(k[0], seen(k[1], m) if m and k[0].startswith(("web:", "port:")) else k[1], act, r)

    def _say(self, k, r) -> None:
        self._log(k, "ready" if r.get("why") == "ready" else "up" if r["ok"] else "down", r)
        self.events.append({"t": int(time.time()), "group": k[0], "addr": k[1], **{a: r[a] for a in ("ok", "why", "code", "got") if a in r}})

    def apply(self, f: dict) -> None:
        with self.lock:
            want = {}
            for g in self.groups:
                if g["monitor"] and g["monitor"]["act"]:
                    want[g["name"]] = balance.plan(g["servers"], {s["addr"] for s in g["servers"] if (self.state.get((g["name"], s["addr"])) or {}).get("ok") is False}, g["least"])
        sig = (want, self.seen)
        if sig == self.done:
            return
        ch = balance.mark(f, want)
        new = balance.stream_groups({**f, **ch})
        if balance.SCOMMON in f and new != f.get(balance.GROUPS):
            ch[balance.GROUPS] = new                             # somebody changed a group in its file
        if not ch:
            self.error, self.done = "", sig
            return
        try:
            self.put(ch, f)
            self.error, self.next = "", time.monotonic() + 10    # loading nginx is not free, changes that come together are written together
        except Exception as e:                                   # noqa: BLE001
            self.error, self.next = str(e)[-500:], time.monotonic() + 60

    def seen_by(self) -> dict:
        """{address of a server as websites and ports know it: what its own checks found}; it says more than a mere connection."""
        out: dict = {}
        with self.lock:
            for x in self.state.values():
                if x.get("url") and x["ok"] is not None and out.get(x["url"], {}).get("ok") is not False:
                    r = x.get("last") or {}
                    out[x["url"]] = {"ok": x["ok"], "ms": r.get("ms", 0), "at": x.get("at") or 0, **({} if x["ok"] else {"error": str(r.get("why") or "no answer")})}
        return out

    def show(self) -> dict:
        with self.lock:
            out: dict = {}
            for (g, a), x in self.state.items():
                out.setdefault(g, {})[a] = {"ok": x["ok"], "since": x["since"], "at": x.get("at"), "last": x.get("last"), "ready": x["ready"], "hist": list(x["hist"])}
            return {"state": out, "error": self.error}


def seen(addr: str, m: dict) -> str:
    """The address that the checks really ask: with the port of the check, without a port for a ping or for checks of different ports."""
    host, port = balance.SERVER.fullmatch(addr).groups()
    ports = {"" if x.get("type") == "ping" else str(x.get("port") or port) for x in (m, *m.get("more", []))}
    one = ports.pop() if len(ports) == 1 else ""
    return f"{host}:{one}" if one else host.strip("[]")


def web_ports(m: dict) -> dict:
    """A service of UDP has no web page on its own port, so a page is asked for on the usual port of the same server."""
    one = lambda x: {**x, "port": {"http": 80, "https": 443}[x["type"]]} if x.get("type") in ("http", "https") and not x.get("port") else x
    return {**one(m), **({"more": [one(x) for x in m["more"]]} if m.get("more") else {})}


def single(f: dict, sites: list, ports: list, t: dict) -> list[dict]:
    """Websites and ports that watch their own server, in the shape of groups. Addresses for checks are those of the service."""
    bind = lambda m, vips, src: vip.bind(vip.source(t, vips, m.get("src") or src)) if t["l"] else {}
    out = []
    for s in sites:
        for l in s["locations"]:
            u = urlsplit(l["target"]) if l.get("monitor") else None
            if u and u.hostname:
                h = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
                m = {**l["monitor"], "bind": bind(l["monitor"], s["vips"], s["source"])}
                out.append({"name": f"web:{s['id']}:{l['mod']}{l['path']}", "monitor": m, "servers": [{"addr": f"{h}:{u.port or (443 if u.scheme == 'https' else 80)}", "out": "", "url": re.match(r"https?://[^/]+", l["target"], re.I)[0]}]})
    for p in ports:
        m = {**(web_ports(p["monitor"]) if p["proto"] == "udp" else p["monitor"]), "bind": bind(p["monitor"], p.get("vips"), p.get("src") or "")}
        out.append({"name": "port:" + p["id"], "monitor": m, "servers": [{"addr": a, "out": "", "url": "tcp://" + a} for a in dict.fromkeys(s["addr"] for s in balance.port_servers(p, {}) if not s.get("down"))]})
    return out


NOTE = re.compile(r"\n[ \t]*#@ monitor (\{[^\n]*\})[ \t]*(?=\n|$)")


def read(n) -> dict | None:
    """The check that is kept in a block of nginx."""
    for t in [*(x.pre for x in n.block), n.tail]:
        m = NOTE.search(t)
        if m:
            with contextlib.suppress(ValueError, ModelError):
                return watch(json.loads(m[1]))
    return None


def put(n, d) -> None:
    m = watch(d)
    if m == read(n):
        return
    for x in n.block:
        x.pre = NOTE.sub("", x.pre)
    n.tail = NOTE.sub("", n.tail) or "\n"
    if m:
        n.block[0].pre = "\n" + n.indent() + kept(m) + n.block[0].pre


def kept(m: dict) -> str:
    """The comment in the configuration, without what is empty or switched off."""
    short = lambda d: {k: [short(x) for x in v] if k == "more" else v for k, v in d.items() if k == "act" or v not in ("", [], False, 0) or v != DEFAULT.get(k, v)}
    return "#@ monitor " + json.dumps(short(m), ensure_ascii=True, sort_keys=True)
