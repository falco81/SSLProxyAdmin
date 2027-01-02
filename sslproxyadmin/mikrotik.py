"""Addresses of attackers in an address list of a MikroTik router, over its API. Separate from blocked addresses of this application.

Nothing but the list named in the settings can be changed: guard() sees every sentence before it is sent and lets through only reading, adding
into that list and removing entries which were read from that list and carry the mark of this server. One connection stays open and is used for everything."""
from __future__ import annotations

import collections
import hashlib
import ipaddress
import os
import re
import socket
import sqlite3
import ssl
import threading
import time

from . import query


class RouterError(Exception):
    pass


PATHS = {4: "/ip/firewall/address-list", 6: "/ipv6/firewall/address-list"}
RULES = {4: ("/ip/firewall/filter", "/ip/firewall/raw"), 6: ("/ipv6/firewall/filter", "/ipv6/firewall/raw")}
READ = {"/login", "/system/identity/print", "/system/resource/print", *(p + "/print" for p in PATHS.values()), *(p + "/print" for l in RULES.values() for p in l)}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,59}")
TOP = 5760                                            # hours; an entry of RouterOS can last 35 weeks at most
WINDOW = 100                                          # sentences sent before answers are read

# what can send an address to the router: times, in minutes, for hours
MODULES = {
    "waf": (True, 5, 10, 24), "ips": (True, 2, 10, 72), "trap": (True, 1, 10, 168), "fake": (True, 1, 10, 72), "noname": (True, 3, 60, 24),
    "bot": (False, 30, 10, 24), "missing": (False, 40, 10, 24), "limit": (False, 100, 10, 6), "country": (False, 20, 60, 24), "auth": (False, 30, 10, 12), "login": (True, 15, 10, 24)}
WHY = {"waf": "attacks refused by the WAF", "ips": "known attacks", "trap": "opened a trap", "fake": "pretends to be a search engine", "noname": "requests without a known name",
       "bot": "refused requests of a robot", "missing": "missing pages", "limit": "times over a limit", "country": "requests from a refused country or address", "auth": "failed sign-ins", "login": "failed sign-ins before websites", "hand": "added by hand"}
BASE = {"mode": "off", "host": "", "port": 8729, "tls": True, "pin": "", "user": "sslproxyadmin", "password": "", "list4": "SSLProxyAdmin", "list6": "SSLProxyAdmin", "v6": 64, "again": 2, "max": 5000, "every": 30, "skip": []}


def settings(c: dict | None) -> dict:
    c = c or {}
    return {**BASE, **{k: c[k] for k in BASE if k in c}, "modules": {k: {**dict(zip(("on", "hits", "minutes", "hours"), m)), **(c.get("modules") or {}).get(k, {})} for k, m in MODULES.items()}}


def check(d: dict, old: dict) -> dict:
    """New settings from the web; an empty password keeps the stored one."""
    o = {**old, **{k: d[k] for k in BASE if k in d and k != "password"}}
    if o["mode"] not in ("off", "watch", "on"):
        raise RouterError("unknown mode")
    o["host"] = str(o["host"]).strip().strip("[]")
    if o["host"] and not re.fullmatch(r"[A-Za-z0-9.:_-]{1,253}", o["host"]):
        raise RouterError("the address of the router is wrong")
    for k, lo, hi in (("port", 1, 65535), ("max", 10, 50000), ("every", 5, 1440), ("again", 1, 10)):
        o[k] = int(o[k] or 0)
        if not lo <= o[k] <= hi:
            raise RouterError("a number is out of range")
    o["tls"], o["v6"] = bool(o["tls"]), 128 if int(o["v6"]) == 128 else 64
    o["pin"] = re.sub(r"[^0-9a-f]", "", str(o["pin"]).lower())
    o["user"] = str(o["user"]).strip()[:64]
    for k in ("list4", "list6"):
        o[k] = str(o[k] or "").strip()
        if o[k] and not NAME.fullmatch(o[k]):
            raise RouterError("the name of a list has letters without accents, digits, dot, dash and underscore")
    if not o["list4"] and not o["list6"]:
        raise RouterError("name at least one list")
    if d.get("password"):
        o["password"] = str(d["password"])[:256]
    elif (o["host"], o["port"]) != (old["host"], old["port"]):      # a stored password never goes to another machine
        o["password"] = ""
    if not o["tls"]:
        o["pin"] = ""
    elif (o["host"], o["port"]) != (old["host"], old["port"]) and "pin" not in d:
        o["pin"] = ""
    skip = []
    for x in d.get("skip", old["skip"]):
        if str(x.get("net", "")).strip():
            skip.append({"net": network(x["net"]), "note": re.sub(r"[\x00-\x1f\x7f]+", " ", str(x.get("note") or "")).strip()[:200]})
    o["skip"] = list({x["net"]: x for x in skip}.values())[:2000]
    mods = {}
    for k, m in old["modules"].items():
        m = {**m, **((d.get("modules") or {}).get(k) or {})}
        m = {"on": bool(m["on"]), **{n: int(m[n] or 0) for n in ("hits", "minutes", "hours")}}
        if not (1 <= m["hits"] <= 100000 and 1 <= m["minutes"] <= 1440 and 1 <= m["hours"] <= TOP):
            raise RouterError("a number is out of range")
        mods[k] = m
    if o["mode"] == "on":
        if not o["host"] or not o["user"] or not o["password"]:
            raise RouterError("fill in the address, name and password of the router first")
        if o["tls"] and len(o["pin"]) != 64:
            raise RouterError("try the connection first and confirm the certificate of the router")
    return {**o, "modules": mods}


def network(s) -> str:
    try:
        return str(ipaddress.ip_network(str(s).strip(), strict=False))
    except ValueError:
        raise RouterError(f"{s} is not an address or a network") from None


def mark() -> str:
    """Beginning of the comment of every entry; another proxy that fills the same list has another one."""
    try:
        with open("/etc/machine-id") as f:
            m = f.read().strip()
    except OSError:
        m = socket.gethostname()
    return "SSLProxyAdmin-" + hashlib.sha256(b"mikrotik" + m.encode()).hexdigest()[:6] + ": "


# --------------------------------------------------------------------- API

def size(n: int) -> bytes:
    for bits, top in ((7, 0), (14, 0x80), (21, 0xC0), (28, 0xE0)):
        if n < 1 << bits:
            b = (n | top << (bits // 7 - 1) * 8).to_bytes(bits // 7, "big")
            return b
    return b"\xf0" + n.to_bytes(4, "big")


def seconds(s: str) -> int:
    """A time of RouterOS: 1w2d3h4m5s or 2d03:04:05."""
    u = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    n = sum(int(a) * u[b] for a, b in re.findall(r"(\d+)([wdhms])(?!s)", s or ""))
    m = re.search(r"(\d+):(\d+):(\d+)", s or "")
    return n + (int(m[1]) * 3600 + int(m[2]) * 60 + int(m[3]) if m else 0)


class Trap(RouterError):
    pass


class Api:
    """One signed-in connection. Only talk() sends, and only what guard() lets through."""

    def __init__(self, c: dict, who: str):
        self.names, self.mark, self.mine, self.read_at, self.buf = {4: c["list4"], 6: c["list6"]}, who, {4: set(), 6: set()}, {4: 0.0, 6: 0.0}, b""
        self.cert, self.host = "", c["host"]
        try:
            s = socket.create_connection((c["host"], c["port"]), timeout=10)
        except socket.gaierror:
            raise RouterError("the name of the router was not found in DNS") from None
        except ConnectionRefusedError:
            raise RouterError("the router refused the connection, the service api-ssl or api is not on or not allowed from this address") from None
        except OSError:
            raise RouterError("the router does not answer, check the address, the port and its firewall") from None
        self.s = s
        try:
            s.settimeout(20)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if c["tls"]:
                x = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                x.check_hostname, x.verify_mode = False, ssl.CERT_NONE      # the certificate is compared with the confirmed one below
                try:
                    self.s = x.wrap_socket(s)
                except (ssl.SSLError, ConnectionResetError, EOFError):
                    raise RouterError("encryption was not agreed, the service api-ssl needs a certificate on the router") from None
                self.cert = hashlib.sha256(self.s.getpeercert(True)).hexdigest()
                if self.cert != c["pin"]:
                    raise NewCert(self.cert)
            r = self.talk([["/login", "=name=" + c["user"], "=password=" + c["password"]]])[0]
            if isinstance(r, Trap):
                raise RouterError("the router refused the name or the password")
            if r and "ret" in r[-1]:
                raise RouterError("the router is too old, RouterOS 6.43 or newer is needed")
        except OSError:
            self.close()
            raise RouterError("the router does not answer, check the address, the port and its firewall") from None
        except RouterError:
            self.close()
            raise

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def guard(self, w: list[str]) -> None:
        cmd, rest = w[0], w[1:]
        if cmd in READ:
            if cmd == "/login" or all(x.startswith(("?", "=.proplist=")) for x in rest):
                return
        for v, p in PATHS.items():
            a = dict(x[1:].split("=", 1) for x in rest if x.startswith("=") and "=" in x[1:])
            if len(a) != len(rest) or not self.names[v]:
                continue
            if cmd == p + "/add" and set(a) == {"list", "address", "timeout", "comment"} and a["list"] == self.names[v] and a["comment"].startswith(self.mark):
                return
            if cmd == p + "/remove" and set(a) == {".id"} and a[".id"] in self.mine[v] and time.monotonic() - self.read_at[v] < 120:
                return
        raise RouterError("this application changes nothing but its own address list")

    def talk(self, l: list[list[str]]) -> list:
        """Sends sentences at once and returns the answer of each: a list of records, or a Trap."""
        for w in l:
            self.guard(w)
        out: list = [[] for _ in l]
        for at in range(0, len(l), WINDOW):
            part = l[at:at + WINDOW]
            self.s.sendall(b"".join(b"".join(size(len(b)) + b for b in (x.encode() for x in [*w, f".tag={at + i}"])) + b"\0" for i, w in enumerate(part)))
            left = len(part)
            while left:
                kind, a, tag = self.sentence()
                if kind == "!fatal":
                    raise OSError("closed by the router")
                i = int(tag) if tag.isdigit() else at
                if kind == "!re":
                    out[i].append(a)
                elif kind == "!trap":
                    out[i] = Trap(a.get("message", "")[:200])
                elif kind == "!done":
                    if a and isinstance(out[i], list):
                        out[i].append(a)
                    left -= 1
        return out

    def take(self, n: int) -> bytes:
        while len(self.buf) < n:
            b = self.s.recv(65536)
            if not b:
                raise OSError("closed by the router")
            self.buf += b
        b, self.buf = self.buf[:n], self.buf[n:]
        return b

    def sentence(self) -> tuple[str, dict, str]:
        kind, a, tag = "", {}, ""
        while True:
            b = self.take(1)[0]
            more = 0 if b < 0x80 else 1 if b < 0xC0 else 2 if b < 0xE0 else 3 if b < 0xF0 else 4
            n = int.from_bytes(bytes([b & (0xFF >> more + 1 if more and more < 4 else 0x7F if not more else 0)]) + self.take(more), "big")
            if n > 1 << 22:
                raise OSError("this is not the API of a router")
            if not n:
                if kind:
                    return kind, a, tag
                continue
            w = self.take(n).decode("utf-8", "replace")
            if not kind:
                if w[0] != "!":
                    raise OSError("this is not the API of a router")
                kind = w
            elif w.startswith("="):
                k, _, v = w[1:].partition("=")
                a[k] = v
            elif w.startswith(".tag="):
                tag = w[5:]

    def ask(self, *w: str) -> list[dict]:
        for _ in range(4):
            r = self.talk([list(w)])[0]
            if not isinstance(r, Trap):
                return r
            if "no such item" not in str(r):                 # RouterOS says it when an entry expires while the list is read
                break
            time.sleep(.3)
        raise RouterError(f"the router answered: {r}")

    def entries(self, v: int) -> tuple[dict, dict]:
        """(own, of others) entries of the list: {network: {id, left}}. Only own ones can be removed."""
        own, other = {}, {}
        for x in self.ask(PATHS[v] + "/print", "=.proplist=.id,list,address,timeout,comment", "?list=" + self.names[v]):
            if x.get("list") != self.names[v] or not x.get(".id"):
                continue
            try:
                net = network(x.get("address"))
            except RouterError:
                net = str(x.get("address"))                  # a name or a range written by a person
            (own if x.get("comment", "").startswith(self.mark) and x.get("timeout") else other)[net] = {"id": x[".id"], "left": seconds(x.get("timeout", ""))}
        self.mine[v], self.read_at[v] = {x["id"] for x in own.values()}, time.monotonic()
        return own, other

    def remove(self, v: int, ids: list[str]) -> None:
        for r in self.talk([[PATHS[v] + "/remove", "=.id=" + i] for i in ids]):
            if isinstance(r, Trap) and "no such item" not in str(r):
                raise RouterError(f"the router answered: {r}")

    def add(self, v: int, l: list[tuple[str, int, str]]) -> None:
        for r in self.talk([[PATHS[v] + "/add", "=list=" + self.names[v], "=address=" + net, f"=timeout={left}s", "=comment=" + (self.mark + re.sub(r"[^ -~]", "", why))[:120]] for net, left, why in l]):
            if isinstance(r, Trap) and "already have" not in str(r):
                raise RouterError(f"the router answered: {r}")

    def rules(self, v: int) -> list[dict]:
        """Rules of the router that use the list, only to show them."""
        out, n = [], self.names[v]
        for p in RULES[v]:
            for x in self.ask(p + "/print", "=.proplist=chain,action,disabled,src-address-list", "?src-address-list=" + n, "?src-address-list=!" + n, "?#|"):
                out.append({"table": p.split("/")[-1], "chain": x.get("chain", ""), "action": x.get("action", "accept"), "on": x.get("disabled") != "true", "not": x.get("src-address-list", "").startswith("!")})
        return out


class NewCert(RouterError):
    def __init__(self, cert):
        RouterError.__init__(self, "the router has another certificate than the confirmed one, try the connection again and confirm it")
        self.cert = cert


# ------------------------------------------------------------------ worker

SCHEMA = """CREATE TABLE IF NOT EXISTS ban(net TEXT PRIMARY KEY, ip TEXT, cc TEXT, module TEXT, why TEXT, site TEXT, hits INT, at INT, until INT, times INT, by TEXT, sent INT);
CREATE INDEX IF NOT EXISTS ban_until ON ban(until);
CREATE TABLE IF NOT EXISTS owned(name TEXT PRIMARY KEY);"""
FIELDS = {"address": ("ip", "CASE WHEN ip<>'' THEN ip ELSE net END"), "country": ("is", "cc"), "site": ("is", "site"), "module": ("is", "module"), "why": ("text", "why"), "person": ("is", '"by"'), "times": ("num", "times"), "sent": ("is", "CASE WHEN sent THEN 'yes' ELSE 'no' END")}
WORDS = ("net", "ip", "site", "why", "cc", "module")
# addresses that never come from the internet
INSIDE = [ipaddress.ip_network(x) for x in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::/8", "fc00::/7", "fe80::/10", "ff00::/8")]


class Router:
    def __init__(self, path: str, config, country=lambda ip: "--", skip=lambda: [], real=lambda ip, ua: False):
        """config() gives the saved settings, skip() networks that are never sent, real(ip, program) knows verified search engines."""
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=20)
        query.prepare(self.db)
        os.chmod(path, 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;" + SCHEMA)
        self.lock, self.wake, self.config, self.country, self.skip, self.real = threading.RLock(), threading.Condition(), config, country, skip, real
        self.mark, self.seen, self.jobs, self.api, self.key = mark(), {}, [], None, None
        self.called, self.news, self.dirty, self.retry, self.fails, self.synced, self.used = False, collections.deque(maxlen=200), False, 0.0, 0, 0.0, 0.0
        self.state: dict = {"state": "off", "error": "", "since": 0}
        self.lists: dict = {}

    def q(self, sql, *a) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, a)]

    def say(self, what: str, **v) -> None:
        self.news.appendleft({"t": int(time.time()), "what": what, **v})

    # decisions -----------------------------------------------------------

    def never(self, c: dict) -> list:
        nets = [ipaddress.ip_network(x["net"]) for x in c["skip"]] + [ipaddress.ip_network(x, strict=False) for x in self.skip()]
        try:
            nets.append(ipaddress.ip_network(c["host"]))
        except ValueError:
            pass
        return nets

    @staticmethod
    def free(n, never: list) -> bool:
        return not any(n.version == x.version and n.overlaps(x) for x in INSIDE + never)

    def target(self, ip: str, c: dict, never: list):
        """Network to send for an address, or None when it must never be sent."""
        a = ipaddress.ip_address(ip)
        a = getattr(a, "ipv4_mapped", None) or a
        one = ipaddress.ip_network(a)
        if not self.free(one, never):
            return None
        wide = ipaddress.ip_network(f"{a}/64", strict=False) if a.version == 6 and c["v6"] == 64 else one
        return wide if self.free(wide, never) else one

    def feed(self, events: list[dict], acts: list[tuple]) -> None:
        """Everything new from the logs: events of the WAF and (address, what, program, site) of other modules."""
        c = settings(self.config())
        if c["mode"] == "off":
            self.seen.clear()
            return
        now, hit = time.time(), set()
        new = [(e["ip"], "ips" if any("IPS: " in (r.get("msg") or "") for r in e["rules"]) else "waf", "", e["host"]) for e in events if e["blocked"]] + acts
        for ip, what, ua, site in new:
            m = c["modules"].get(what)
            if m and m["on"]:
                l = self.seen.setdefault((ip, what), collections.deque(maxlen=m["hits"]))
                if l.maxlen != m["hits"]:
                    l = self.seen[ip, what] = collections.deque(l, maxlen=m["hits"])
                l.append(now)
                if len(l) == m["hits"] and now - l[0] <= m["minutes"] * 60:
                    hit.add((ip, what, ua, site))
        if hit:
            never = self.never(c)
            for ip, what, ua, site in hit:
                self.seen.pop((ip, what), None)
                if what in ("bot", "missing", "limit", "noname", "country") and self.real(ip, ua):
                    continue
                n = self.target(ip, c, never)
                m = c["modules"][what]
                if n:
                    self.ban(n, ip, what, WHY[what] if what in ("trap", "fake") else f"{m['hits']} {WHY[what]}", site, m["hits"], m["hours"], "", c)
        if len(self.seen) > 50000:
            for k in [k for k, l in self.seen.items() if now - l[-1] > 3600] or list(self.seen)[:25000]:
                del self.seen[k]

    def ban(self, n, ip, what, why, site, hits, hours, by, c) -> bool:
        now = int(time.time())
        with self.lock:
            old = self.db.execute("SELECT until, times FROM ban WHERE net=?", (str(n),)).fetchone()
            if old and old["until"] > now and not by:
                return False                                     # it is there already; what still passes changes nothing
            times = old["times"] + 1 if old and not by else 1
            until = now + min(TOP, hours * c["again"] ** min(times - 1, 12)) * 3600
            self.db.execute("INSERT OR REPLACE INTO ban VALUES(?,?,?,?,?,?,?,?,?,?,?,0)", (str(n), ip, self.country(ip), what, why, (site or "")[:200], hits, now, until, times, by))
        self.poke(dirty=True)
        return True

    def load(self, l: list) -> int:
        """Addresses of a backup that still have time left and may be sent from here. The ones already here stay."""
        never, now, n = self.never(settings(self.config())), int(time.time()), 0
        for x in l[:50000]:
            try:
                net, until = ipaddress.ip_network(str(x["net"])), int(x["until"])
                if until <= now or until > now + TOP * 3600 or not self.free(net, never) or str(x["module"]) not in (*MODULES, "hand"):
                    continue
                v = (str(net), str(x.get("ip") or "")[:45], str(x.get("cc") or "--")[:2], str(x["module"]), str(x.get("why") or "")[:200], str(x.get("site") or "")[:200], int(x.get("hits") or 0), int(x["at"]), until, int(x.get("times") or 1), str(x.get("by") or "")[:80])
            except (KeyError, TypeError, ValueError):
                continue
            with self.lock:
                n += self.db.execute("INSERT OR IGNORE INTO ban VALUES(?,?,?,?,?,?,?,?,?,?,?,0)", v).rowcount
        if n:
            self.poke(dirty=True)
        return n

    def poke(self, dirty=False, job=None) -> None:
        with self.wake:
            self.dirty, self.called = self.dirty or dirty, True
            if job:
                self.jobs.append(job)
            self.wake.notify_all()

    def do(self, what: str, **a) -> dict:
        """Asks the worker and waits for the result, so that everything goes over one connection."""
        job = {"what": what, "done": threading.Event(), **a}
        self.poke(job=job)
        if not job["done"].wait(90):
            raise RouterError("the router does not answer, check the address, the port and its firewall")
        if job.get("error"):
            raise RouterError(job["error"])
        return job.get("result") or {"ok": True}

    # connection ------------------------------------------------------------

    def connect(self, c: dict) -> None:
        self.state = {"state": "connecting", "error": "", "since": int(time.time())}
        api = Api(c, self.mark)
        try:
            info = self.look(api)
        except OSError:
            api.close()
            raise RouterError("the connection with the router was lost") from None
        except RouterError:
            api.close()
            raise
        self.api, self.fails, self.lists = api, 0, info["lists"]
        self.state = {"state": "on", "error": "", "since": int(time.time()), "name": info["name"], "version": info["version"], "board": info["board"]}
        self.say("connected", n=info["name"])

    def look(self, api: Api, keep=True) -> dict:
        """Reads the router and refuses a list which is not safe to fill."""
        r = (api.ask("/system/resource/print", "=.proplist=version,board-name") or [{}])[0]
        out = {"name": (api.ask("/system/identity/print") or [{}])[0].get("name", ""), "version": r.get("version", ""), "board": r.get("board-name", ""), "lists": {}}
        for v, name in api.names.items():
            if not name:
                continue
            own, other = api.entries(v)
            rules = api.rules(v)
            if any(x["on"] and not x["not"] and x["action"] == "accept" for x in rules):
                raise RouterError(f"a rule of the router lets in the addresses of the list {name}, attackers must not get there, choose another name")
            mine = f"{api.host}|{v}|{name}"
            if other and not own and not self.q("SELECT 1 FROM owned WHERE name=?", mine):
                raise RouterError(f"the list {name} on the router already belongs to someone else ({len(other)} entries), choose a name that is not used")
            if keep:
                self.q("INSERT OR IGNORE INTO owned VALUES(?)", mine)
            out["lists"][str(v)] = {"name": name, "own": len(own), "other": len(other), "rules": rules, "blocks": any(x["on"] and not x["not"] and x["action"] in ("drop", "reject", "tarpit") for x in rules)}
        return out

    def close(self, state="off", error="") -> None:
        if self.api:
            self.api.close()
            self.api = None
        self.state = {"state": state, "error": error, "since": int(time.time())}

    def wanted(self, c: dict, v: int) -> dict:
        never = self.never(c)
        rows = self.q("SELECT net, until, module, why, site, times FROM ban WHERE until>? ORDER BY until DESC", int(time.time()) + 20)
        out = {}
        for x in rows:
            n = ipaddress.ip_network(x["net"])
            if not self.free(n, never):                          # the address was allowed later
                self.q("DELETE FROM ban WHERE net=?", x["net"])
            elif len(out) < c["max"] and n.version == v:
                out[x["net"]] = x
        return out

    @staticmethod
    def entry(x: dict) -> tuple[str, int, str]:
        return x["net"], int(x["until"] - time.time()), x["why"] + (f", {x['site']}" if x["site"] else "") + (f", {x['times']}. time" if x["times"] > 1 else "")

    def sync(self, c: dict) -> dict:
        """Makes own entries of the lists the same as what is here. Others stay as they are."""
        api, plus, minus = self.api, 0, 0
        for v, name in api.names.items():
            if not name:
                continue
            own, other = api.entries(v)
            want = self.wanted(c, v)
            away = [n for n, x in own.items() if n not in want or abs(want[n]["until"] - time.time() - x["left"]) > 900]
            api.remove(v, [own[n]["id"] for n in away])
            more = [x for n, x in want.items() if n not in other and (n not in own or n in away)]
            api.add(v, [self.entry(x) for x in more])
            plus, minus = plus + len(more), minus + len(away)
            self.sent([x["net"] for x in want.values()])
            self.lists.setdefault(str(v), {"name": name}).update(own=len(own) - len(away) + len(more), other=len(other))
        self.synced = time.time()
        if plus or minus:
            self.say("synced", plus=plus, minus=minus)
        return {"plus": plus, "minus": minus}

    def sent(self, nets: list[str]) -> None:
        with self.lock:
            self.db.executemany("UPDATE ban SET sent=? WHERE net=? AND sent=0", [(int(time.time()), n) for n in nets])

    def push(self, c: dict) -> None:
        """Only what is new, without reading the whole list."""
        api, fresh = self.api, {r["net"] for r in self.q("SELECT net FROM ban WHERE sent=0 AND until>?", int(time.time()) + 20)}
        for v, name in api.names.items():
            if name:
                new = [x for n, x in self.wanted(c, v).items() if n in fresh]
                if new:
                    api.add(v, [self.entry(x) for x in new])
                    self.sent([x["net"] for x in new])
                    self.lists[str(v)]["own"] = self.lists[str(v)].get("own", 0) + len(new)
                    self.say("added", nets=[x["net"] for x in new[:20]], n=len(new))

    def clear(self) -> dict:
        n = 0
        for v, name in self.api.names.items():
            if name:
                own, other = self.api.entries(v)
                self.api.remove(v, [x["id"] for x in own.values()])
                n += len(own)
                self.lists.setdefault(str(v), {"name": name}).update(own=0, other=len(other))
        return {"ok": True, "n": n}

    def tick(self) -> float:
        """One round of the worker; returns how long to sleep."""
        c, now = settings(self.config()), time.time()
        with self.wake:
            jobs, self.jobs, dirty, self.dirty, self.called = self.jobs, [], self.dirty, False, False
        key = tuple(c[k] for k in ("host", "port", "tls", "pin", "user", "password", "list4", "list6"))
        try:
            if self.key and key != self.key:
                was = self.key
                self.close()
                self.retry = 0.0
                self.key = key
                with self.lock:
                    self.db.execute("UPDATE ban SET sent=0")
                self.say("changed") if was[0] else None
            self.key = key
            if c["mode"] != "on" and not jobs:
                if self.api or self.state["state"] not in ("off", "watch"):
                    self.close()
                self.state["state"] = c["mode"]
                return 3600
            if not self.api:
                if now < self.retry and not jobs:
                    return self.retry - now
                self.connect(c)
                self.used = now
                if c["mode"] == "on" and not any(j["what"] in ("clear", "leave") for j in jobs):
                    self.sync(c)
            for j in jobs:
                if j["what"] == "clear":
                    j["result"] = self.clear()
                    with self.lock:
                        self.db.execute("DELETE FROM ban")
                    self.seen.clear()
                    self.say("cleared", n=j["result"]["n"])
                elif j["what"] == "leave":                       # the list is about to get another name
                    j["result"] = self.clear()
                elif j["what"] == "sync":
                    self.lists = self.look(self.api)["lists"]
                    j["result"] = self.sync(c)
                elif j["what"] == "drop":
                    self.sync(c)
                self.used = now
            if c["mode"] != "on":
                self.close(c["mode"])
                return 3600
            if now - self.synced > c["every"] * 60:
                self.lists = self.look(self.api)["lists"]
                self.sync(c)
                self.used = now
            elif dirty:
                self.push(c)
                self.used = now
            elif now - self.used >= 55:
                self.api.ask("/system/identity/print")           # the router or a firewall on the way must not forget the connection
                self.used = now
            return 55
        except Exception as e:                                    # noqa: BLE001
            msg = str(e) if isinstance(e, RouterError) else "the connection with the router was lost" if isinstance(e, OSError) else repr(e)
            self.fails += 1
            # a refused name or list does not repair itself, so the router is not asked every few seconds
            wait = min(300, 5 * 2 ** min(self.fails, 6)) if isinstance(e, OSError) or "does not answer" in msg or "was lost" in msg else 300
            if msg != self.state.get("error"):
                self.say("error", text=msg)
            self.close("error" if c["mode"] == "on" else c["mode"], msg)
            self.retry = time.time() + wait
            for j in jobs:
                j["error"] = msg
            return wait
        finally:
            for j in jobs:
                j["done"].set()

    def run(self) -> None:
        while True:
            wait = self.tick()
            with self.wake:
                if not self.called:
                    self.wake.wait(max(.5, wait))
            if self.dirty and not self.jobs:
                time.sleep(1)                                     # more addresses at once are one message
            with self.lock:
                self.db.execute("DELETE FROM ban WHERE until<?", (int(time.time()) - 60 * 86400,))

    # for the web -------------------------------------------------------------

    def show(self, a: dict) -> dict:
        c, now = settings(self.config()), int(time.time())
        w, p = ["until>?"], [now]
        cond, more = query.sql(query.parse(str(a.get("q") or ""), FIELDS), FIELDS, WORDS)
        w.append(cond)
        p += more
        lim, off = min(500, max(1, int(a.get("limit") or 50))), max(0, int(a.get("offset") or 0))
        step, since = 43200, (now - 14 * 86400) // 43200 * 43200
        return {"settings": {**{k: v for k, v in c.items() if k != "password"}, "password": bool(c["password"])}, "state": self.state, "lists": self.lists, "synced": int(self.synced), "next": int(self.retry) if self.state["state"] == "error" else 0,
                "mark": self.mark, "news": list(self.news)[:60], "rows": self.q(f"SELECT * FROM ban WHERE {' AND '.join(w)} ORDER BY at DESC LIMIT ? OFFSET ?", *p, lim, off),
                "total": self.q(f"SELECT COUNT(*) n FROM ban WHERE {' AND '.join(w)}", *p)[0]["n"], "modules": self.q("SELECT module k, COUNT(*) n, MAX(at) last FROM ban WHERE until>? GROUP BY 1 ORDER BY n DESC", now),
                "all": self.q("SELECT COUNT(*) n FROM ban WHERE until>?", now)[0]["n"], "waiting": self.q("SELECT COUNT(*) n FROM ban WHERE until>? AND sent=0", now + 20)[0]["n"], "day": self.q("SELECT COUNT(*) n FROM ban WHERE at>?", now - 86400)[0]["n"],
                "since": since, "now": now, "step": step, "series": self.q(f"SELECT at/{step}*{step} t, COUNT(*) stop, 0 pass FROM ban WHERE at>=? GROUP BY 1", since)}

    def count(self) -> int:
        """Addresses on the list now."""
        return self.q("SELECT COUNT(*) n FROM ban WHERE until>?", int(time.time()))[0]["n"]

    def values(self, field: str, part: str, q: str) -> list[dict]:
        """What one field of the list holds, most frequent first."""
        col = {"address": "REPLACE(REPLACE(net,'/32',''),'/128','')"}.get(field, FIELDS[field][1])
        cond, p = query.sql(query.parse(q, FIELDS), FIELDS, WORDS)
        return self.q(f"SELECT {col} k, COUNT(*) n{', MAX(cc) cc' if field == 'address' else ''} FROM ban WHERE until>? AND {cond} AND {col} LIKE ? ESCAPE '\\' AND {col}<>'' GROUP BY 1 ORDER BY n DESC LIMIT 40", int(time.time()), *p, query.like(part))

    def attempt(self, c: dict) -> dict:
        """Tries settings that are not saved yet. The password is not sent before the certificate is confirmed."""
        try:
            api = Api(c, self.mark)
        except NewCert as e:
            return {"ok": False, "cert": e.cert, "changed": bool(c["pin"])}
        try:
            return {"ok": True, **self.look(api, False)}
        except OSError:
            raise RouterError("the connection with the router was lost") from None
        finally:
            api.close()

    def hand(self, net: str, hours: int, note: str, by: str) -> None:
        c = settings(self.config())
        n = ipaddress.ip_network(network(net))
        if n.prefixlen < (16 if n.version == 4 else 32):
            raise RouterError("the network is too large")
        if not self.free(n, self.never(c)):
            raise RouterError("this address is private or on a list of addresses that are never sent")
        if not 1 <= hours <= TOP:
            raise RouterError("a number is out of range")
        self.ban(n, str(n.network_address), "hand", re.sub(r"[\x00-\x1f\x7f]+", " ", note).strip()[:80] or WHY["hand"], "", 0, hours, by, c)
        self.again()

    def drop(self, nets: list[str]) -> None:
        for n in nets[:1000]:
            self.q("DELETE FROM ban WHERE net=?", str(n))
        self.again()

    def tidy(self) -> None:
        """Forgets addresses that were allowed meanwhile, the router loses them too."""
        never = self.never(settings(self.config()))
        if gone := [x["net"] for x in self.q("SELECT net FROM ban") if not self.free(ipaddress.ip_network(x["net"]), never)]:
            for n in range(0, len(gone), 1000):
                self.drop(gone[n:n + 1000])

    def again(self) -> None:
        """Own entries are compared with the router soon, without waiting for it."""
        if settings(self.config())["mode"] == "on":
            self.poke(job={"what": "drop", "done": threading.Event()})

    def empty(self) -> dict:
        """Removes everything of this application from the router and forgets it here too."""
        c = settings(self.config())
        if c["host"] and c["password"]:
            return self.do("clear")
        n = self.q("SELECT COUNT(*) n FROM ban")[0]["n"]
        self.q("DELETE FROM ban")
        return {"ok": True, "n": n}
