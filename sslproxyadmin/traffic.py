"""Traffic and connections of services right now: bytes of every connection as the kernel counts them, added up by website, port, virtual address, server and group.

The kernel already follows connections for the firewall (conntrack). Its counters move while a transfer runs, also for UDP, and nothing is captured
or slowed down. Download is always what goes to visitors, upload what comes from them, also between the proxy and its servers.
"""
from __future__ import annotations

import contextlib
import ipaddress
import re
import socket
import struct
import threading
import time
from collections import deque

from . import balance, model, vip, vipnet

ACCT = "/proc/sys/net/netfilter/nf_conntrack_acct"
FAST, SLOW, KEEP = 2, 10, 240                                    # seconds between two looks when somebody watches, and when nobody does; looks that are kept
TCP, UDP = 6, 17
ESTABLISHED, QUIET = 3, 30                                   # a state of TCP; UDP has none, it is open while something came in the last seconds


def attrs(b: bytes, i: int, end: int):
    while i + 4 <= end:
        n, t = struct.unpack_from("=HH", b, i)
        if n < 4:
            return
        yield t & 0x3FFF, i + 4, min(i + n, end)
        i += (n + 3) & ~3


def _tuple(b: bytes, i: int, end: int) -> tuple | None:
    src = dst = sp = dp = num = None
    for t, a, z in attrs(b, i, end):
        for k, x, y in attrs(b, a, z):
            if t == 1:
                if k in (1, 3):
                    src = b[x:y]
                elif k in (2, 4):
                    dst = b[x:y]
            elif t == 2:
                if k == 1:
                    num = b[x]
                elif k == 2:
                    sp = struct.unpack_from("!H", b, x)[0]
                elif k == 3:
                    dp = struct.unpack_from("!H", b, x)[0]
    return (num, src, dst, sp, dp) if dp is not None and dst else None


def parse(b: bytes, out: dict) -> bool:
    """Messages of one answer: {(id, connection): (bytes there, bytes back, state of TCP)}. True at the end of the list."""
    i = 0
    while i + 16 <= len(b):
        n, kind = struct.unpack_from("=IH", b, i)
        if n < 16 or kind == 3:
            return True
        if kind == 2:
            e = struct.unpack_from("=i", b, i + 16)[0]
            if e:
                raise OSError(-e, "the kernel did not list connections")
            return True
        if kind == 0x100:
            c, there, back, ident, state = None, None, None, b"", 0
            for t, a, z in attrs(b, i + 20, i + n):
                if t == 1:
                    c = _tuple(b, a, z)
                elif t in (9, 10):
                    v = next((struct.unpack_from("!Q", b, x)[0] for k, x, _ in attrs(b, a, z) if k == 2), None)
                    there, back = (v, back) if t == 9 else (there, v)
                elif t == 4:
                    state = next((b[y] for k, x, e in attrs(b, a, z) if k == 1 for j, y, _ in attrs(b, x, e) if j == 1), 0)
                elif t == 12:
                    ident = b[a:z]
            if c and c[0] in (TCP, UDP) and there is not None:
                out[(ident, c)] = (there, back or 0, state)
        i += (n + 3) & ~3
    return False


def connections() -> dict:
    out: dict = {}
    with contextlib.closing(socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)) as s:
        s.settimeout(5)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind((0, 0))
        s.send(struct.pack("=IHHII", 20, 0x101, 0x301, 1, 0) + b"\0\0\0\0")
        while not parse(s.recv(1 << 18), out):
            pass
    return out


def pack(a: str) -> bytes:
    return ipaddress.ip_address(a.split("%")[0]).packed


def split(a: str, port=0) -> tuple[str, int]:
    """Name and port of a server: example.com:443, [2001:db8::1]:443, or without a port."""
    m = re.fullmatch(r"(\[[^\]]+\]|[^:]+)(?::(\d+))?", a)
    return (m.group(1).strip("[]").lower(), int(m.group(2) or port)) if m else (a.strip("[]").lower(), port)


def key(host: str, port: int) -> str:
    return f"server:{'[' + host + ']' if ':' in host else host}:{port}"


def plan(files: dict, find) -> dict:
    """What belongs to whom. `find` gives the addresses of a name."""
    groups = {p["name"]: [s["addr"] for s in p["servers"] if s.get("addr")] for p in balance.pools(files)}
    ports, servers, use = [], {}, {}
    t = vip.read(files)
    vips = {pack(a): x["id"] for x in t["l"] for a in (x["v4"], x["v6"]) if a}
    of = vip.table(t)

    def leads(who, l, proto, port=0):
        for a in l:
            for one in groups.get(a.split(":")[0], [a]) if not a.startswith("[") else [a]:
                h, p = split(one, port)
                if p:
                    for ip in find(h):
                        servers.setdefault((proto, ip, p), set()).update([key(h, p)] if one == a and a not in groups else [key(h, p), "group:" + a.split(":")[0]])
                        use.setdefault((proto, ip, p), set()).add(who)
    for p in balance.ports(files):
        if not p["enabled"]:
            continue
        proto = UDP if p["proto"] == "udp" else TCP
        own = None if vip.MAIN in (p.get("vips") or [vip.MAIN]) else {pack(a) for i in p["vips"] if i in of for a in (of[i]["v4"], of[i]["v6"]) if a}
        ports.append({"id": "port:" + p["id"], "proto": proto, "ports": set(balance.port_list(p["listen"])), "family": {"4": 4, "6": 16}.get(str(p.get("family") or "")), "own": own})
        leads("port:" + p["id"], [s["addr"] for s in balance.port_servers(p, {}) if s.get("addr")] + sorted(balance.port_groups(p)), proto)
    ports.sort(key=lambda p: p["own"] is None)                   # a port on its own address goes before the one on all of them
    sites, log = {}, {}
    for s in model.sites(files):
        if not s["enabled"]:
            continue
        for n in s["names"] + [s["id"]]:
            log.setdefault(n, "site:" + s["id"])
        l = [m for m in (re.match(r"(https?)://([^/]+)", x["target"]) for x in s["locations"] if x["kind"] == "proxy") if m]
        for m in l:
            leads("site:" + s["id"], [m.group(2)], TCP, 443 if m.group(1) == "https" else 80)
        sites["site:" + s["id"]] = bool(l) and not s["admin"] and not any((x.get("more") or {}).get("rules") or ((x.get("more") or {}).get("cache") or {}).get("mode") for x in s["locations"])
    shared = {w for l in use.values() if len(l) > 1 for w in l}
    there = {w for l in use.values() for w in l}              # answers from the memory and servers chosen by a rule are not seen there, so the log counts
    only = {w for w, ok in sites.items() if ok and w in there and w not in shared}
    return {"ports": ports, "servers": servers, "vips": vips, "log": log, "only": only, "site": {k: next(iter(l)) for k, l in use.items() if len(l) == 1 and next(iter(l)) in only}}


def whose(c: tuple, p: dict, local: set) -> list[str]:
    """Keys that one connection belongs to. It starts at a visitor, or at this proxy when it goes to a server."""
    proto, src, dst, _, dp = c
    out = []
    if dst in local or dst in p["vips"]:
        hit = next((x["id"] for x in p["ports"] if x["proto"] == proto and dp in x["ports"] and (not x["family"] or x["family"] == len(dst)) and (x["own"] is None or dst in x["own"])), None)
        if hit:
            out.append(hit)
        if hit or dp == 443 or dp == 80 and proto == TCP:
            out.append("vip:" + p["vips"].get(dst, vip.MAIN))
    if src in local or src in p["vips"]:
        k = (proto, dst, dp)
        out += p["servers"].get(k, ())
        if k in p["site"]:
            out.append(p["site"][k])
    return out


class Meter:
    def __init__(self, files, store, sent, peaks=()):
        self.files, self.store, self.sent = files, store, sent   # sent(): bytes of finished requests by the name of a log
        self.samples: deque = deque(maxlen=KEEP)
        self.open, self.moved, self.most = {}, {}, {}            # connections now, when UDP last moved, the most in this minute
        self.peaks = dict(peaks)                                 # {key: (the most connections ever, when)}
        self.lock = threading.Lock()
        self.asked, self.was, self.minute, self.error = 0.0, None, {}, ""
        self.plan, self.local, self.names, self.at = {"ports": [], "servers": {}, "vips": {}, "log": {}, "only": set(), "site": {}}, set(), {}, 0.0

    def find(self, h: str) -> list[bytes]:
        try:
            return [pack(h)]
        except ValueError:
            return self.names.setdefault(h, [])

    def learn(self) -> None:
        """What listens where, in its own thread: a slow DNS server must not stop the counting."""
        n = 0
        while True:
            try:
                if n % 8 == 0:
                    for h in list(self.names):
                        with contextlib.suppress(OSError, UnicodeError):
                            self.names[h] = sorted({pack(x[4][0]) for x in socket.getaddrinfo(h, None, type=socket.SOCK_STREAM)})
                f, known = self.files(), set(self.names)
                self.plan = plan(f, self.find)
                self.local = {pack(a["ip"]) for l in vipnet.links() for a in l["addrs"]} | {pack("127.0.0.1"), pack("::1")}
                n = 0 if set(self.names) - known else n + 1     # a new name is looked up at once
            except Exception as e:                              # noqa: BLE001
                print("traffic:", repr(e), flush=True)
                n += 1
            time.sleep(1 if n == 0 else 15)

    def look(self, now: float | None = None) -> None:
        now = now or time.time()
        try:
            with open(ACCT) as f:
                on = f.read().strip() == "1"
            if not on:                                          # only connections that start from now on are counted
                with open(ACCT, "w") as f:
                    f.write("1")
            c, self.error = connections(), ""
        except OSError as e:
            c, self.error = {}, str(e)
        p, d = self.plan, {}

        def add(k, down, up):
            x = d.setdefault(k, [0, 0])
            x[0] += down
            x[1] += up
        n: dict = {}
        for k, (there, back, state) in c.items():
            a, b, _ = (self.was or {}).get(k, (0, 0, 0))
            new, udp = there > a or back > b, k[1][0] == UDP
            if udp and new:
                self.moved[k] = now
            on = now - self.moved.get(k, 0) < QUIET if udp else state == ESTABLISHED
            if new or on:
                for w in whose(k[1], p, self.local):
                    if on:
                        n[w] = n.get(w, 0) + 1
                    if new and self.was is not None:
                        add(w, max(0, back - b), max(0, there - a))
        if not self.error:
            self.was, self.open = c, n
            self.moved = {k: t for k, t in self.moved.items() if k in c}
            for k, v in n.items():
                if v > self.peaks.get(k, (0, 0))[0]:
                    self.peaks[k] = (v, int(now))
        for site, (down, up) in self.sent().items():
            w = p["log"].get(site)
            if w and w not in p["only"]:
                add(w, down, up)
        with self.lock:
            self.samples.append({"t": round(now, 2), "dt": round(min(now - self.at, 60), 2) if self.at else SLOW, "d": d})
        m = int(self.at) // 60 * 60
        if self.at and m != int(now) // 60 * 60 and (self.minute or self.most):
            self.store(m, {k: (*self.minute.get(k, (0, 0)), self.most.get(k, 0)) for k in {*self.minute, *self.most}})
            self.minute, self.most = {}, {}
        self.at = now
        for k, v in n.items():
            self.most[k] = max(v, self.most.get(k, 0))
        for k, (a, b) in d.items():
            x = self.minute.setdefault(k, [0, 0])
            x[0] += a
            x[1] += b

    def run(self) -> None:
        threading.Thread(target=self.learn, daemon=True).start()
        time.sleep(3)
        while True:
            a = time.time()
            try:
                self.look()
            except Exception as e:                              # noqa: BLE001
                print("traffic:", repr(e), flush=True)
            cost = time.time() - a                               # on a busy server the list is long, so it is read less often
            end = time.time() + max(SLOW, cost * 20)
            while time.time() < end and not (time.time() - self.asked < 15 and time.time() - a >= max(FAST, cost * 20)):
                time.sleep(.25)

    def show(self, since: float) -> dict:
        self.asked = time.time()
        with self.lock:
            l = [x for x in self.samples if x["t"] > since]
        return {"now": time.time(), "ok": not self.error, "l": l, "open": self.open, "peaks": self.peaks, "logs": sorted(set(self.plan["log"].values()) - self.plan["only"])}
