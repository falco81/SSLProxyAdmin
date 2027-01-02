"""Keeps virtual addresses on network cards. Runs only in the root helper.

Addresses are added next to what NetworkManager manages and never into its connections. Only addresses that were added here are
ever removed. They come back after a restart of the server or of the network.
"""
from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time

from . import vip
from .model import ModelError, need

TRY = 90                                                         # seconds for which a new address is only tried
SYSCTL = "/etc/sysctl.d/91-sslproxyadmin-vip.conf"
BINDS = ("/proc/sys/net/ipv4/ip_nonlocal_bind", "/proc/sys/net/ipv6/ip_nonlocal_bind")


def run(*a) -> tuple[int, str]:
    try:
        p = subprocess.run(a, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, env={**os.environ, "LC_ALL": "C"})
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


def _json(*a) -> list:
    try:
        return [x for x in json.loads(run("ip", "-j", *a)[1] or "[]") if isinstance(x, dict)]
    except ValueError:
        return []


def links() -> list[dict]:
    """Network cards with their addresses, without the loopback."""
    return [{"name": d["ifname"], "mac": d.get("address", ""), "up": "UP" in d.get("flags", []), "addrs": [{**x, "ip": x["local"]} for x in d.get("addr_info", []) if x.get("local")]} for d in _json("addr") if d.get("ifname") and "LOOPBACK" not in d.get("flags", [])]


def nonlocal_bind() -> None:
    """nginx may name an address before it is on the card, so it starts even when the network is late."""
    t = "# written by SSLProxyAdmin: nginx may use virtual addresses before they are on a network card\nnet.ipv4.ip_nonlocal_bind = 1\nnet.ipv6.ip_nonlocal_bind = 1\n"
    with contextlib.suppress(OSError):
        if not os.path.exists(SYSCTL) or open(SYSCTL).read() != t:
            with open(SYSCTL, "w") as f:
                f.write(t)
            os.chmod(SYSCTL, 0o644)
    for p in BINDS:
        with contextlib.suppress(OSError):
            if open(p).read().strip() != "1":
                with open(p, "w") as f:
                    f.write("1")


def main(l: list[dict], ours: set) -> dict:
    """The address of this server that the system itself uses, for each version of IP."""
    out = {"v4": "", "v6": "", "dev": ""}
    for v, far in ((4, "192.0.2.1"), (6, "2001:db8::1")):
        own = [(x["name"], a["ip"]) for x in l for a in x["addrs"] if a.get("scope") == "global" and (":" in a["ip"]) == (v == 6) and a["ip"] not in ours and not a.get("temporary")]
        r = next(iter(_json(f"-{v}", "route", "get", far)), {})
        ip = r.get("prefsrc") if any(r.get("prefsrc") == a for _, a in own) else next((a for d, a in own if d == r.get("dev")), own[0][1] if own else "")
        out[f"v{v}"] = ip or ""
        out["dev"] = out["dev"] or next((d for d, a in own if a == ip), "")
    return out


def card(a: str, want: str, l: list[dict], skip=()) -> str:
    """The card for an address: the chosen one, the one with its network, or the one that leads out."""
    if want:
        need(any(x["name"] == want for x in l), f"the network card {want} does not exist")
        return want
    ip = ipaddress.ip_address(a)
    for x in l:
        for n in x["addrs"]:
            if n["ip"] not in skip and n.get("prefixlen", 0) < ip.max_prefixlen and n.get("scope") == "global" and ip in ipaddress.ip_network(f"{n['ip']}/{n['prefixlen']}", strict=False):
                return x["name"]
    d = next((r.get("dev") for r in _json(f"-{ip.version}", "route", "show", "default") if r.get("dev")), "") or main(l, set(skip))["dev"]
    need(d, "no network card for this address was found, choose one")
    return d


def _mac(dev: str) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        return fcntl.ioctl(s.fileno(), 0x8927, struct.pack("256s", dev.encode()[:15]))[18:24]


def _arp(s, mac: bytes, src: str, dst: str) -> None:
    s.send(b"\xff" * 6 + mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x800, 6, 4, 1) + mac + socket.inet_aton(src) + bytes(6) + socket.inet_aton(dst))


def taken(dev: str, a: str, wait=.5) -> str:
    """The hardware address of another device that already has this IPv4 address."""
    with contextlib.suppress(OSError):
        mac = _mac(dev)
        if mac == bytes(6):
            return ""
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x806)) as s:
            s.bind((dev, 0x806))
            for _ in range(2):
                _arp(s, mac, "0.0.0.0", a)
                end = time.monotonic() + wait
                while time.monotonic() < end:
                    s.settimeout(max(.01, end - time.monotonic()))
                    try:
                        b = s.recv(128)
                    except socket.timeout:
                        break
                    if len(b) >= 42 and b[12:14] == b"\x08\x06" and b[28:32] == socket.inet_aton(a) and b[22:28] not in (mac, bytes(6)):
                        return b[22:28].hex(":")
    return ""


def announce(dev: str, a: str) -> None:
    """Tells the network where an IPv4 address is now. IPv6 does it by itself."""
    if ":" not in a:
        with contextlib.suppress(OSError):
            mac = _mac(dev)
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x806)) as s:
                s.bind((dev, 0x806))
                _arp(s, mac, a, a)


def put(dev: str, a: str, life=0) -> None:
    """Adds or refreshes an address. An IPv6 one is never chosen as a source by the system itself."""
    v6 = ":" in a
    t = ["valid_lft", str(life) if life else "forever", "preferred_lft", "0" if v6 else str(life) if life else "forever"]
    code, out = run("ip", "addr", "replace", f"{a}/{128 if v6 else 32}", "dev", dev, *t)
    need(not code, f"the address {a} could not be added: {out.strip()[-200:]}")


class Keeper:
    """files(): texts of nginx. path: where it remembers the addresses that it added."""

    def __init__(self, files, path: str):
        self.files, self.path, self.lock, self.wake = files, path, threading.RLock(), threading.Event()
        self.bad: dict = {}                                      # address -> {why, by, next}
        try:
            with open(path, encoding="utf-8") as f:
                self.mine = {str(k): str(v) for k, v in json.load(f).items()}
        except (OSError, ValueError, AttributeError):
            self.mine = {}                                       # address -> card

    def _keep(self) -> None:
        with open(self.path + ".new", "w", encoding="utf-8") as f:
            json.dump(self.mine, f)
        os.replace(self.path + ".new", self.path)

    def _refuse(self, a: str, l: list[dict]) -> None:
        """Addresses whose loss would hurt: the ones of the server, its gateway and its name servers."""
        m = main(l, {*self.mine})
        need(a not in (m["v4"], m["v6"]), f"{a} is the main address of this server, services on it use the default one")
        for v in (4, 6):
            need(all(r.get("gateway") != a for r in _json(f"-{v}", "route")), f"{a} is the gateway of this server")
        with contextlib.suppress(OSError), open("/etc/resolv.conf") as f:
            need(a not in re.findall(r"^nameserver\s+(\S+)", f.read(), re.M), f"{a} is a name server of this server")

    def check(self, a: str, dev: str, l: list[dict]) -> str:
        """The card for a new address when nobody else has it."""
        d = card(a, dev, l, self.mine)
        by = taken(d, a) if ":" not in a else ""
        if by:
            raise Used(a, by)
        return d

    def attempt(self, x: dict, busy: dict) -> dict:
        """New addresses are on trial first: they disappear by themselves unless they are saved."""
        with self.lock:
            l, out = links(), {}
            there = {a["ip"]: c["name"] for c in l for a in c["addrs"]}
            for a in (x["v4"], x["v6"]):
                if not a:
                    continue
                need(a not in busy, f"{a} is used by {busy.get(a)}")
                if a in there and a not in self.mine:
                    self._refuse(a, l)
                    out[a] = {"state": "system", "dev": there[a]}
                    continue
                if a in self.mine and a in there and (not x["dev"] or x["dev"] == there[a]):
                    out[a] = {"state": "up", "dev": there[a]}
                    continue
                if a not in self.mine:
                    self._refuse(a, l)
                d = self.check(a, x["dev"], l)
                nonlocal_bind()
                if a not in there:
                    self.mine[a] = d
                    self._keep()
                    put(d, a, TRY)
                    announce(d, a)
                out[a] = {"state": "try", "dev": d}
            time.sleep(1.2 if x["v6"] and out[x["v6"]]["state"] == "try" else 0)
            if x["v6"] and self._failed(links(), x["v6"]):
                self._drop(x["v6"])
                raise Used(x["v6"], "")
            return out

    @staticmethod
    def _failed(l, a) -> bool:
        return any(n["ip"] == a and n.get("dadfailed") for c in l for n in c["addrs"])

    def _drop(self, a: str) -> None:
        for c in links():
            for n in c["addrs"]:
                if n["ip"] == a and n.get("prefixlen") == (128 if ":" in a else 32):
                    run("ip", "addr", "del", f"{a}/{n['prefixlen']}", "dev", c["name"])
        self.mine.pop(a, None)
        self._keep()

    def step(self, now=False) -> None:
        """Puts cards into the state that the configuration wants."""
        with self.lock:
            try:
                want = {x[k]: x for x in vip.read(self.files())["l"] for k, v in (("v4", 4), ("v6", 6)) if x[k] and vip.address(x[k], v)}
            except ModelError:
                return                                           # a damaged file changes nothing
            if not want and not self.mine:
                return
            if want:
                nonlocal_bind()
            l = links()
            there = {a["ip"]: (c["name"], a) for c in l for a in c["addrs"]}
            for a in [a for a in self.mine if a not in want]:
                if a not in there:
                    self.mine.pop(a)
                    self._keep()
                elif there[a][1].get("valid_life_time", 1 << 32) > TRY:       # one on trial leaves by itself
                    self._drop(a)
            self.bad = {a: b for a, b in self.bad.items() if a in want}
            for a, x in want.items():
                have = there.get(a)
                if have and a not in self.mine:
                    self.bad.pop(a, None)                        # the system manages it
                    continue
                if have and self._failed(l, a):
                    self._drop(a)
                    self.bad[a] = {"why": "used", "by": "", "next": time.monotonic() + 60}
                    continue
                b = self.bad.get(a)
                if b and not now and time.monotonic() < b["next"]:
                    continue
                try:
                    if have:
                        d = x["dev"] or have[0]
                        if d == have[0] and have[1].get("valid_life_time", 1 << 32) > 1 << 31:
                            self.bad.pop(a, None)
                            continue
                        if d != have[0]:
                            need(any(c["name"] == d for c in l), f"the network card {d} does not exist")
                            self._drop(a)
                    else:
                        d = self.check(a, x["dev"], l)
                    self.mine[a] = d
                    self._keep()                                 # first remembered, then added, so nothing is ever left behind
                    put(d, a)
                    announce(d, a)
                    self.bad.pop(a, None)
                except Used as e:
                    self.bad[a] = {"why": "used", "by": e.by, "next": time.monotonic() + 60}
                except (ModelError, OSError) as e:
                    self.bad[a] = {"why": "error", "by": str(e), "next": time.monotonic() + 30}

    def show(self) -> dict:
        """State of every address and the default one."""
        with self.lock:
            l, t = links(), vip.read(self.files())
            there = {a["ip"]: c["name"] for c in l for a in c["addrs"]}
            st = {}
            for a in vip.addresses(t):
                b = self.bad.get(a)
                st[a] = {"state": b["why"], "by": b["by"], "dev": there.get(a, "")} if b else {"state": "up" if a in self.mine else "system", "dev": there[a]} if a in there else {"state": "wait", "dev": ""}
            m = main(l, {*self.mine, *vip.addresses(t)})
            return {"main": m, "state": st, "cards": [{"name": x["name"], "up": x["up"], "addrs": [f"{a['ip']}/{a.get('prefixlen')}" for a in x["addrs"] if a.get("scope") == "global"]} for x in l]}

    def run(self) -> None:
        """At the start, after every change of the network and regularly."""
        threading.Thread(target=self._listen, daemon=True).start()
        while True:
            try:
                self.step()
            except Exception as e:                               # noqa: BLE001
                print("virtual addresses:", repr(e), flush=True)
            self.wake.wait(20)
            time.sleep(.5)
            self.wake.clear()

    def _listen(self) -> None:
        while True:
            with contextlib.suppress(OSError), subprocess.Popen(["ip", "-o", "monitor", "address", "link"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
                for _ in p.stdout:
                    self.wake.set()
            time.sleep(10)


class Used(ModelError):
    def __init__(self, a, by):
        super().__init__(f"{a} is already used by another device in the network" + (f" ({by})" if by else ""))
        self.by = by
