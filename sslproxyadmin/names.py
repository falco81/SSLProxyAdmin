"""Names of addresses from DNS (PTR records).

No request ever waits for DNS: what is known is added to the answer at once, the rest is looked up by a few
threads and the page asks for it a moment later. Found names are kept in the database for a week."""
from __future__ import annotations

import ipaddress
import queue
import re
import socket
import threading
import time

from .store import connect

THREADS, WAITING, KEEP = 16, 3000, 50000
WEEK, DAY, SOON = 7 * 86400, 86400, 600              # a name, no name, DNS did not answer
NAME = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?\Z")
BARE = re.compile(r"^(?:\w+://)?(?:\[([^\]]*)\].*|([\d.]+)(?::\d+)?(?:/(?!\d).*)?)$")
_known: dict = {}                                    # address: (name or "", until)
_asked: set = set()
_q: queue.Queue = queue.Queue(WAITING)
_lock = threading.Lock()
_ready = False


def lookup(ip: str) -> tuple[str, int]:
    """(name, for how long it is valid). The name comes from a stranger, so only a real name of a machine is taken."""
    try:
        name = socket.gethostbyaddr(ip)[0].rstrip(".")
    except socket.herror as e:
        return "", DAY if e.errno in (1, 4) else SOON
    except (OSError, UnicodeError):
        return "", SOON
    return (name.lower(), WEEK) if name != ip and NAME.match(name) else ("", DAY)


def _work():
    while True:
        ip = _q.get()
        name, keep = lookup(ip)
        until = int(time.time()) + keep
        with _lock:
            _known[ip] = (name, until)
            _asked.discard(ip)
        if keep > SOON:
            try:
                with connect() as c:
                    c.execute("INSERT OR REPLACE INTO names(ip,name,until) VALUES(?,?,?)", (ip, name, until))
            except Exception:                        # only a memory, the name will be looked up again
                pass


def start():
    """Loads the remembered names and starts the threads."""
    global _ready
    with connect() as c:
        c.execute("DELETE FROM names WHERE until<?", (int(time.time()),))
        c.execute("DELETE FROM names WHERE ip NOT IN (SELECT ip FROM names ORDER BY until DESC LIMIT ?)", (KEEP,))
        _known.update({x["ip"]: (x["name"], x["until"]) for x in c.execute("SELECT ip,name,until FROM names")})
    for _ in range(THREADS):
        threading.Thread(target=_work, daemon=True).start()
    _ready = True


def find(ips) -> dict:
    """{address: name, "" without one, None when it is not known yet}. The unknown ones are put in the queue."""
    now, out = time.time(), {}
    with _lock:
        if len(_known) > KEEP * 2:
            _known.clear()
        for ip in ips:
            k = _known.get(ip)
            if k and k[1] > now:
                out[ip] = k[0]
                continue
            out[ip] = k[0] if k else None            # an old name is better than none until the new one comes
            if _ready and ip not in _asked:
                try:
                    _q.put_nowait(ip)
                    _asked.add(ip)
                except queue.Full:
                    pass
    return out


def address(s) -> str:
    """An address written the usual way, without a scheme, port and brackets, or "" for a network and anything else."""
    try:
        s = BARE.sub(r"\1\2", str(s))
        a = ipaddress.ip_address(s[:-3] if s.endswith("/32") else s[:-4] if s.endswith("/128") else s)
        return "" if a.is_loopback or a.is_unspecified or a.is_multicast else str(a)
    except ValueError:
        return ""


def among(o, limit: int = 1500) -> dict:
    """Names of all addresses in an answer: visitors, networks with one address and servers behind the proxy."""
    ips, todo = {}, [o]
    while todo and len(ips) < limit:
        x = todo.pop()
        if isinstance(x, list):
            todo.extend(y for y in x if isinstance(y, (dict, list)))
        elif isinstance(x, dict):
            for k in ("ip", "net", "addr", "target", "up", "k"):
                if isinstance(x.get(k), str) and (k != "k" or "cc" in x):
                    ips.update(dict.fromkeys(x[k].split(", ") if k == "up" else (x[k],), 1))
            todo.extend(y for y in x.values() if isinstance(y, (dict, list)))
    return find(dict.fromkeys(a for a in map(address, ips) if a))
