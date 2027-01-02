"""Root helper. Listens on a local socket, serves only the account of the web and does only the listed operations.

Changes of nginx are tried on a copy first, then written, loaded, and taken back when nginx does not accept them."""
from __future__ import annotations

import base64
import collections
import contextlib
import difflib
import fcntl
import functools
import glob
import grp
import gzip
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import socketserver
import sqlite3
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from . import __version__, apps, backtest, certfile, balance, clientcert, collect, delivery, fw, ldap, login, mikrotik, model, monitor, people, plan, query, radius, release, revoked, shield, traffic, vip, vipnet

SOCK = os.environ.get("SPA_SOCK", "/run/sslproxyadmin-agent/agent.sock")
STATE = os.environ.get("SPA_STATE", "/var/lib/sslproxyadmin/root")
USER = os.environ.get("SPA_USER", "sslproxyadmin")
STACK = "/opt/sslproxyadmin/app/stack"
IPT = {4: "/etc/sysconfig/iptables", 6: "/etc/sysconfig/ip6tables"}
SSHD, SYSCTL, KEYS = "/etc/ssh/sshd_config.d/10-hardening.conf", "/etc/sysctl.d/90-sslproxy.conf", "/root/.ssh/authorized_keys"
EDITABLE = re.compile(r"/etc/nginx/(nginx\.conf|(conf\.d|snippets|stream\.d)/[\w.-]+\.conf(\.off)?|waf/[\w.-]+\.conf|waf/crs/crs-setup\.conf)")
LIMIT = 80 << 20


class AgentError(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise AgentError(msg)


def run(*cmd, timeout=60, stdin: str | bytes | None = None, ok=False) -> tuple[int, str]:
    """(exit code, output). With ok=True a failure raises."""
    b = stdin.encode() if isinstance(stdin, str) else stdin
    try:
        r = subprocess.run([str(c) for c in cmd], input=b, stdin=subprocess.DEVNULL if b is None else None, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                           env={**os.environ, "LC_ALL": "C.UTF-8"})
        code, out = r.returncode, r.stdout.decode("utf-8", "replace")
    except FileNotFoundError:
        code, out = 127, f"{cmd[0]} is not installed"
    except subprocess.TimeoutExpired:
        code, out = 124, f"{cmd[0]} did not finish in {timeout} s"
    if ok and code:
        raise AgentError(out.strip()[-1500:] or f"{cmd[0]} failed")
    return code, out


def read(p: str, default="") -> str:
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def write(p: str, data: str | bytes, mode: int | None = None) -> None:
    """Whole file at once, owner and rights of the old one stay."""
    b = data.encode() if isinstance(data, str) else data
    try:
        st = os.stat(p)
    except FileNotFoundError:
        st = None
    fd, t = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".spa-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(b)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(t, mode if mode is not None else (st.st_mode & 0o777 if st else 0o644))
        if st:
            os.chown(t, st.st_uid, st.st_gid)
        os.replace(t, p)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(t)
        raise
    if shutil.which("restorecon"):
        run("restorecon", p)


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def jload(p: str, default):
    try:
        return json.loads(read(p))
    except ValueError:
        return default


CONFIG = STATE + "/config.json"
config_lock = threading.Lock()


def config(**new) -> dict:
    with config_lock:
        c = jload(CONFIG, {})
        if new:
            c.update(new)
            write(CONFIG, json.dumps(c, indent=1), 0o600)
        return c


# -------------------------------------------------------------- nginx files

apply_lock = threading.RLock()


def nginx_files() -> dict:
    """{path: text} of everything that can be edited."""
    out = {}
    for p in [model.ETC + "/nginx.conf", *glob.glob(model.CONF + "/*"), *glob.glob(model.SNIP + "/*"), *glob.glob(balance.STREAM + "/*"), *glob.glob(model.WAF + "/*.conf"), model.WAF + "/crs/crs-setup.conf"]:
        if EDITABLE.fullmatch(p) and os.path.isfile(p) and p != shield.ET:
            out[p] = read(p)
    return out


RAW = STATE + "/lists"


def arrange(feeds: list, sure: list | None = None) -> bool:
    """Writes lists of addresses for nginx without networks that an earlier list has too, nginx warns about each of them.
    Whole lists stay in RAW, so nothing is missing when one is switched off. sure: lists that are certainly in use."""
    os.makedirs(RAW, mode=0o700, exist_ok=True)
    seen, changed = set(), False
    for k in (f for f in shield.FEEDS if f in feeds):
        p, raw = f"{shield.LISTS}/{k}.list", f"{RAW}/{k}.list"
        if not os.path.exists(raw):
            if not os.path.exists(p):
                continue
            write(raw, read(p), 0o600)                           # from a version that did not keep them
        l = read(raw).splitlines()
        t = "".join(x + "\n" for x in l if x not in seen)
        if sure is None or k in sure:
            seen.update(l)
        if t != read(p):
            write(p, t, 0o644)
            changed = True
    return changed


def prepare(changes: dict, now: dict | None = None) -> None:
    """Folders and downloaded files that the new configuration mentions, and ports that SELinux must know."""
    for d in (balance.STREAM, shield.LISTS, balance.DH):
        os.makedirs(d, mode=0o755, exist_ok=True)
    t = "\n".join(x for x in changes.values() if x)
    for p in re.findall(re.escape(shield.LISTS) + r"/\w+\.list", t) + ([shield.ET] if shield.ET in t else []):
        if not os.path.exists(p):
            write(p, "" if p != shield.ET else "# nothing has been downloaded yet\n", 0o644)
    if changes.get(shield.SHIELD):
        arrange(shield.read(changes)["feeds"], shield.read({shield.SHIELD: read(shield.SHIELD)})["feeds"])
    if login.KEY in t:
        login_ready()
    selinux_ports({**(now or {}), **changes})
    if changes.get(vip.FILE) or vip.FILE in (now or {}):
        vipnet.nonlocal_bind()                                   # nginx opens the addresses already when it tries the configuration


def moved(now: dict, ch: dict) -> dict:
    """Ports that go from all addresses to chosen ones or back. nginx cannot open a new socket while the old one is there, so these ports are closed first."""
    def wide(files):
        out: dict = {}
        for p, t in files.items():
            if p.startswith(balance.STREAM + "/20-") and p.endswith(".conf"):
                for m in re.finditer(r"(?m)^[ \t]*listen\s+([^;{}#]+);", t or ""):
                    a = m[1].split()
                    h, port = vip.split(a[0])
                    if "udp" not in a:
                        for n in balance.port_list(port):
                            out.setdefault((n, ":" in h), {}).setdefault(h in vip.ANY, set()).add(p)
        return out
    old, new = wide(now), wide({**now, **ch})
    gone = {p for k, v in old.items() if k in new and (True in v) != (True in new[k]) for l in v.values() for p in l}
    return {p: None for p in gone}


def listens(files: dict) -> set:
    """(protocol, port or range) of everything that nginx listens on."""
    out = set()
    for p, t in files.items():
        if p.endswith(".conf"):
            for m in re.finditer(r"(?m)(?:^|[{;])[ \t]*listen\s+([^;{}#]+);", t or ""):
                a = m.group(1).split()
                n = re.search(r"(?:^|:)(\d+(?:-\d+)?)$", a[0])
                if n:
                    out.add(("udp" if "udp" in a else "tcp", n.group(1)))
    return out


known_ports: set = set()


def selinux_ports(files: dict) -> bool:
    """SELinux lets nginx listen only on ports that it knows as ports of a web server. True when something was added."""
    want = listens(files) - known_ports
    if not want or not shutil.which("semanage") or run("getenforce")[1].strip() not in ("Enforcing", "Permissive"):
        return False
    have: set = set()
    for l in run("semanage", "port", "-l")[1].splitlines():
        f = l.replace(",", " ").split()
        if len(f) > 2 and f[0] == "http_port_t":
            for x in f[2:]:
                a, _, b = x.partition("-")
                have |= {(f[1], n) for n in range(int(a), int(b or a) + 1)}
    added = False
    for proto, x in sorted(want):
        if not all((proto, n) in have for n in balance.port_list(x)):
            if run("semanage", "port", "-a", "-t", "http_port_t", "-p", proto, x, timeout=120)[0]:
                code, out = run("semanage", "port", "-m", "-t", "http_port_t", "-p", proto, x, timeout=120)
                if code:
                    raise AgentError(f"SELinux does not let nginx listen on port {x}: " + out.strip()[-300:])
            added = True
        known_ports.add((proto, x))
    return added


def nginx_test(changes: dict) -> tuple[bool, str]:
    """Tries the configuration with the changes on a copy that only this process sees in the place of /etc/nginx."""
    d = tempfile.mkdtemp(prefix="try-", dir=os.path.dirname(SOCK))
    try:
        run("cp", "-a", model.ETC, d + "/nginx", ok=True)
        for p, t in changes.items():
            c = d + "/nginx" + p[len(model.ETC):]
            if t is None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(c)
            else:
                os.makedirs(os.path.dirname(c), exist_ok=True)
                with open(c, "wb") as f:
                    f.write(t.encode() if isinstance(t, str) else t)
        code, out = run("unshare", "-m", "sh", "-c", 'mount --make-rprivate / && mount --bind "$1" /etc/nginx || exit 99; nginx -t', "sh", d + "/nginx", timeout=120)
        if code == 99:
            raise AgentError("the configuration could not be tried on a copy: " + out.strip()[-500:])
        lines = [l for l in out.splitlines() if "[notice]" not in l]
        return code == 0, "\n".join(lines).strip()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def put_files(changes: dict) -> None:
    for p, t in changes.items():
        if t is None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(p)
        else:
            write(p, t)


def nginx_reload() -> None:
    """Loads the configuration and finds out whether nginx really took it."""
    log = "/var/log/nginx/error.log"
    size = os.path.getsize(log) if os.path.exists(log) else 0
    main = run("systemctl", "show", "-p", "MainPID", "--value", "nginx")[1].strip()
    workers = lambda: set(run("pgrep", "-P", main)[1].split())
    old = workers()
    code, out = run("systemctl", "reload", "nginx")
    if code:
        raise AgentError("nginx did not load the configuration: " + out.strip()[-800:])
    end = time.time() + 90                                       # thousands of rules of the WAF take many seconds; new workers start only when all is well
    while True:
        new = ""
        time.sleep(.3)
        fresh = workers() - old
        with contextlib.suppress(OSError), open(log, encoding="utf-8", errors="replace") as f:
            f.seek(size)
            new = f.read(1 << 20)
        bad = [l for l in new.splitlines() if "[emerg]" in l]
        if bad:
            raise AgentError("nginx refused the configuration: " + bad[-1][-500:])
        if fresh:
            break
        if time.time() > end:
            raise AgentError("nginx did not load the configuration in time")
    if run("systemctl", "is-active", "nginx")[1].strip() != "active":
        raise AgentError("nginx is not running after the change")


def diff(a: str | None, b: str | None, p: str) -> str:
    return "\n".join(difflib.unified_diff((a or "").splitlines(), (b or "").splitlines(), p, p, lineterm="", n=3))


HIST = STATE + "/history"


def remember(before: dict, after: dict, user: str, note: str, kind="nginx") -> str:
    hid = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() // 1000 % 1000000:06d}"
    write(f"{HIST}/{hid}.json", json.dumps({"id": hid, "at": int(time.time()), "user": user, "note": note, "kind": kind, "before": before, "after": after}, ensure_ascii=False), 0o600)
    for p in sorted(glob.glob(HIST + "/*.json"))[:-500]:
        os.unlink(p)
    if kind == "nginx":
        known(nginx_files())
    return hid


def known(files: dict | None = None) -> dict:
    """What the files looked like after the last change that is in the history."""
    p = STATE + "/known.json"
    if files is not None:
        write(p, json.dumps(files, ensure_ascii=False), 0o600)
        return files
    return jload(p, {})


def outside() -> None:
    """Puts changes made on the server (by hand, by another program) into the history."""
    if not apply_lock.acquire(blocking=False):
        return
    try:
        old, now = known(), nginx_files()
        if not old:
            known(now)
            return
        ch = {p for p in {*old, *now} if old.get(p) != now.get(p)}
        if ch:
            newest = max([os.path.getmtime(p) for p in ch if os.path.exists(p)] or [0])
            if time.time() - newest > 20:                        # somebody may be still writing
                remember({p: old.get(p) for p in ch}, {p: now.get(p) for p in ch}, "", "edited on the server")
    finally:
        apply_lock.release()


def op_files(_):
    f = nginx_files()
    return {"files": f, "sha": {p: sha(t) for p, t in f.items()}}


def op_apply(a):
    """Tries, writes and loads changed files. With dry=True it only tries and shows the differences."""
    ch, base = a["changes"], a.get("base") or {}
    need(isinstance(ch, dict) and len(ch) < 200, "wrong request")
    for p, t in ch.items():
        need(isinstance(p, str) and EDITABLE.fullmatch(p), f"{p} cannot be edited here")
        need(t is None or isinstance(t, str) and len(t) < 2 << 20 and "\0" not in t, f"wrong content of {p}")
        need(not os.path.islink(p), f"{p} is a link")
    with apply_lock:
        now = nginx_files()
        for p in ch:
            if p in base and base[p] != (sha(now[p]) if p in now else None):
                raise AgentError(f"conflict: {p} was changed in the meantime, load the page again")
        if any("$pass_net" in (t or "") for p, t in ch.items() if p != model.BLOCK) and "$pass_net" not in (ch.get(model.BLOCK) or now.get(model.BLOCK, "")):
            ch = {**ch, model.BLOCK: model.passing({**now, **ch})[model.BLOCK]}      # the list is from an older version
        ch = {**ch, **revoked.apply({**now, **ch})}              # lists of revoked certificates belong everywhere where their authority is
        ch = {p: t for p, t in ch.items() if now.get(p) != t}
        out = {"changed": [{"path": p, "diff": diff(now.get(p), t, p), "state": "new" if p not in now else "deleted" if t is None else "changed"} for p, t in sorted(ch.items())]}
        if not ch:
            return {**out, "ok": True}
        prepare(ch, now)
        ok, text = nginx_test(ch)
        if not ok:
            return {**out, "ok": False, "error": text}
        if a.get("dry"):
            return {**out, "ok": True}
        before = {p: now.get(p) for p in ch}
        first = moved(now, ch) if any(p.startswith(balance.STREAM + "/") for p in ch) else {}
        before.update({p: now.get(p) for p in first})
        try:
            if first:
                put_files(first)
                nginx_reload()
                time.sleep(1)                                    # old processes may still hold the sockets for a moment
                put_files({p: now[p] for p in first if p not in ch})
            put_files(ch)
            nginx_reload()
        except AgentError as e:
            put_files(before)
            with contextlib.suppress(AgentError):
                nginx_reload()
            return {**out, "ok": False, "error": str(e), "restored": True}
        out["id"] = remember({p: before[p] for p in ch}, ch, str(a.get("user", ""))[:80], str(a.get("note", ""))[:300])
        if COL and model.BLOCK in ch:
            with contextlib.suppress(OSError, ValueError, sqlite3.Error):
                COL.blocks_changed(model.block_read(now), model.block_read(ch), str(a.get("user", ""))[:80])
        if VIPS and vip.FILE in ch:
            VIPS.step(True)
        if ROUTER and {model.BLOCK, model.GEO} & set(ch):        # an allowed address leaves the router at once
            with contextlib.suppress(OSError, ValueError, sqlite3.Error):
                ROUTER.tidy()
        return {**out, "ok": True}


quick: dict = {"sig": None, "files": {}}


def quick_files() -> dict:
    """nginx_files() for something that asks every second."""
    sig = []
    for p in [model.ETC + "/nginx.conf", *glob.glob(model.CONF + "/*"), *glob.glob(model.SNIP + "/*"), *glob.glob(balance.STREAM + "/*")]:
        with contextlib.suppress(OSError):
            st = os.stat(p)
            sig.append((p, st.st_mtime_ns, st.st_ino, st.st_size))
    if sig != quick["sig"]:
        quick.update(sig=sig, files=nginx_files())
    return quick["files"]


def monitor_put(ch: dict, base: dict) -> None:
    """Takes servers out of groups or back. It happens by itself and often, so it is in the log of monitors and not in the history."""
    with apply_lock:
        now = nginx_files()
        need(all(now.get(p) == base.get(p) for p in ch), "the files have just been changed")
        ok, text = nginx_test(ch)
        need(ok, text)
        before = {p: now.get(p) for p in ch}
        put_files(ch)
        try:
            nginx_reload()
        except AgentError:
            put_files(before)
            with contextlib.suppress(AgentError):
                nginx_reload()
            raise
        k = known()
        if k and all(k.get(p) == before[p] for p in ch):
            k.update(ch)
            known({p: t for p, t in k.items() if t is not None})


MONITORS = monitor.Monitors(quick_files, monitor_put, lambda *r: COL.checked(*r))


def watch_monitors():
    try:
        if not COL.q("SELECT 1 FROM mon LIMIT 1"):               # the log of versions before 1.28.1
            for e in jload(STATE + "/monitors.json", []):
                COL.checked(str(e["group"]), str(e["addr"]), "ready" if e.get("why") == "ready" else "up" if e.get("ok") else "down", e, int(e["t"]))
    except Exception as e:                                      # noqa: BLE001
        print("monitors:", repr(e), flush=True)
    while True:
        try:
            MONITORS.step()
        except Exception as e:                                  # noqa: BLE001
            print("monitors:", repr(e), flush=True)
            time.sleep(10)
        time.sleep(1)


VIPS: vipnet.Keeper | None = None


def op_vips(_):
    return VIPS.show()


def op_vip_try(a):
    """Adds a new address for a while. It stays only when it is saved, so an address that cuts somebody off disappears by itself."""
    f = quick_files()
    x, busy = vip.clean(f, a.get("old") or None, a["vip"]), {}
    client = str(a.get("client") or "")
    if client:
        busy[client] = "you"
    for p in balance.pools(f):
        busy.update({s["addr"].rpartition(":")[0].strip("[]"): p["name"] for s in p["servers"]})
    for p in balance.ports(f):
        busy.update({s["addr"].rpartition(":")[0].strip("[]"): p["name"] for s in balance.port_servers(p, {}) if s.get("addr")})
    for s in model.sites(f):
        busy.update({(urlsplit(l["target"]).hostname or ""): s["names"][0] for l in s["locations"] if l["kind"] == "proxy"})
    return {"addresses": VIPS.attempt(x, busy)}


def leaves(a: dict, f: dict | None = None) -> dict:
    """The source addresses for a test of servers, the same as nginx would have with these settings."""
    s = a.get("source")
    if not isinstance(s, dict):
        return {}
    f = f or quick_files()
    g = str(s.get("group") or "")
    if g and not s.get("src"):
        return vip.bind(vip.of_group(f, g, used_ports(f)))
    return vip.bind(vip.source(vip.read(f), s.get("vips") if isinstance(s.get("vips"), list) else None, str(s.get("src") or "")))


def used_ports(f: dict) -> list:
    return [{**p, "uses": balance.port_groups(p)} for p in balance.ports(f)]


def op_monitors(_):
    return MONITORS.show()


def op_monitor_back(a):
    """Returns a server that passes its checks again and waits for a person."""
    MONITORS.back(str(a["group"]), str(a["addr"]))
    return {"ok": True}


def check_of(m) -> dict:
    """Settings of a monitor from a form, with a client certificate only from the list."""
    need(isinstance(m, dict) and all(isinstance(x, dict) for x in m.get("more") or []), "wrong request")
    own = lambda x: {**x, **{k: v for k, v in backend_cert({"cert": x.get("cert")}).items() if k in ("cert", "key")}}
    return monitor.clean({**own(m), "more": [own(x) for x in m.get("more") or []]})


def watched(a: dict, l: list, f: dict) -> dict:
    """Results of active monitors for a test: server -> (settings, result). watch: monitors of a form, a server alone or groups by name."""
    jobs: dict = {}
    groups = {p["name"]: p for p in balance.pools(f)}
    source = a["source"] if isinstance(a.get("source"), dict) else {}
    for w in (a.get("watch") or [])[:20]:
        need(isinstance(w, dict), "wrong request")
        g = groups.get(str(w.get("group") or ""))
        if w.get("group") and not (g and g["monitor"]):
            continue
        m = check_of(g["monitor"] if g else w.get("monitor"))
        if not g and a.get("proto") == "udp":
            m = monitor.web_ports(m)
        src = m.get("src") or g and g.get("src") or source.get("src") or ""
        m["bind"] = leaves({"source": {**source, "src": src}}, f)
        for s in [x["addr"] for x in g["servers"]] if g else [balance.server_addr(s) for s in w.get("servers") or [] if str(s).strip()]:
            if s in l:
                jobs.setdefault(s, m)
    if not jobs:
        return {}
    with ThreadPoolExecutor(8) as ex:
        return dict(zip(jobs, zip(jobs.values(), ex.map(lambda s: monitor.check(s, jobs[s]), jobs))))


def op_monitor_test(a):
    """One check of each server with settings that may not be saved yet."""
    m = check_of(a["monitor"])
    if isinstance(a.get("source"), dict) and a["source"].get("udp"):
        m = monitor.web_ports(m)
    l = list(dict.fromkeys(balance.server_addr(s) for s in a["servers"] if str(s).strip()))[:20]
    need(l, "a group needs at least one server")
    with ThreadPoolExecutor(8) as ex:
        m["bind"] = leaves(a)
        return {"servers": [{"addr": s, **r} for s, r in zip(l, ex.map(lambda s: monitor.check(s, m), l))]}


def op_nginx_test(_):
    ok, text = nginx_test({})
    return {"ok": ok, "text": text}


def op_history(a):
    out = []
    for p in sorted(glob.glob(HIST + "/*.json"), reverse=True)[:int(a.get("limit", 200))]:
        d = jload(p, None)
        if d:
            out.append({**{k: d.get(k) for k in ("id", "at", "user", "note", "kind")}, "files": sorted(d["after"])})
    return {"history": out}


def _hist(i) -> dict:
    need(re.fullmatch(r"[\d-]{10,40}", str(i)), "wrong change")
    d = jload(f"{HIST}/{i}.json", None)
    need(d, "this change is not in the history any more")
    return d


def op_history_get(a):
    d = _hist(a["id"])
    return {**{k: d.get(k) for k in ("id", "at", "user", "note", "kind")}, "changed": [
        {"path": p, "diff": diff(d["before"].get(p), t, p), "state": "new" if d["before"].get(p) is None else "deleted" if t is None else "changed"} for p, t in sorted(d["after"].items())]}


def op_history_back(a):
    """mode undo: the files of this change as they were before it. mode point: everything as it was right after it."""
    d = _hist(a["id"])
    if d["kind"] == "firewall":
        return op_fw_apply({"v4": d["before"]["v4"], "v6": d["before"]["v6"], "user": a.get("user"), "note": "undo"})
    need(d["kind"] == "nginx", "this change cannot be taken back here")
    ch = {}
    if a.get("mode") == "point":
        for p in sorted(glob.glob(HIST + "/*.json"), reverse=True):
            h = jload(p, {})
            if h.get("id", "") <= d["id"]:
                break
            if h.get("kind") == "nginx":
                ch.update(h["before"])
    else:
        ch = dict(d["before"])
    return op_apply({"changes": ch, "dry": a.get("dry"), "user": a.get("user"), "note": ("return to " if a.get("mode") == "point" else "undo ") + d["id"]})


# ------------------------------------------------------- statistics and logs

COL: collect.Collector | None = None
METER: traffic.Meter | None = None


def mmdb() -> str:
    return model.geo_read({model.GEO: read(model.GEO)})["db"] if os.path.exists(model.GEO) else "/usr/share/GeoIP/GeoLite2-Country.mmdb"


countries: dict = {}


def country(ip: str) -> str:
    if ip not in countries:
        if len(countries) > 20000:
            countries.clear()
        code, out = run("mmdblookup", "--file", mmdb(), "--ip", ip, "country", "iso_code", timeout=10)
        if code in (124, 127):                                   # the tool failed, the next question may succeed
            return "--"
        m = re.search(r'"([A-Z]{2})"', out)
        countries[ip] = m.group(1) if not code and m else "--"
    return countries[ip]


def op_cc(a):
    out = {}
    for ip in a["ips"][:100]:
        try:
            out[ip] = country(ipaddress.ip_address(ip).compressed)
        except ValueError:
            out[ip] = "--"
    return {"cc": out}


def window(a, default=0) -> tuple[int, int]:
    """The chosen time window; 0 on either side is without a limit."""
    try:
        return query.span(a, default)
    except ValueError as e:
        raise AgentError(str(e)) from None


def op_stats(a):
    since, until = window(a, 24)
    h = float(a.get("hours") or 24)
    need(h <= 9600, "wrong time")
    return COL.stats(h, a.get("site"), since if a.get("from") or a.get("to") else 0, until)


def op_traffic(a):
    """Bytes of every service between two looks, newer than `since`."""
    return METER.show(float(a.get("since") or 0)) if METER else {"now": time.time(), "ok": True, "l": [], "open": {}, "peaks": {}, "logs": []}


def op_traffic_log(a):
    h, k = int(a.get("hours") or 1), str(a.get("k") or "")
    need(h in (1, 24, 168, 720) and len(k) < 300, "wrong time")
    return COL.flow(k, h)


def op_events(a):
    return COL.events(window(a, 24), str(a.get("q") or "")[:query.MAX], min(200, int(a.get("limit") or 60)), max(0, int(a.get("offset") or 0)))


def op_robots(a):
    return COL.robots(window(a, 24), str(a.get("q") or "")[:query.MAX], min(200, int(a.get("limit") or 50)), max(0, int(a.get("offset") or 0)))


def op_blocks(a):
    """Log of blocked addresses, and how many there are now on every list."""
    f = {model.BLOCK: read(model.BLOCK)}
    return {**COL.blocks(window(a, 720), str(a.get("q") or "")[:query.MAX], min(200, int(a.get("limit") or 50)), max(0, int(a.get("offset") or 0))), "day": COL.q("SELECT COUNT(*) n FROM block WHERE act='add' AND t>?", int(time.time()) - 86400)[0]["n"],
            "counts": {"proxy": len(model.block_read(f)), "allowed": len(model.allow_read(f)), "router": ROUTER.count() if ROUTER else 0}}


def op_checks(a):
    """Log of active monitors."""
    return COL.checks(window(a, 168), str(a.get("q") or "")[:query.MAX], min(200, int(a.get("limit") or 50)), max(0, int(a.get("offset") or 0)))


def op_cache(a):
    """Memory of answers: how much is there, and its clearing. Only the one directory that nginx fills by itself."""
    n = size = 0
    for d, _, l in os.walk(delivery.STORE):
        for x in l:
            with contextlib.suppress(OSError):
                p = os.path.join(d, x)
                size += os.lstat(p).st_blocks * 512
                if re.fullmatch(r"[0-9a-f]{32}(?:\.\d+)?", x):
                    n += 1
                    if a.get("clear"):
                        os.unlink(p)
    return {"files": 0 if a.get("clear") else n, "bytes": 0 if a.get("clear") else size, "cleared": n if a.get("clear") else 0, "free": shutil.disk_usage("/var/cache").free, **delivery.cache_read({delivery.CACHE: read(delivery.CACHE)})}


def op_cache_clear(_):
    return op_cache({"clear": True})


hints: dict = {}


def op_suggest(a):
    """Values of one field of a log in the chosen time, most frequent first. `q` is the rest of the filter."""
    kind, field, part, q = str(a.get("kind")), str(a.get("field")), str(a.get("part") or "")[:200], str(a.get("q") or "")[:query.MAX]
    if kind in ("waf", "bots", "blocks", "monitor", "sign"):
        need(field in {"waf": collect.WAF_FIELDS, "bots": collect.BOT_FIELDS, "blocks": collect.BLOCK_FIELDS, "monitor": collect.MON_FIELDS, "sign": collect.SIGN_FIELDS}[kind], "unknown field")
        return {"values": COL.values(kind, field, part, window(a, 24), q)}
    need(field in collect.LOG_FIELDS.get(kind, {}), "unknown field")
    key = (kind, q, a.get("hours"), a.get("from"), a.get("to"))
    have = hints.get(key)
    if not have or time.time() - have[0] > 15:
        have = time.time(), op_log({"kind": kind, "q": q, "limit": 5001, **{k: a[k] for k in ("hours", "from", "to") if k in a}})["rows"]
        hints.clear()                                            # only the last question is remembered
        hints[key] = have
    get, cnt = collect.LOG_FIELDS[kind][field][1], {}
    for r in have[1]:
        v = get(r) if callable(get) else r.get(get)
        if v not in (None, "", "-"):
            x = cnt.setdefault(v, {"k": str(v), "n": 0, **({"cc": r["cc"]} if field == "address" else {})})
            x["n"] += 1
    return {"values": sorted((x for x in cnt.values() if part.lower() in x["k"].lower()), key=lambda x: -x["n"])[:40]}


def op_event(a):
    r = COL.q("SELECT * FROM waf WHERE id=?", int(a["id"]))
    need(r, "this record is not stored any more")
    e, p = r[0], f"{collect.LOGS}/{os.path.basename(r[0]['site'])}.log"
    log = tail_log(p, lambda l: collect.parse_access(l) if f" id={e['uid']}" in l else None, 1, None, 16 << 20) if e["uid"] else []
    return {**e, "rules": json.loads(e["rules"]), "req": log[0] if log else None}       # the same request with its times


def tail_lines(path: str, want, limit: int, scan: int = 48 << 20):
    """The newest lines that satisfy `want`, from the end of the file."""
    out, left, rest = [], scan, b""
    try:
        f = open(path, "rb")
    except OSError:
        return out
    with f:
        pos = f.seek(0, 2)
        while pos > 0 and left > 0 and len(out) < limit:
            n = min(1 << 18, pos)
            pos -= n
            left -= n
            f.seek(pos)
            l = (f.read(n) + rest).split(b"\n")
            rest = l[0] if pos else b""
            for x in reversed(l[1:] if pos else l):
                if x:
                    try:
                        r = want(x.decode("utf-8", "replace"))
                    except StopIteration:                        # the rest is too old
                        return out
                    if r is not None:
                        out.append(r)
                        if len(out) >= limit:
                            break
    return out


old_rows: dict = {}


def tail_log(path: str, want, limit: int, key=None, scan: int = 48 << 20, since: int = 0, until: int = 0, info: dict | None = None):
    """Like tail_lines, and goes on in the older files that logrotate put aside. They do not change, so what was found in them is remembered under `key`.

    With `since` rows have a time `t` and older ones end the search. `info["cut"]` says that a part of the window was too long to be searched."""
    done = False

    def fresh(l):
        nonlocal done
        r = want(l)
        if since and (r is OLD or r is not None and r["t"] < since):
            done = True
            raise StopIteration
        return r
    files = []
    for p in [path, *glob.glob(glob.escape(path) + "[.-]*")]:
        if p == path or re.fullmatch(r"[.-]\d+(?:\.gz)?", p[len(path):]):
            with contextlib.suppress(OSError):
                st = os.stat(p)
                files.append((p == path, st.st_mtime, st.st_size, p))
    files.sort(reverse=True)
    out, left = [], scan
    for i, (now, mtime, size, p) in enumerate(files):
        if len(out) >= limit or done or since and not now and mtime < since:
            break
        if until and i + 1 < len(files) and files[i + 1][1] > until + 60:      # everything in this file is newer
            continue
        if left <= 0:
            if info is not None:
                info["cut"] = True
            break
        if now:
            used = min(size, left)
            out += tail_lines(p, fresh, limit, left)
        else:
            k = (p, mtime, size, limit, key)
            if key is not None and k in old_rows:
                l, used = old_rows[k]
            elif p.endswith(".gz"):
                l, used = packed_tail(p, want, limit, left)
            else:
                l, used = tail_lines(p, lambda x: None if (r := want(x)) is OLD else r, limit, left), size
            if key is not None:
                if len(old_rows) >= 60:
                    old_rows.pop(next(iter(old_rows)), None)
                old_rows[k] = l, used
            new = [x for x in l if not since or x["t"] >= since]
            out += [dict(x) for x in new[:limit - len(out)]]
        if used > left and info is not None and len(out) < limit and not done:
            info["cut"] = True
        left -= used
    return out


def packed_tail(p: str, want, limit: int, left: int) -> tuple[list, int]:
    """The newest matching lines of a compressed log and its real size. One over the limit is left out."""
    l: collections.deque = collections.deque(maxlen=limit)
    try:
        with open(p, "rb") as f:
            f.seek(-4, 2)
            size = int.from_bytes(f.read(4), "little")
        if size > left:
            return [], size
        with gzip.open(p, "rb") as f:
            for x in f:
                r = want(x.decode("utf-8", "replace").rstrip("\n"))
                if r is not None and r is not OLD:
                    l.append(r)
    except (OSError, EOFError, ValueError):
        return [], 0
    return list(l)[::-1], size


OLD = {"t": 0}                                                   # a row that does not fit and is older than the window


def op_log(a):
    """access: requests of sites. error: messages of nginx. stream: ports. journal: messages of the system. `q` is in the language of query.py."""
    kind, q, limit = str(a.get("kind")), str(a.get("q") or "")[:query.MAX], min(5001, max(1, int(a.get("limit") or 200)))
    need(kind in collect.LOG_FIELDS, "unknown log")
    (since, until), fields, info = window(a), collect.LOG_FIELDS[kind], {}
    if collect.UID.fullmatch(q.strip().lower()):                 # a number from a visitor: when it happened does not matter
        q, since, until = "-".join(collect.UID.fullmatch(q.strip().lower()).groups()), 0, 0
    tree = query.parse(q, fields)
    fits = query.predicate(tree, fields)

    def judge(r, line):
        """The row when it belongs to the result. Old rows only end the search."""
        if until and r["t"] > until:
            return None
        return r if fits(r, line) else OLD if since and r["t"] < since else None
    o = {"since": since, "until": until, "info": info}
    if kind == "access":
        site, pages = query.only(tree, "site") or str(a.get("site") or ""), bool(a.get("pages"))
        paths = [p for p in glob.glob(collect.LOGS + "/*.log") if os.path.basename(p) not in ("error.log", "stream.log", "sslproxyadmin-refused.log", "client-certs.log")]
        names = sorted(os.path.basename(p)[:-4] for p in paths)
        if site:
            paths = [f"{collect.LOGS}/{site}.log"] if site in names else []
        rows = []
        for p in paths:
            s = os.path.basename(p)[:-4]

            def want(l, s="" if s == "access" else s):
                r = collect.parse_access(l)
                if not r:
                    return None
                r["site"], r["kind"] = s, collect.kind(r, s)
                if pages and collect.FILES.search(r["uri"].split("?")[0]):
                    return OLD if since and r["t"] < since else None
                return judge(r, l)
            rows += tail_log(p, want, max(limit, 1000) if a.get("sum") else limit, (kind, q, until, pages), **o)
        rows.sort(key=lambda r: -r["ts"])
        return {"rows": rows[:limit], "logs": names, **info, **({"sum": collect.summary(rows[:1000])} if a.get("sum") else {})}
    if kind == "error":
        def want(l):
            m = re.match(r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(\w+)\] \S+ (.*)", l)
            if not m or "ModSecurity: Access denied" in l or "libmodsecurity3 version" in l:
                return None
            return judge({"t": clock_of(m[1]), "level": m[2], "text": m[3][:2000]}, l)
        return {"rows": tail_log(collect.LOGS + "/error.log", want, limit, (kind, q, until), **o), **info}
    if kind == "stream":
        def want(l):
            r = collect.parse_l4(l)
            return judge(r, l) if r else None
        return {"rows": tail_log(collect.LOGS + "/stream.log", want, limit, (kind, q, until), **o), **info}
    unit, n = query.only(tree, "unit"), 20000 if tree else limit
    cmd = ["journalctl", "-o", "json", "--no-pager", "-r", "-n", str(n), *(["--since", f"@{since}"] if since else []), *(["--until", f"@{until + 1}"] if until else []),
           "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,PRIORITY,_SYSTEMD_UNIT,UNIT"]
    _, out = run(*cmd, *(["-u", unit] if re.fullmatch(r"\w[\w@.:-]{0,99}", unit) else []), timeout=60)
    rows, lines = [], out.splitlines()
    for l in lines:
        try:
            d = json.loads(l)
        except ValueError:
            continue
        m = d.get("MESSAGE")
        m = m if isinstance(m, str) else bytes(m or []).decode("utf-8", "replace") if isinstance(m, list) else ""
        src = str(d.get("SYSLOG_IDENTIFIER") or d.get("_COMM") or "")
        r = {"t": int(d.get("__REALTIME_TIMESTAMP", 0)) // 1000000, "src": src, "unit": str(d.get("UNIT") or d.get("_SYSTEMD_UNIT") or "").replace(".service", ""), "level": int(d.get("PRIORITY", 6)), "text": m[:4000]}
        if fits(r, f"{src} {m}"):
            rows.append(r)
            if len(rows) >= limit:
                break
    return {"rows": rows, **({"cut": True} if tree and len(rows) < limit and len(lines) >= n else {})}


_facets: dict = {}


def op_log_sum(a):
    """What can be chosen in a log and how its rows are spread in time. The choices do not depend on the filter, the chart does."""
    kind, q = str(a.get("kind")), str(a.get("q") or "")[:query.MAX]
    need(kind in ("error", "stream", "journal"), "unknown log")
    (since, until), key = window(a), (kind, str(a.get("hours") or ""), str(a.get("from") or ""), str(a.get("to") or ""))
    at, rows = _facets.get(key, (0, []))
    if time.monotonic() - at > 15 or not at:
        rows = op_log({**{k: v for k, v in a.items() if k in ("hours", "from", "to")}, "kind": kind, "limit": 5001})["rows"]
        while len(_facets) >= 8:
            _facets.pop(next(iter(_facets)), None)
        _facets[key] = time.monotonic(), rows

    def top(of, n=15, **more):
        c: dict = {}
        for r in rows:
            k = of(r)
            if k not in ("", None):
                x = c.setdefault(k, {"k": k, "n": 0, "bad": 0, **{m: r.get(f) for m, f in more.items()}})
                x["n"] += 1
                x["bad"] += bool(r.get("refused") or kind == "stream" and r["status"] != 200)
        return sorted(c.values(), key=lambda x: -x["n"])[:n]
    fits = query.predicate(query.parse(q, collect.LOG_FIELDS[kind]), collect.LOG_FIELDS[kind])
    shown = [r for r in rows if fits(r, " ".join(str(r.get(k) or "") for k in ("ip", "up", "src", "text")))] if q else rows
    out = {"n": len(rows), "more": len(rows) > 5000}
    if kind == "stream":
        names = {(p["proto"], str(p["listen"])): p["id"] for p in balance.ports(nginx_files())}
        bad = lambda r: r["refused"] or r["status"] != 200
        services = top(lambda r: f"{r['proto']} {r['port']}", port="port", proto="proto")
        for x in services:
            x["name"] = names.get((x["proto"].lower(), str(x["port"])), "")
        servers = top(lambda r: "" if r["refused"] or r["up"] == "-" else r["up"].split(",")[0].strip(), 10)
        return {**out, "services": services, "servers": servers, "ips": top(lambda r: r["ip"], 8, cc="cc"), "count": len(shown), "bad": sum(map(bool, map(bad, shown))), "bytes": sum(r["sent"] + r["got"] for r in shown),
                "longest": max((r["ms"] for r in shown), default=0), "names": {f"{k[0].upper()} {k[1]}": v for k, v in names.items()}, **collect.over_time(shown, since, until, bad)}
    bad = (lambda r: r["level"] <= 3) if kind == "journal" else (lambda r: r["level"] in ("emerg", "alert", "crit", "error"))
    return {**out, "levels": top(lambda r: r["level"]), **({"units": top(lambda r: r["unit"] or r["src"], unit="unit")} if kind == "journal" else {}), "count": len(shown), "bad": sum(map(bool, map(bad, shown))), **collect.over_time(shown, since, until, bad)}


@functools.lru_cache(maxsize=4096)
def clock_of(s: str) -> int:
    return int(time.mktime(time.strptime(s, "%Y/%m/%d %H:%M:%S")))


def op_geo_lookup(a):
    try:
        ip = str(ipaddress.ip_address(str(a["ip"]).strip()))
    except ValueError:
        raise AgentError("enter an IP address") from None
    return {"ip": ip, "country": country(ip), "events": COL.q("SELECT COUNT(*) n, MAX(t) last FROM waf WHERE ip=?", ip)[0],
            "requests": COL.q("SELECT COALESCE(SUM(n),0) n, COALESCE(SUM(bad),0) bad FROM dim WHERE kind='ip' AND k=?", ip)[0]}


def op_geo_db(_):
    p = mmdb()
    st = os.stat(p) if os.path.exists(p) else None
    _, out = run("mmdblookup", "--file", p, "--verbose", "--ip", "1.1.1.1", timeout=10)
    b = re.search(r"Build epoch:\s*(\d+)", out)
    c = read("/etc/GeoIP.conf")
    acc = re.search(r"^AccountID\s+(\d+)", c, re.M)
    return {"path": p, "size": st.st_size if st else 0, "at": int(st.st_mtime) if st else 0, "built": int(b.group(1)) if b else 0, "account": acc.group(1) if acc else "",
            "key": bool(re.search(r"^LicenseKey\s+\w{10,}", c, re.M)), "timer": unit_info("geoipupdate.timer")}


def op_geo_key(a):
    need(re.fullmatch(r"\d{1,12}", str(a["account"])), "the account is a number")
    need(re.fullmatch(r"[A-Za-z0-9_]{10,60}", str(a["key"])), "this does not look like a license key")
    write("/etc/GeoIP.conf", f"AccountID {a['account']}\nLicenseKey {a['key']}\nEditionIDs GeoLite2-Country\nDatabaseDirectory {os.path.dirname(mmdb())}\n", 0o600)
    return {"ok": True}


# ---------------------------------------------------------------- firewall

def fw_state() -> dict:
    s = jload(STATE + "/fw.json", {})
    if s and s.get("until", 0) < time.time() - 5:
        return {}
    return s


def op_fw(a):
    o = {"pending": {k: v for k, v in fw_state().items() if k in ("until", "user")}, "boot_id": read("/proc/sys/kernel/random/boot_id").strip()}
    for v in (4, 6):
        t = read(IPT[v])
        o[f"v{v}"] = {"text": t, **fw.read(t), "sha": sha(t), "live": run("iptables-save" if v == 4 else "ip6tables-save", "-t", "filter")[1]}
    return o


def _fw_load(v: int, text: str) -> None:
    run("iptables-restore" if v == 4 else "ip6tables-restore", stdin=text, ok=True)


def op_fw_apply(a):
    """New rules are loaded at once but stored only after a confirmation; without it the old ones come back by themselves."""
    with apply_lock:
        need(not fw_state(), "the previous change of the firewall is still waiting for a confirmation")
        new = {}
        for v in (4, 6):
            k, old = f"v{v}", read(IPT[v])
            if a.get(k) is None:
                new[v] = old
            elif isinstance(a[k], str):
                new[v] = a[k].rstrip("\n") + "\n"
            else:
                if a.get("sha", {}).get(k) not in (None, sha(old)):
                    raise AgentError("conflict: the rules were changed in the meantime, load the page again")
                new[v] = fw.write(old, a[k], v == 6)
            need(len(new[v]) < 1 << 20, "too many rules")
            code, out = run("iptables-restore" if v == 4 else "ip6tables-restore", "--test", stdin=new[v])
            need(not code, f"IPv{v}: {out.strip()[-600:]}")
        out = {"changed": [{"path": IPT[v], "diff": diff(read(IPT[v]), new[v], IPT[v]), "state": "changed"} for v in (4, 6) if new[v] != read(IPT[v])]}
        ip = str(a.get("client") or "")
        fam = 6 if ":" in ip else 4
        out["warn"] = [w for w, port in (("web", 443), ("ssh", 22)) if ip and not fw.passes(new[fam], ip, port)]
        if a.get("dry") or not out["changed"]:
            return out
        sec = 120
        d = STATE + "/fw"
        os.makedirs(d, mode=0o700, exist_ok=True)
        for v in (4, 6):
            write(f"{d}/old.v{v}", read(IPT[v]), 0o600)
            write(f"{d}/new.v{v}", new[v], 0o600)
        # the way back is started before the change, so it happens even if this process dies
        run("systemctl", "stop", "spa-fw-rollback.timer", "spa-fw-rollback.service")
        run("systemd-run", "--unit=spa-fw-rollback", "--collect", f"--on-active={sec}", "/bin/sh", "-c",
            f"iptables-restore {d}/old.v4; ip6tables-restore {d}/old.v6; rm -f {STATE}/fw.json", ok=True)
        write(STATE + "/fw.json", json.dumps({"until": int(time.time()) + sec, "user": a.get("user", ""), "note": a.get("note", "")}), 0o600)
        try:
            for v in (4, 6):
                _fw_load(v, new[v])
        except AgentError:
            op_fw_cancel({})
            raise
        return {**out, "pending": {"until": int(time.time()) + sec}}


def op_fw_confirm(a):
    with apply_lock:
        s = fw_state()
        need(s, "the time has run out and the previous rules are back")
        run("systemctl", "stop", "spa-fw-rollback.timer")
        d = STATE + "/fw"
        before, after = {}, {}
        for v in (4, 6):
            before[f"v{v}"], after[f"v{v}"] = read(IPT[v]), read(f"{d}/new.v{v}")
            write(IPT[v], after[f"v{v}"], 0o600)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(STATE + "/fw.json")
        remember(before, after, s.get("user", ""), s.get("note", ""), "firewall")
        return {"ok": True}


def op_fw_cancel(_):
    with apply_lock:
        run("systemctl", "stop", "spa-fw-rollback.timer")
        for v in (4, 6):
            with contextlib.suppress(AgentError):
                _fw_load(v, read(f"{STATE}/fw/old.v{v}"))
        with contextlib.suppress(FileNotFoundError):
            os.unlink(STATE + "/fw.json")
        return {"ok": True}


# ------------------------------------------------------------ certificates

def cert_paths() -> tuple[str, str]:
    t = model.tls_read(nginx_files())
    for p in (t["cert"], t["key"]):
        need(re.fullmatch(r"/etc/nginx/[\w./-]+", p) and ".." not in p, "the certificate is not set in 01-tls.conf")
    return t["cert"], t["key"]


def ca_path() -> str:
    m = re.search(r"^\s*ssl_client_certificate\s+(/etc/nginx/[\w./-]+);", read(model.SNIP + "/mtls.conf"), re.M)
    return m.group(1) if m else ""


def cert_info(pem: str) -> list[dict]:
    """Every certificate in the text. Results are remembered, pages ask for the same ones all the time."""
    k = sha(pem)
    if k not in seen_certs:
        if len(seen_certs) > 200:
            seen_certs.clear()
        seen_certs[k] = read_certs(pem)
    return [dict(c) for c in seen_certs[k]]


seen_certs: dict = {}
monitor.expiry = lambda der: (cert_info(ssl.DER_cert_to_PEM_cert(der)) or [{"to": 0}])[0]["to"]


def read_certs(pem: str) -> list[dict]:
    out = []
    for c in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)[:10]:
        code, t = run("openssl", "x509", "-noout", "-subject", "-issuer", "-startdate", "-enddate", "-serial", "-fingerprint", "-sha256", "-ext", "subjectAltName", "-nameopt", "RFC2253", stdin=c)
        if code:
            continue
        g = lambda k: (re.search(k + r"\s*=\s*(.*)", t) or ["", ""])[1].strip()
        ts = lambda s: int(ssl.cert_time_to_seconds(s)) if s else 0
        pub = run("openssl", "x509", "-noout", "-text", stdin=c)[1]
        k = re.search(r"Public Key Algorithm: (\S+)[\s\S]*?\((\d+) bit", pub)
        out.append({"subject": g("subject"), "issuer": g("issuer"), "from": ts(g("notBefore")), "to": ts(g("notAfter")), "serial": g("serial"), "sha256": g("Fingerprint"),
                    "names": re.findall(r"DNS:([^\s,]+)", t), "key": f"{'EC' if 'ec' in k.group(1).lower() else 'RSA'} {k.group(2)}" if k else ""})
    return out


def library(files: dict) -> tuple[list[dict], list[dict]]:
    """Every certificate with its key and every authority: where it is and which sites use it."""
    sites = [s for s in model.sites(files)]
    text = {p: t for p, t in files.items() if p.startswith(("/etc/nginx/conf.d/", "/etc/nginx/stream.d/", "/etc/nginx/nginx.conf"))}
    c, k = cert_paths()
    pairs = {c: k}
    for s in sites:
        if s["tls"]["cert"]:
            pairs[s["tls"]["cert"]] = s["tls"]["key"]
    for p in sorted(glob.glob(model.ETC + "/cert/*")):
        if model.CERT_FILE.fullmatch(p) and not p.endswith(".key") and p not in pairs and os.path.exists(p.rsplit(".", 1)[0] + ".key"):
            pairs[p] = p.rsplit(".", 1)[0] + ".key"
    certs, shown = [], {}                                        # certificates that the proxy shows to servers, by websites, ports and checks
    def keys(m, who):
        for c in [m, *m.get("more", [])] if m else []:
            c.get("cert") and shown.setdefault(c["cert"], []).append(who)
    for s in sites:
        for l in s["locations"]:
            l["out"]["cert"] and shown.setdefault(l["out"]["cert"], []).append(s["names"][0])
            keys(l.get("monitor"), s["names"][0])
    for x in balance.ports(files):
        (x.get("out") or {}).get("cert") and shown.setdefault(x["out"]["cert"], []).append(x["name"])
        keys(x.get("monitor"), x["name"])
    for x in balance.pools(files):
        keys(x["monitor"], x["name"])
    shown = {k: list(dict.fromkeys(l)) for k, l in shown.items()}
    for p, q in pairs.items():
        if not p.startswith(model.ETC + "/") or ".." in p:       # written by hand, somewhere else
            certs.append({"id": p, "path": p, "key_path": q, "chain": [], "default": p == c, "linked": True, "out": [], "used": [s["names"][0] for s in sites if s["tls"]["cert"] == p], "other": [], "mtime": 0})
            continue
        used = [s["names"][0] for s in sites if (s["tls"]["cert"] or c) == p and s["names"]]
        certs.append({"id": os.path.basename(p).rsplit(".", 1)[0], "path": p, "key_path": q, "chain": cert_info(read(p)), "default": p == c, "linked": os.path.islink(p) or os.path.islink(q), "used": used, "out": shown.get(p, []),
                      "other": sorted(os.path.basename(f) for f, t in text.items() if f.startswith("/etc/nginx/stream.d/") and re.search(rf"\bssl_certificate\s+{re.escape(p)};", t)), "mtime": int(os.path.getmtime(p)) if os.path.exists(p) else 0})
    d, cas = ca_path(), []
    for p in dict.fromkeys([*([d] if d else []), *sorted(glob.glob(model.ETC + "/client-ca/*"))]):
        if p == d or model.CA_FILE.fullmatch(p):
            cas.append({"id": os.path.basename(p).rsplit(".", 1)[0], "title": certfile.title(read(p)), "path": p, "chain": cert_info(read(p)), "default": p == d, "linked": os.path.islink(p), "crl": crl_state(files, p), "used": [s["names"][0] for s in sites if s["mtls"] and (s["tls"]["ca"] or d) == p] + [x["name"] for x in balance.ports(files) if (x.get("tls") or {}).get("ca") == p]})
    return certs, cas


def ca_title(v, cas: list, x: dict | None) -> str:
    v = str(v or "").strip()
    need(len(v) <= 60 and not re.search(r"[\x00-\x1f\x7f]|-----", v), "the name is too long or has wrong characters")
    need(not any(v.lower() in (c["title"].lower(), c["id"].lower()) for c in cas if v and c is not x), "this name is already used")
    return "" if x and v == x["id"] else v


def op_cert_name(a):
    """The shown name of an authority. Its file stays where it is, so nothing changes for nginx."""
    with apply_lock:
        cas = library(nginx_files())[1]
        x = next((x for x in cas if x["id"] == a.get("id")), None)
        need(x and x["chain"], "the certificate is not here any more")
        need(not x["linked"], "this certificate belongs to another program, change it there")
        old = read(x["path"])
        new = certfile.titled(old, ca_title(a.get("title"), cas, x))
        if new != old:
            write(x["path"], new)
            code, out = run("nginx", "-t")
            if code:
                write(x["path"], old)
                need(False, out.strip()[-800:])
    return {"ok": True}


def op_cert_delete(a):
    """Removes a certificate with its key, or an authority, that nothing uses."""
    with apply_lock:
        l = library(nginx_files())[a.get("kind") == "ca"]
        x = next((x for x in l if x["id"] == a.get("id")), None)
        need(x, "the certificate is not here any more")
        need(not x["default"] and not x["used"] and not x.get("other") and not x.get("out"), "the certificate is in use")
        for p in (x["path"], x.get("key_path"), *((revoked.conf(x["id"]), revoked.store(x["id"])) if a.get("kind") == "ca" else ())):
            if p:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(p)
    return {"ok": True}


def op_certs(_):
    c, k = cert_paths()
    ca = ca_path()
    o = {"path": c, "key_path": k, "chain": cert_info(read(c)), "ca_path": ca, "ca": cert_info(read(ca)) if ca else [], "mtime": int(os.path.getmtime(c)) if os.path.exists(c) else 0}
    o["list"], o["cas"] = library(nginx_files())
    if os.path.exists("/usr/local/sbin/acme-agent"):
        o["acme"] = {"policy": run("/usr/local/sbin/acme-agent", "policy", "show")[1].strip()[-3000:], "service": unit_info("acme-agent.service"), "root": unit_info("acme-agent-root.service"),
                     "log": [l for l in run("journalctl", "-t", "acme-agent", "-n", "60", "--no-pager", "-o", "cat")[1].splitlines() if l.startswith("{")][-12:]}
    return o


def same_key(pem: str, key: str) -> bool:
    a = run("openssl", "x509", "-noout", "-pubkey", stdin=pem)
    b = run("openssl", "pkey", "-pubout", "-passin", "pass:", stdin=key)
    return not a[0] and not b[0] and a[1].strip() == b[1].strip()


def op_cert_files(a):
    """Reads certificates from chosen files, several at once, and puts them in order. Nothing is stored."""
    files = a.get("files") or []
    need(isinstance(files, list) and len(files) <= 20 and all(isinstance(x, str) and len(x) <= 400000 for x in files), "there are too many files, or they are too large for certificates")
    certs, keys, empty = [], [], []
    for i, x in enumerate(files):
        try:
            c, k = certfile.read(base64.b64decode(x, validate=True))
        except ValueError:
            c, k = [], []
        certs, keys = certs + c, keys + k
        if not c and not k:
            empty.append(i)
    l = {}
    for c in certs[:40]:
        for x in cert_info(c + "\n"):
            l.setdefault(x["sha256"], (x, c.strip()))
    l = list(l.values())
    l = [l[i] for i in certfile.order([x for x, _ in l])]
    have = {}
    if a.get("have") is not None:
        x = next((x for x in library(nginx_files())[1] if x["id"] == str(a["have"])), None)
        have = x["chain"] if x else []
    return {"cert": "\n".join(c for _, c in l), "key": "\n".join(keys[:1]), "list": [x for x, _ in l], "missing": certfile.missing([x for x, _ in l], list(have)), "empty": empty}


def op_cert_put(a):
    """kind site: certificate with its chain and key. kind ca: authority of client certificates. Without an id it replaces the one for all sites;
    with an id it replaces that one or adds a new one. add: certificates are added to the authority."""
    pem = str(a.get("cert") or "").strip() + "\n"
    info = cert_info(pem)
    need(info, "the certificate is not in the PEM format")
    name = str(a.get("id") or "")
    with apply_lock:
        certs, cas = library(nginx_files()) if name else ([], [])
        x = next((x for x in (cas if a.get("kind") == "ca" else certs) if x["id"] == name), None)
        need(not name or x or re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,60}", name) and not re.search(r"\.(pem|crt|cer|key)$", name), "the name has small letters, digits, dots and dashes")
        need(not x or not a.get("new"), "this name is already used")
        need(not x or not x["linked"], "this certificate belongs to another program, change it there")
        if a.get("kind") == "ca":
            p = x["path"] if x else f"{model.ETC}/client-ca/{name}.pem" if name else ca_path()
            need(p, "no site uses client certificates, the path is not set in snippets/mtls.conf")
            if a.get("add"):
                have = {c["sha256"] for c in cert_info(read(p))}
                fresh = [c for c in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S) if (cert_info(c) or [{"sha256": ""}])[0]["sha256"] not in have]
                pem = "\n".join([read(p).strip(), *fresh]).strip() + "\n"
            new = {p: (certfile.titled(pem, x["title"] if x else ca_title(a.get("title"), cas, None) if name else certfile.title(read(p))), 0o644)}
            i = os.path.basename(p).rsplit(".", 1)[0]
            if revoked.settings(nginx_files(), i)["on"]:
                l = revoked.parts(pem)
                need(len(revoked.stored(read(revoked.store(i)), l)) == len(l), "revoked certificates of this authority are checked and the new one has no list of them, switch the check off first")
        else:
            c, k = (x["path"], x["key_path"]) if x else (f"{model.ETC}/cert/{name}.pem", f"{model.ETC}/cert/{name}.key") if name else cert_paths()
            need(x or not name or not os.path.lexists(c) and not os.path.lexists(k), "this name is already used")
            key = str(a.get("key") or "").strip() + "\n"
            need("PRIVATE KEY-----" in key and "ENCRYPTED" not in key, "the key is not in the PEM format or it is locked with a password")
            if not same_key(pem, key):                           # files of a chain chosen in another order
                own = next((c for c in certfile.CERT.findall(pem) if same_key(c + "\n", key)), None)
                need(own, "the key does not belong to this certificate")
                pem = own + "\n" + "\n".join(c for c in certfile.CERT.findall(pem) if c != own) + "\n"
                info = cert_info(pem)
            need(info[0]["to"] > time.time(), "this certificate has already expired")
            new = {c: (pem, 0o600), k: (key, 0o600)}
        old = {p: read(p, None) for p in new}
        for p, (t, m) in new.items():
            write(p, t, m)
        try:
            code, out = run("nginx", "-t")
            need(not code, out.strip()[-800:])
            nginx_reload()
        except AgentError:
            for p, t in old.items():
                if t is not None:
                    write(p, t, new[p][1])
                else:
                    os.unlink(p)
            with contextlib.suppress(AgentError):
                nginx_reload()
            raise
    return {"ok": True}


# ---------------------------------------- lists of revoked client certificates

crl_seen: dict = {}


def crl_have(path: str) -> tuple[list[dict], dict]:
    """Certificates of an authority and its stored lists. Remembered until a file changes, large lists take a while."""
    s = revoked.store(os.path.basename(path).rsplit(".", 1)[0])
    k = tuple((st.st_mtime_ns, st.st_size) if (st := os.stat(p) if os.path.exists(p) else None) else None for p in (path, s))
    if crl_seen.get(path, (None,))[0] != k:
        ca = revoked.parts(read(path))
        l = revoked.stored(read(s), ca)
        crl_seen[path] = (k, ca, {h: (d, revoked.parse(d)) for h, d in l.items()})
    return crl_seen[path][1:]


def crl_good(path: str) -> bool:
    ca, l = crl_have(path)
    return bool(ca) and all(x["sha"] in l and l[x["sha"]][1]["to"] > time.time() for x in ca)


def crl_state(files: dict, path: str) -> dict:
    i = os.path.basename(path).rsplit(".", 1)[0]
    s, ran_ = revoked.settings(files, i), config().get("crl", {}).get(i, {})
    try:
        ca, l = crl_have(path)
    except revoked.CrlError:
        return {**s, "src": {}, "active": False, "lists": []}
    return {"on": s["on"], "stale": s["stale"], "active": revoked.active(files, i), "lists": [
        {"sha": x["sha"], "subject": c["subject"] if c else "", "suggest": x["suggest"], "url": s["src"].get(x["sha"], {}).get("url", ""), "via": s["src"].get(x["sha"], {}).get("via", ""),
         "have": {k: l[x["sha"]][1][k] for k in ("from", "to", "n", "fresh")} if x["sha"] in l else None, **{k: ran_.get(x["sha"], {}).get(k) or d for k, d in (("at", 0), ("error", ""))}}
        for x in ca for c in [(cert_info(x["pem"]) or [None])[0]]]}


def crl_get(s: dict) -> bytes:
    """Downloads one list. Anything may come back, revoked.choose decides."""
    u = revoked.address(s["url"])
    need(u, "unknown address")
    try:
        if not u.startswith("ldap:"):
            return fetch(u, revoked.MOST, 20)
        d = next((x for x in login_conf().get("dirs") or [] if x["id"] == s.get("via")), None)
        need(d, "the directory of this list is not among the connectors any more")
        c = people.connect(d)
        try:
            e = c.search(revoked.dn(u), ldap.has("objectClass"), ["certificateRevocationList;binary", "certificateRevocationList"], 0)
        finally:
            c.close()
        b = next((v[0] for k, v in (e[0] if e else {}).items() if k.startswith("certificaterevocationlist") and v), b"")
        need(b, "there is no list at this place of the directory")
        return b
    except ldap.LdapError as e:
        raise AgentError(f"the directory did not give the list: {str(e)[:200]}") from None
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise AgentError(f"the download failed: {str(getattr(e, 'reason', '') or e)[:200]}") from None


def crl_collect(path: str, src: dict, files: dict | None = None) -> tuple[dict, dict]:
    """Lists from files, from their addresses, or those that are here already: ({sha: list}, {sha: what is wrong})."""
    ca, have = crl_have(path)
    have = {h: d for h, (d, _) in have.items()}
    def one(x):
        old = have.get(x["sha"])
        try:
            if (files or {}).get(x["sha"]):
                return revoked.choose(base64.b64decode(files[x["sha"]], validate=True), x, have=old), ""
            if x["sha"] in src:
                return revoked.choose(crl_get(src[x["sha"]]), x, have=old), ""
            return old, "" if old and revoked.parse(old)["to"] > time.time() else "the list is outdated" if old else "the list is missing, enter its address or choose its file"
        except (AgentError, revoked.CrlError, ValueError) as e:
            return old, str(e)
    with ThreadPoolExecutor(4) as pool:
        r = list(pool.map(one, ca))
    return {x["sha"]: d for x, (d, _) in zip(ca, r) if d}, {x["sha"]: e for x, (_, e) in zip(ca, r)}


def crl_use(path: str, s: dict, l: dict, user: str, note: str) -> dict:
    """Stores lists and settings of one authority and loads them, or leaves everything as it was."""
    i = os.path.basename(path).rsplit(".", 1)[0]
    p = revoked.store(i)
    with apply_lock:
        old, now = read(p, None), nginx_files()
        ca, had = crl_have(path)
        parsed = {h: revoked.parse(d) for h, d in l.items()}
        t = "".join(revoked.pem(l[x["sha"]]) for x in ca if x["sha"] in l)
        good = all(x["sha"] in l and parsed[x["sha"]]["to"] > time.time() for x in ca)
        ch = {revoked.conf(i): revoked.text(i, s, good)}
        begins = s["on"] and "\nssl_crl " in ch[revoked.conf(i)] and not revoked.active(now, i)
        if begins or s["on"] and {h: o["digest"] for h, o in parsed.items()} != {h: o["digest"] for h, (_, o) in had.items()}:
            ch.update(revoked.forget(now))
        if t != (old or ""):
            write(p, t, 0o644)
        try:
            r = op_apply({"changes": ch, "user": user, "note": note})
            if r["ok"] and not r["changed"] and t != (old or "") and s["on"]:
                code, out = run("nginx", "-t")
                need(not code, out.strip()[-800:])
                nginx_reload()
            need(r["ok"], r.get("error") or "nginx refused the change")
        except AgentError:
            if old is None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(p)
            else:
                write(p, old, 0o644)
            with contextlib.suppress(AgentError):
                nginx_reload()
            raise
    return r


def crl_note(i: str, src: dict, files: dict, errors: dict) -> None:
    c = dict(config().get("crl", {}))
    c[i] = {h: {"at": int(time.time()), "error": e[:300]} for h, e in errors.items() if h in src or h in files}
    config(crl=c)


def crl_ca(a) -> dict:
    x = next((x for x in library(nginx_files())[1] if x["id"] == str(a.get("id"))), None)
    need(x and x["chain"] and revoked.CA.fullmatch(x["path"]), "the certificate is not here any more")
    return x


def op_crl_set(a):
    """Checking of revoked certificates of one authority. test: only tries where the lists come from. It is switched on only when all of them are here and valid."""
    x = crl_ca(a)
    files = {str(k): str(v) for k, v in (a.get("files") or {}).items() if v}
    need(len(files) <= 20 and all(len(v) < revoked.MOST * 1.4 for v in files.values()), "the file is too large")
    s = revoked.clean(a, crl_have(x["path"])[0], [d["id"] for d in login_conf().get("dirs") or []])
    on = s["on"] or a.get("test")
    l, bad = crl_collect(x["path"], s["src"], files) if on else ({h: d for h, (d, _) in crl_have(x["path"])[1].items()}, {})
    parsed = {h: revoked.parse(d) for h, d in l.items()}
    out = {"lists": {h: {"error": e, "have": {k: parsed[h][k] for k in ("from", "to", "n", "fresh")} if h in parsed else None} for h, e in bad.items()}}
    if a.get("test"):
        return {**out, "ok": not any(bad.values())}
    if on and any(bad.values()):
        return {**out, "ok": False}
    crl_use(x["path"], s, l, str(a.get("user", "")), "revoked client certificates")
    if on:
        crl_note(x["id"], s["src"], files, bad)
    advisor["at"] = 0
    return {**out, "ok": True}


def op_crl_look(a):
    """Reads a certificate of a person: which addresses of lists it mentions, and whether it is revoked according to the stored lists."""
    x = crl_ca(a)
    try:
        c = certfile.read(base64.b64decode(str(a.get("file") or ""), validate=True))[0]
    except ValueError:
        c = []
    need(c, "the certificate is not in the PEM format")
    ca, l = crl_have(x["path"])
    got = revoked.parts("\n".join(c))
    who = next((g for g in got if not any(y["issuer"] == g["subject"] for y in got if y is not g)), got[0])
    urls = {y["sha"]: list(dict.fromkeys(u for g in got if g["issuer"] == y["subject"] for u in g["urls"])) for y in ca}
    state = revoked.check(who["pem"], read(x["path"]), read(revoked.store(x["id"]))) if len(l) == len(ca) else "nolist"
    return {"urls": urls, "state": state, "subject": (cert_info(who["pem"]) or [{"subject": ""}])[0]["subject"]}


def crl_points(ca: list[dict]) -> dict:
    """Addresses of lists read from certificates that people used on websites with the sign-in: {sha: [address]}"""
    try:
        l = login_ask("crl") if login_conf().get("dirs") else {}
    except AgentError:
        l = {}
    return {x["sha"]: [u for u in l.get(revoked.mark(x["subject"]), []) if revoked.address(u)] for x in ca}


def op_crl_find(a):
    """Looks for lists of certificates of an authority that have no address: in certificates of people, beside the other lists, and in the connected directories.
    seen: only what people have shown since. Nothing is stored."""
    x = crl_ca(a)
    ca, f = crl_have(x["path"])[0], nginx_files()
    d = ca_path()
    out = {"urls": crl_points(ca), "found": {}, "sites": [s["names"][0] for s in model.sites(f) if s["enabled"] and s["mtls"] and s["signin"]["on"] and s["signin"]["cert"] and (s["tls"]["ca"] or d) == x["path"]]}
    want = [y for y in ca if y["sha"] in (a.get("want") or [])]
    if a.get("seen") or not want:
        return out
    dirs = [c for c in login_conf().get("dirs") or [] if c["kind"] == "ad"]
    def one(y):
        for u in [u for u in [*out["urls"][y["sha"]], *y["suggest"], *revoked.guesses(ca, y)] if u.startswith("http")][:12]:
            with contextlib.suppress(AgentError, revoked.CrlError, ValueError):
                return {"url": u, "via": "", "data": revoked.choose(crl_get({"url": u}), y)}
        return None
    with ThreadPoolExecutor(4) as pool:
        got = dict(zip((y["sha"] for y in want), pool.map(one, want)))
    for c in dirs if not all(got.values()) else []:
        with contextlib.suppress(ldap.LdapError):
            with people.connect(c) as l:
                e = l.search("", ldap.has("objectClass"), ["configurationNamingContext"], 0)
                b = ldap.one(e[0], "configurationNamingContext") if e else ""
                for e in l.search(f"CN=CDP,CN=Public Key Services,CN=Services,{b}", ldap.eq("objectClass", "cRLDistributionPoint"), ["certificateRevocationList;binary", "certificateRevocationList"], 2, 200) if b else []:
                    v = next((v[0] for k, v in e.items() if k.startswith("certificaterevocationlist") and v), b"")
                    for y in want:
                        if v and not got[y["sha"]]:
                            with contextlib.suppress(revoked.CrlError, ValueError):
                                got[y["sha"]] = {"url": revoked.place(e["dn"][0].decode("utf-8")), "via": c["id"], "data": revoked.choose(v, y)}
    for h, g in got.items():
        if g:
            o = revoked.parse(g.pop("data"))
            out["found"][h] = {**g, "have": {k: o[k] for k in ("from", "to", "n", "fresh")}}
    return out


def crl_all(f: dict) -> list[tuple[str, str, dict]]:
    """(name, path, settings) of authorities that are checked."""
    out = []
    for p in sorted(glob.glob(model.ETC + "/client-ca/*")):
        m = revoked.CA.fullmatch(p)
        if m and (s := revoked.settings(f, m[1]))["on"]:
            out.append((m[1], p, s))
    return out


def crl_update(f: dict) -> str:
    """Downloads lists that have an address. Errors leave the previous lists in use."""
    wrong = []
    for i, p, s in crl_all(f):
        if not s["src"]:
            continue
        try:
            l, bad = crl_collect(p, s["src"])
            had = {h: d for h, (d, _) in crl_have(p)[1].items()}
            crl_note(i, s["src"], {}, bad)
            wrong += [f"{certfile.title(read(p)) or i}: {e}" for h, e in bad.items() if e and h in s["src"]]
            if l != had:
                crl_use(p, s, l, "auto", "new lists of revoked certificates")
        except (AgentError, revoked.CrlError) as e:
            wrong.append(f"{i}: {e}")
    return "; ".join(dict.fromkeys(wrong))


def crl_watch(f: dict) -> None:
    """A list that became outdated, and files edited by hand or brought from elsewhere."""
    ch = {}
    for i, p, s in crl_all(f):
        t = revoked.text(i, s, crl_good(p))
        if f.get(revoked.conf(i)) != t:
            ch[revoked.conf(i)] = t
    if ch or revoked.apply(f):
        fresh = nginx_files()
        r = op_apply({"changes": {**ch, **(revoked.forget(fresh) if any("\nssl_crl " in t for t in ch.values()) else {})}, "user": "auto", "note": "revoked client certificates"})
        need(r["ok"], r.get("error") or "")


def crl_worries(f: dict) -> list[dict]:
    """Lists that ended or end soon without a new one."""
    out, now = [], time.time()
    for i, p, s in crl_all(f):
        ca, l = crl_have(p)
        err = config().get("crl", {}).get(i, {})
        for x in ca:
            o = l[x["sha"]][1] if x["sha"] in l else {"from": 0, "to": 0}
            left = o["to"] - now
            auto = x["sha"] in s["src"]
            if left < (min(3 * 86400, (o["to"] - o["from"]) / 4) if auto else 14 * 86400) and (left <= 0 or not auto or err.get(x["sha"], {}).get("error")):
                who = (cert_info(x["pem"]) or [{"subject": i}])[0]["subject"]
                out.append({"name": certfile.title(read(p)) or i, "who": (re.search(r"CN=([^,]+)", who) or ["", who])[1], "to": o["to"], "over": left <= 0, "skip": s["stale"] == "skip", "auto": auto, "error": err.get(x["sha"], {}).get("error", "")})
    return out


# ------------------------------------------------------------- the machine

def unit_info(name: str) -> dict:
    _, out = run("systemctl", "show", "-p", "ActiveState,SubState,UnitFileState,Description,ActiveEnterTimestampMonotonic,MemoryCurrent,MainPID,NextElapseUSecRealtime,LastTriggerUSec,LoadState", name)
    d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    return {"name": name, "state": d.get("ActiveState", ""), "sub": d.get("SubState", ""), "enabled": d.get("UnitFileState", ""), "about": d.get("Description", ""), "memory": int(d["MemoryCurrent"]) if d.get("MemoryCurrent", "").isdigit() else 0,
            "next": d.get("NextElapseUSecRealtime", ""), "last": d.get("LastTriggerUSec", ""), "missing": d.get("LoadState") == "not-found"}


live: dict = {"cpu": 0, "mem": 0, "rx": 0, "tx": 0}
backends: dict = {}


def op_overview(_):
    m = collect.meminfo()
    st = os.statvfs("/")
    c = []
    with contextlib.suppress(AgentError):
        c = cert_info(read(cert_paths()[0]))[:1]
        for s in model.sites(nginx_files()):                     # the one of all sites, or an own one that ends sooner
            if s["enabled"] and re.fullmatch(r"/etc/nginx/[\w./-]+", s["tls"]["cert"]) and ".." not in s["tls"]["cert"]:
                o = cert_info(read(s["tls"]["cert"], ""))[:1]
                if o and (not c or o[0]["to"] < c[0]["to"]):
                    c = [{**o[0], "site": s["names"][0]}]
    return {"live": live, "advice": [x for x in advisor.get("list", []) if x["level"] > 1], "load": os.getloadavg(), "cpus": os.cpu_count(), "uptime": float(read("/proc/uptime", "0").split()[0]), "mem": {"total": m["MemTotal"], "free": m["MemAvailable"]},
            "disk": {"total": st.f_blocks * st.f_frsize, "free": st.f_bavail * st.f_frsize, "used": (st.f_blocks - st.f_bfree) * st.f_frsize}, "host": socket.gethostname(), "os": (re.search(r'PRETTY_NAME="(.*?)"', read("/etc/os-release")) or ["", "Linux"])[1],
            "kernel": os.uname().release, "monitors": [{"group": g, "addr": s, "since": x["since"]} for g, l in MONITORS.show()["state"].items() for s, x in l.items() if x["ok"] is False], "backends": {**backends, **MONITORS.seen_by()}, "cert": c, "nginx": run("systemctl", "is-active", "nginx")[1].strip(), "stub": stub(), "updates": jload(STATE + "/updates.json", {}), "reboot": need_reboot(),
            "fw": {k: v for k, v in fw_state().items() if k == "until"}, "blocked": len(model.block_read({model.BLOCK: read(model.BLOCK)})), "routed": routed(), "failed": failed_units(), "selinux": run("getenforce")[1].strip()}


def routed() -> int | None:
    """Addresses in the list on the router, None when it is not used."""
    with contextlib.suppress(Exception):
        return ROUTER.count() if ROUTER and (config().get("mikrotik") or {}).get("host") else None


def failed_units() -> list[str]:
    return [l.split()[0] for l in run("systemctl", "list-units", "--failed", "--no-legend", "--plain", "--no-pager")[1].splitlines() if l.strip() and "." in l.split()[0]]


def stub() -> dict:
    with contextlib.suppress(Exception):
        s = socket.create_connection(("127.0.0.1", 8080), 2)
        s.sendall(b"GET /basic_status HTTP/1.0\r\n\r\n")
        b = b""
        while True:
            x = s.recv(4096)
            if not x:
                break
            b += x
        s.close()
        n = [int(x) for x in re.findall(rb"\d+", b.split(b"\r\n\r\n", 1)[1])]
        return {"active": n[0], "reading": n[4], "writing": n[5], "waiting": n[6]}
    return {}


def need_reboot() -> bool:
    k = [l for l in run("rpm", "-q", "--last", "kernel-core", timeout=20)[1].splitlines() if l.startswith("kernel-core-")]
    return bool(k) and os.uname().release not in k[0]


def op_system(_):
    _, ps = run("ps", "-eo", "pid,user:20,pcpu,pmem,rss,etimes,comm,args", "--sort=-pcpu", "--no-headers")
    procs = []
    for l in ps.splitlines():
        f = l.split(None, 7)
        if len(f) >= 7 and f[6] != "ps":
            procs.append({"pid": int(f[0]), "user": f[1], "cpu": float(f[2]), "mem": float(f[3]), "rss": int(f[4]) * 1024, "time": int(f[5]), "name": f[6], "cmd": (f[7] if len(f) > 7 else f[6])[:300]})
    top = procs[:12] + [p for p in sorted(procs, key=lambda p: -p["rss"])[:12] if p not in procs[:12]]
    disks = []
    for l in run("df", "-PT", "-x", "tmpfs", "-x", "devtmpfs", "-x", "overlay", "-x", "efivarfs", "-B1")[1].splitlines()[1:]:
        f = l.split()
        if len(f) >= 7:
            disks.append({"dev": f[0], "type": f[1], "total": int(f[2]), "used": int(f[3]), "free": int(f[4]), "at": f[6]})
    tz = run("timedatectl", "show")[1]
    t = dict(l.split("=", 1) for l in tz.splitlines() if "=" in l)
    return {"procs": top, "disks": disks, "history": COL.q("SELECT t/600*600 t, AVG(cpu) cpu, AVG(mem) mem, AVG(rx) rx, AVG(tx) tx FROM sys WHERE t>? GROUP BY 1 ORDER BY 1", int(time.time()) - 86400),
            "time": {"zone": t.get("Timezone", ""), "ntp": t.get("NTP") == "yes", "synced": t.get("NTPSynchronized") == "yes", "now": int(time.time())}, "hostname": read("/etc/hostname").strip() or socket.gethostname(),
            "secureboot": "enabled" in run("mokutil", "--sb-state")[1], "selinux": op_selinux({}), "timers": timers(), "sysctl": read(SYSCTL)}


def timers() -> list[dict]:
    out = []
    for l in run("systemctl", "list-timers", "--all", "--no-legend", "--plain", "--no-pager")[1].splitlines():
        m = re.search(r"(\S+\.timer)\s+(\S+)", l)
        if m:
            out.append(unit_info(m.group(1)) | {"runs": m.group(2)})
    return out


def op_services(_):
    en = {}
    for l in run("systemctl", "list-unit-files", "--type=service", "--no-legend", "--plain", "--no-pager")[1].splitlines():
        f = l.split()
        if len(f) > 1 and "@." not in f[0]:
            en[f[0]] = f[1]
    out = []
    for l in run("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager")[1].splitlines():
        f = l.split(None, 4)
        if len(f) >= 4 and f[1] != "not-found" and f[0].endswith(".service"):
            out.append({"name": f[0][:-8], "state": f[2], "sub": f[3], "about": f[4] if len(f) > 4 else "", "enabled": en.pop(f[0], "")})
    out += [{"name": n[:-8], "state": "inactive", "sub": "dead", "about": "", "enabled": e} for n, e in en.items() if e in ("enabled", "disabled")]
    return {"services": sorted(out, key=lambda s: s["name"])}


def op_service(a):
    n, act = str(a["name"]), a["action"]
    need(re.fullmatch(r"[\w@.:-]{1,100}", n) and not n.startswith("-"), "wrong name of a service")
    need(act in ("start", "stop", "restart", "reload", "enable", "disable"), "unknown action")
    need(not (act in ("stop", "disable") and n in ("sslproxyadmin-agent", "sslproxyadmin-web", "sshd", "NetworkManager", "dbus-broker", "systemd-logind")), "switching this service off would cut you off from the server")
    if n == "nginx" and act in ("restart", "start", "reload"):
        code, out = run("nginx", "-t")
        need(not code, out.strip()[-800:])
    if n.startswith("sslproxyadmin-"):
        run("systemd-run", "--collect", "--on-active=1", "systemctl", act, n, ok=True)
    else:
        run("systemctl", act, n + ".service" if "." not in n else n, timeout=120, ok=True)
    return unit_info(n + ".service")


def op_selinux(a):
    if a.get("mode"):
        need(a["mode"] in ("enforcing", "permissive"), "unknown mode")
        run("setenforce", "1" if a["mode"] == "enforcing" else "0", ok=True)
        t = read("/etc/selinux/config")
        write("/etc/selinux/config", re.sub(r"(?m)^SELINUX=.*", "SELINUX=" + a["mode"], t))
    o = {"mode": run("getenforce")[1].strip().lower()}
    if a.get("full"):
        seen: dict = {}
        for l in run("ausearch", "-m", "AVC,USER_AVC", "-ts", "week-ago", timeout=60)[1].splitlines():
            m = re.search(r"audit\((\d+)\..*denied\s+\{ (.*?) \}.*?comm=\"(.*?)\".*?scontext=\S+?:\S+?:(\S+?):.*?tcontext=\S+?:\S+?:(\S+?):.*?tclass=(\S+)", l)
            if m:
                k = m.groups()[1:]
                x = seen.setdefault(k, {"what": k[0], "comm": k[1], "from": k[2], "to": k[3], "class": k[4], "n": 0, "last": 0})
                x["n"], x["last"] = x["n"] + 1, max(x["last"], int(m.group(1)))
        o["denied"] = sorted(seen.values(), key=lambda x: -x["last"])[:50]
        o["bools"] = [{"name": m.group(1), "on": m.group(2) == "on"} for m in re.finditer(r"^(httpd_\w+) --> (on|off)", run("getsebool", "-a")[1], re.M)]
    return o


def op_sebool(a):
    need(re.fullmatch(r"httpd_\w{2,60}", str(a["name"])), "wrong name")
    run("setsebool", "-P", a["name"], "1" if a["on"] else "0", timeout=180, ok=True)
    return {"ok": True}


def op_machine(a):
    """Name, time zone, time synchronization, kernel settings."""
    if "hostname" in a:
        need(re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,62}[a-z0-9])?", str(a["hostname"])), "the name has letters, digits and dashes")
        run("hostnamectl", "set-hostname", a["hostname"], ok=True)
    if "zone" in a:
        need(re.fullmatch(r"[A-Za-z0-9_+/-]{1,64}", str(a["zone"])) and os.path.exists("/usr/share/zoneinfo/" + a["zone"]), "unknown time zone")
        run("timedatectl", "set-timezone", a["zone"], ok=True)
    if "ntp" in a:
        run("timedatectl", "set-ntp", "true" if a["ntp"] else "false", ok=True)
    if "sysctl" in a:
        old, t = read(SYSCTL), str(a["sysctl"]).replace("\r", "").rstrip("\n") + "\n"
        need(all(re.fullmatch(r"\s*([#;].*|-?[\w./*-]+\s*=\s*[^\0]*)?", l) for l in t.splitlines()), "each line is a name = value")
        write(SYSCTL, t, 0o644)
        code, out = run("sysctl", "-p", SYSCTL)
        if code:
            write(SYSCTL, old, 0o644)
            run("sysctl", "-p", SYSCTL)
            raise AgentError(out.strip()[-600:])
        remember({SYSCTL: old}, {SYSCTL: t}, a.get("user", ""), "sysctl", "system")
    return {"ok": True}


def op_zones(_):
    return {"zones": [l for l in run("timedatectl", "list-timezones", "--no-pager")[1].splitlines() if l]}


def op_power(a):
    need(a["action"] in ("reboot", "poweroff"), "unknown action")
    run("systemd-run", "--collect", "--on-active=2", "systemctl", a["action"], ok=True)
    return {"ok": True}


def op_root_password(a):
    p = str(a["password"])
    need(len(p) >= 12 and not re.search(r"[\n\r\0:]", p), "the password needs at least 12 characters and no colon")
    run("chpasswd", stdin=f"root:{p}\n", ok=True)
    return {"ok": True}


# --------------------------------------------------------------------- SSH

SSH_OPTS = {"PasswordAuthentication": ("yes", "no"), "PermitRootLogin": ("prohibit-password", "yes", "no"), "AllowTcpForwarding": ("yes", "no"), "X11Forwarding": ("yes", "no"), "AllowAgentForwarding": ("yes", "no")}


def keys() -> list[dict]:
    out = []
    for l in read(KEYS).splitlines():
        m = re.search(r"(?:^|\s)((?:ssh|ecdsa|sk)-\S+|sk-\S+) ([A-Za-z0-9+/=]+)\s*(.*)$", l)
        if m and not l.lstrip().startswith("#"):
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(m.group(2) + "==")).digest()).decode().rstrip("=")
            out.append({"type": m.group(1), "fp": fp, "name": m.group(3), "options": l[:m.start(1)].strip()})
    return out


def op_ssh(_):
    t = read(SSHD)
    eff = dict(l.split(" ", 1) for l in run("sshd", "-T")[1].splitlines() if " " in l)
    o = {k: (eff.get(k.lower()) or "").replace("without-password", "prohibit-password") for k in SSH_OPTS}
    last = []
    for l in run("last", "-n", "12", "-w", "-F")[1].splitlines():
        m = re.match(r"(\S+)\s+(pts/\S+|tty\S+)\s+(\S+)\s+(\w{3} \w{3}\s+\d+ [\d:]+ \d{4})(.*)", l)
        if m:
            last.append({"user": m.group(1), "from": m.group(3) if "/" in m.group(2) else "console", "at": m.group(4), "rest": m.group(5).strip(" -")[:60]})
    return {"options": o, "port": eff.get("port", "22"), "keys": keys(), "last": last, "file": t, "host": [l.split()[:2] + [l.rsplit("(", 1)[-1].rstrip(")")] for p in sorted(glob.glob("/etc/ssh/ssh_host_*.pub")) for l in [run("ssh-keygen", "-lf", p)[1].strip()]]}


def op_ssh_set(a):
    old, t = read(SSHD), read(SSHD)
    for k, v in (a.get("options") or {}).items():
        need(k in SSH_OPTS and v in SSH_OPTS[k], "unknown setting of SSH")
        t, n = re.subn(rf"(?mi)^\s*{k}\s.*$", f"{k} {v}", t)
        if not n:
            t = t.rstrip("\n") + f"\n{k} {v}\n"
    need(keys() or not re.search(r"(?mi)^PasswordAuthentication no", t), "add a key first, otherwise nobody could sign in")
    write(SSHD, t.lstrip("\n"), 0o600)
    code, out = run("sshd", "-t")
    if not code:
        code, out = run("systemctl", "reload", "sshd")
    if code:
        write(SSHD, old, 0o600)
        run("systemctl", "reload", "sshd")
        raise AgentError(out.strip()[-600:])
    remember({SSHD: old}, {SSHD: t}, a.get("user", ""), "SSH", "system")
    return {"ok": True}


def op_ssh_key(a):
    t = read(KEYS)
    os.makedirs(os.path.dirname(KEYS), mode=0o700, exist_ok=True)
    if a.get("add"):
        k = re.sub(r"\s+", " ", str(a["add"])).strip()
        need(re.fullmatch(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+|sk-[\w@.-]+) [A-Za-z0-9+/=]{60,2000}( [^\x00-\x1f]{0,200})?", k), "this is not a public key, it starts with ssh-ed25519 or ssh-rsa")
        code, out = run("ssh-keygen", "-lf", "-", stdin=k + "\n")
        need(not code, "this public key is damaged")
        need(k.split()[1] not in t, "this key is already there")
        write(KEYS, (t.rstrip("\n") + "\n" if t.strip() else "") + k + "\n", 0o600)
    else:
        l = keys()
        need(any(x["fp"] == a["remove"] for x in l), "this key is not there any more")
        need(len(l) > 1, "the last key cannot be removed, nobody could sign in")
        out = []
        for x in t.splitlines():
            m = re.search(r"(?:ssh|ecdsa|sk)-\S+ ([A-Za-z0-9+/=]+)", x)
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(m.group(1) + "==")).digest()).decode().rstrip("=") if m else ""
            if fp != a["remove"]:
                out.append(x)
        write(KEYS, "\n".join(out) + "\n", 0o600)
    return {"ok": True}


# ----------------------------------------------------------------- network

def op_network(_):
    links = []
    for d in json.loads(run("ip", "-j", "-s", "addr")[1] or "[]"):
        if d.get("ifname") == "lo":
            continue
        s = d.get("stats64") or {}
        links.append({"name": d["ifname"], "mac": d.get("address", ""), "state": d.get("operstate", ""), "mtu": d.get("mtu"), "addrs": [f"{x['local']}/{x['prefixlen']}" for x in d.get("addr_info", [])],
                      "rx": s.get("rx", {}).get("bytes", 0), "tx": s.get("tx", {}).get("bytes", 0)})
    con = {}
    for l in run("nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active")[1].splitlines():
        n, _, dev = l.rpartition(":")
        if dev in [x["name"] for x in links]:
            f = ("ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns", "ipv4.dns-search", "ipv6.method", "ipv6.addresses", "ipv6.gateway", "ipv6.dns")
            v = run("nmcli", "-e", "no", "-g", ",".join(f), "con", "show", n)[1].split("\n")
            con[dev] = {"name": n, **dict(zip(f, v))}
    return {"links": links, "con": con, "routes": run("ip", "route")[1].splitlines() + run("ip", "-6", "route")[1].splitlines(), "dns": re.findall(r"^nameserver\s+(\S+)", read("/etc/resolv.conf"), re.M), "pending": net_state(), "vips": sorted(vip.addresses(vip.read({vip.FILE: read(vip.FILE)}))),
            "listen": [l.split() for l in run("ss", "-Hltunp")[1].splitlines()]}


def net_state() -> dict:
    s = jload(STATE + "/net.json", {})
    return s if s.get("until", 0) > time.time() - 5 else {}


def op_network_set(a):
    """A changed connection is used at once and goes back after three minutes unless it is confirmed."""
    need(not net_state(), "the previous change of the network is still waiting for a confirmation")
    cur = op_network({})["con"].get(a["dev"])
    need(cur, "this connection does not exist")
    args = []
    for v in (4, 6):
        m = a.get(f"ipv{v}.method")
        need(m in ("manual", "auto", "disabled"), "unknown way of setting an address")
        ads = [x for x in re.split(r"[\s,]+", a.get(f"ipv{v}.addresses") or "") if x]
        gw = (a.get(f"ipv{v}.gateway") or "").strip()
        dns = [x for x in re.split(r"[\s,]+", a.get(f"ipv{v}.dns") or "") if x]
        try:
            need(all(ipaddress.ip_interface(x).version == v and "/" in x for x in ads), f"write IPv{v} addresses with a prefix, for example 192.168.1.10/24")
            need(not gw or ipaddress.ip_address(gw).version == v, f"wrong IPv{v} gateway")
            need(all(ipaddress.ip_address(x).version == v for x in dns), f"wrong IPv{v} name server")
        except ValueError as e:
            raise AgentError(str(e)) from None
        need(m != "manual" or ads, f"enter an IPv{v} address")
        args += [f"ipv{v}.method", m, f"ipv{v}.addresses", ",".join(ads) if m == "manual" else "", f"ipv{v}.gateway", gw if m == "manual" else "", f"ipv{v}.dns", ",".join(dns)]
    sec, n = 180, cur["name"]
    back = f"{STATE}/net.nmconnection"
    path = next((l.rpartition(":")[2] for l in run("nmcli", "-t", "-e", "no", "-f", "NAME,FILENAME", "con", "show")[1].splitlines() if l.startswith(n + ":")), "")
    need(path.startswith("/etc/NetworkManager/system-connections/"), "this connection is not stored in the format of NetworkManager")
    shutil.copy2(path, back)
    q = "'" + path.replace("'", "'\\''") + "'"
    name = "'" + n.replace("'", "'\\''") + "'"
    run("systemctl", "stop", "spa-net-rollback.timer")
    run("systemd-run", "--unit=spa-net-rollback", "--collect", f"--on-active={sec}", "/bin/sh", "-c", f"cat {back} > {q}; nmcli con reload; nmcli con up {name}; rm -f {STATE}/net.json", ok=True)
    write(STATE + "/net.json", json.dumps({"until": int(time.time()) + sec}), 0o600)
    code, out = run("nmcli", "con", "modify", n, *args)
    if code:
        op_network_cancel({})
        raise AgentError(out.strip()[-500:])
    run("systemd-run", "--collect", "--on-active=1", "nmcli", "con", "up", n)
    return {"pending": net_state()}


def op_network_confirm(_):
    need(net_state(), "the time has run out and the previous settings are back")
    run("systemctl", "stop", "spa-net-rollback.timer")
    os.unlink(STATE + "/net.json")
    return {"ok": True}


def op_network_cancel(_):
    run("systemctl", "start", "spa-net-rollback.service")
    run("systemctl", "stop", "spa-net-rollback.timer")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(STATE + "/net.json")
    return {"ok": True}


# -------------------------------------------------------- long-running jobs

JOBS = STATE + "/jobs"
def dh_job(bits: int) -> str:
    """Own parameters never replace other ones, so every website can have different."""
    n = f"own-{bits}"
    return (f"umask 022; mkdir -p {balance.DH}; n={n}; i=2; while [ -e {balance.DH}/$n.pem ]; do n={n}-$i; i=$((i+1)); done; "
            f"openssl dhparam -out {balance.DH}/$n.new {bits} && mv {balance.DH}/$n.new {balance.DH}/$n.pem")


JOB = {
    "dnf-all": "dnf -y upgrade",
    "dnf-security": "dnf -y upgrade --security",
    "stack": f"bash {STACK}/stack.sh update",
    "stack-auto": f"bash {STACK}/stack.sh auto",
    "crs": f"bash {STACK}/stack.sh crs",
    "geoip": f"bash {STACK}/stack.sh geo",
    "dh-2048": dh_job(2048),
    "dh-3072": dh_job(3072),
    "dh-4096": dh_job(4096),
}


def op_job_start(a):
    k = a["kind"]
    need(k in JOB, "unknown job")
    need(not any(j["state"] == "running" for j in op_jobs({})["jobs"]), "another job is still running")
    os.makedirs(JOBS, mode=0o700, exist_ok=True)
    jid = time.strftime("%Y%m%d-%H%M%S") + "-" + k
    write(f"{JOBS}/{jid}.json", json.dumps({"id": jid, "kind": k, "at": int(time.time()), "user": a.get("user", "")}), 0o600)
    sh = f'exec >{JOBS}/{jid}.log 2>&1 </dev/null; {JOB[k]}; echo $? > {JOBS}/{jid}.rc'
    run("systemd-run", f"--unit=spa-job-{jid}", "--collect", "-E", "LC_ALL=C.UTF-8", "-E", "HOME=/root", "/bin/bash", "-c", sh, ok=True)
    for p in sorted(glob.glob(JOBS + "/*.json"))[:-40]:
        for e in (".json", ".log", ".rc"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(p[:-5] + e)
    return {"id": jid}


SRC = "/usr/local/src/sslproxy"
STEPS = {"sources": (0, 8), "modsec": (8, 88), "modules": (88, 95), "save": (95, 96), "install": (96, 100)}


def count_files(top: str, end: str) -> int:
    return sum(f.endswith(end) for _, _, l in os.walk(top) for f in l)


def job_progress(kind: str, log: str) -> dict:
    """How far a running job is, from what it has really done; without `pct` nobody can tell."""
    if kind in ("stack", "stack-auto"):
        heads = re.findall(r"^=== (.*)$", log, re.M)
        if not heads:
            return {}
        h, k, part = heads[-1], "install", 0.0
        if h.startswith("Sources"):
            k, part = "sources", len(re.findall(r"^\w+ \S+ [0-9a-f]{40}$", log, re.M)) / 5
        elif h.startswith("ModSecurity"):                        # configure prepares one .Plo for each file that will be compiled
            k, n = "modsec", count_files(SRC + "/modsec", ".Plo")
            part = count_files(SRC + "/modsec", ".lo") / n if n else 0
        elif h.startswith("Modules"):
            k, n = "modules", len(re.findall(r"^objs/addon/\S+\.o:", read(SRC + "/nginx/objs/Makefile"), re.M))
            part = count_files(SRC + "/nginx/objs/addon", ".o") / n if n else 0
        elif h.startswith("Saving"):
            k = "save"
        elif h.startswith("It did not work"):
            return {"step": "back"}
        elif not h.startswith("Installation"):
            return {}
        a, b = STEPS[k]
        return {"step": k, "pct": round(a + (b - a) * min(part, 1))}
    if kind.startswith("dnf"):                                   # (3/40) of downloads, then 3/80 at the end of lines
        l = re.findall(r"^(?:\((\d+)/(\d+)\): .*|  ?(Verifying)?.*?\s(\d+)/(\d+) *)$", log[-20000:], re.M)
        if l:
            d, dn, ver, x, xn = l[-1]
            return {"step": "download", "pct": round(35 * int(d) / max(int(dn), 1))} if dn else {"step": "packages", "pct": min(100, round((90 if ver else 35) + (10 if ver else 55) * int(x) / max(int(xn), 1)))}
    return {}


def op_jobs(_):
    out = []
    for p in sorted(glob.glob(JOBS + "/*.json"), reverse=True)[:20]:
        d = jload(p, None)
        if not d:
            continue
        rc = read(p[:-5] + ".rc").strip()
        d["state"] = ("done" if rc == "0" else "failed") if rc else "running"
        if not rc and time.time() - d["at"] > 10 and run("systemctl", "is-active", f"spa-job-{d['id']}.service")[1].strip() not in ("active", "activating"):
            d["state"] = "done" if read(p[:-5] + ".rc").strip() == "0" else "failed"
        if d["state"] == "running":
            d.update(job_progress(d["kind"], read(p[:-5] + ".log")), secs=max(0, int(time.time() - d["at"])))
        out.append(d)
    return {"jobs": out}


def op_job_log(a):
    need(re.fullmatch(r"[\w-]{10,60}", str(a["id"])), "wrong job")
    p, off = f"{JOBS}/{a['id']}.log", int(a.get("off") or 0)
    need(os.path.exists(f"{JOBS}/{a['id']}.json"), "this job is not stored any more")
    b = b""
    with contextlib.suppress(OSError), open(p, "rb") as f:
        f.seek(off)
        b = f.read(1 << 20)
    j = next((j for j in op_jobs({})["jobs"] if j["id"] == a["id"]), {"state": "failed"})
    return {"text": re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", b.decode("utf-8", "replace")), "off": off + len(b), **{k: j[k] for k in ("state", "step", "pct", "secs") if k in j}}


def stack_versions() -> dict:
    g = lambda pat, t: (re.search(pat, t) or ["", ""])[1]
    so = os.path.basename(os.path.realpath("/usr/local/modsecurity/lib/libmodsecurity.so.3"))
    return {"nginx": g(r"nginx/([\d.]+)", run("nginx", "-v")[1]), "modsecurity": g(r"so\.([\d.]+)$", so), "crs": g(r"OWASP CRS ver\.?\s*([\d.]+)", read(model.WAF + "/crs/rules/REQUEST-901-INITIALIZATION.conf")[:400]),
            "openssl": g(r"OpenSSL ([\d.]+\w*)", run("openssl", "version")[1])}


upd_lock = threading.Lock()


def look_for_updates() -> dict:
    """Slow questions to the internet; the result is stored and shown until the next time."""
    if not upd_lock.acquire(blocking=False):
        return jload(STATE + "/updates.json", {})
    try:
        o: dict = {"at": int(time.time()), "packages": [], "stack": {}, "errors": []}
        code, out = run("dnf", "-q", "check-update", "--refresh", timeout=300)
        sec = set()
        if code == 100:
            for l in run("dnf", "-q", "updateinfo", "list", "--updates", "--security", timeout=180)[1].splitlines():
                f = l.split()
                if len(f) >= 3:
                    sec.add(f[-1])
            for l in out.split("\nObsoleting Packages")[0].splitlines():
                f = l.split()
                if len(f) == 3 and "." in f[0]:
                    n, _, arch = f[0].rpartition(".")
                    ver = f[1].split(":")[-1]
                    o["packages"].append({"name": n, "version": f[1], "repo": f[2], "security": f"{n}-{ver}.{arch}" in sec})
        elif code:
            o["errors"].append("dnf: " + out.strip()[-300:])
        have = stack_versions()
        code, out = run("bash", STACK + "/stack.sh", "latest", timeout=120)
        new = dict(l.split("=", 1) for l in out.splitlines() if re.fullmatch(r"\w+=[\d.]+", l))
        if not new:
            o["errors"].append("nginx: " + out.strip()[-300:])
        o["stack"] = {k: {"have": have.get(k, ""), "new": new.get(k, "")} for k in ("nginx", "modsecurity", "crs")}
        write(STATE + "/updates.json", json.dumps(o, ensure_ascii=False), 0o600)
        return o
    finally:
        upd_lock.release()


def op_updates(a):
    o = look_for_updates() if a.get("check") else jload(STATE + "/updates.json", {})
    return {**o, "have": stack_versions(), "reboot": need_reboot()}


# ---------------------------------------------------- when updates run

TIMERS = {"dnf": "dnf-automatic.timer", "geo": "geoipupdate.timer"}


def timer_plan(unit: str) -> dict | None:
    """What a timer of systemd does now; None when it has a schedule of its own that is not offered here."""
    p = plan.from_calendar(re.findall(r"OnCalendar=(.*?) ;", run("systemctl", "show", "-p", "TimersCalendar", unit)[1]))
    return p and {**p, **({} if unit_info(unit)["state"] == "active" else {"every": "off"})}


def timer_set(unit: str, p: dict) -> None:
    """Changes the time in a drop-in, the unit itself stays as its package made it."""
    if p["every"] != "off":
        d = f"/etc/systemd/system/{unit}.d"
        os.makedirs(d, mode=0o755, exist_ok=True)
        t = f"# made by SSLProxyAdmin, Settings, Updates\n[Timer]\nOnCalendar=\nOnCalendar={plan.calendar(p)}\nRandomizedDelaySec=0\nPersistent=true\n"
        if read(d + "/sslproxyadmin.conf") != t:
            write(d + "/sslproxyadmin.conf", t, 0o644)
            run("systemctl", "daemon-reload", ok=True)
            run("systemctl", "try-restart", unit)
    run("systemctl", "disable" if p["every"] == "off" else "enable", "--now", unit, ok=True)


def geo_at() -> int:
    return int(os.path.getmtime(mmdb())) if os.path.exists(mmdb()) else 0


def own_geo() -> bool:
    """With a key of MaxMind its own program downloads the database, started by its timer."""
    return bool(re.search(r"^LicenseKey\s+\w{10,}", read("/etc/GeoIP.conf"), re.M)) and not unit_info(TIMERS["geo"])["missing"]


def plan_of(k: str) -> dict:
    return {**plan.DEFAULTS[k], **config().get("plans", {}).get(k, {})}


def ran(k: str, error: str = "") -> None:
    config(ran={**config().get("ran", {}), k: {"at": int(time.time()), "error": error[:300]}})


PLAN_JOBS = {"stack": ("stack", "stack-auto"), "crs": ("crs",), "dnf": ("dnf-all", "dnf-security"), "geo": ("geoip",)}


def last_job(k: str) -> dict:
    return next((j for j in op_jobs({})["jobs"] if j["kind"] in PLAN_JOBS.get(k, ())), {})


def dnf_options() -> dict:
    c = read("/etc/dnf/automatic.conf")
    g = lambda k: (re.search(rf"(?m)^{k}\s*=\s*(\S+)", c) or ["", ""])[1]
    return {"type": g("upgrade_type") or "default", "reboot": "when-needed" if g("reboot") == "when-needed" else "never"}


def plan_state(k: str) -> dict:
    o, j = _plan_state(k), last_job(k)
    o["back"] = plan.back(k, config().get("plans", {}).get(k, {}))
    if j and j["at"] >= o["last"] - 120:
        o.update(job=j["id"], state=j["state"])
    if k in ("stack", "crs"):
        u = jload(STATE + "/updates.json", {}).get("stack", {})
        have = stack_versions()
        o["have"] = {x: have[x] for x in (("crs",) if k == "crs" else ("nginx", "modsecurity", "crs"))}
        o["fresh"] = {x: u[x]["new"] for x in o["have"] if u.get(x, {}).get("new") and u[x]["new"] != have[x]}
    return o


def _plan_state(k: str) -> dict:
    """One kind of update for the page: its schedule, the last run, the next one and an error."""
    f = nginx_files() if k in ("et", "lists") else {}
    c, o = config(), {"kind": k, "options": plan.KINDS[k], "used": True, "own": ""}
    r = c.get("ran", {}).get(k, {})
    if k == "dnf" or k == "geo" and own_geo():
        u = unit_info(TIMERS[k])
        p = timer_plan(TIMERS[k])
        o.update(own="" if p else u["about"] or u["name"], plan=p or {**plan.DEFAULTS[k], "every": "off"}, used=not u["missing"])
        g = lambda key: (run("date", "-d", u[key], "+%s")[1].strip() or "0") if u[key] not in ("", "n/a") else "0"
        o.update(last=int(g("last")), next=int(g("next")) if u["state"] == "active" else 0, error="")
        if run("systemctl", "is-failed", TIMERS[k].replace(".timer", ".service"))[1].strip() == "failed":
            o["error"] = "the last run failed, see the log of the service " + TIMERS[k].replace(".timer", ".service")
        if k == "geo":
            o["last"] = max(o["last"], geo_at())
        else:
            o.update(dnf_options(), last=max(o["last"], last_job(k).get("at", 0)))
        return o
    p, last, err = plan_of(k), r.get("at", 0), r.get("error", "")
    if k in ("stack", "crs"):                                    # a build that failed is not repeated every hour, it waits for the next time
        j = last_job(k)
        last = max(last, j.get("at", 0))
        o["used"] = os.path.exists(model.WAF + "/crs/rules")
        return {**o, "plan": p, "last": last, "count": max(last, p.get("since", 0)), "next": plan.following(p, max(last, p.get("since", 0))) if o["used"] else 0, "error": "the last run failed, open its log" if j.get("state") == "failed" else ""}
    if k == "et":
        x = c.get("et", {})
        o.update(used=shield.ips_read(f)["et"] != "off", n=x.get("n", 0))
        last = max(last, x.get("at", 0), x.get("tried", 0) if x.get("error") else 0)
        err = x.get("error", "")
    elif k == "lists":
        on = shield.read(f)["feeds"]
        x = [c.get("feeds", {}).get(i, {}) for i in on]
        o.update(used=bool(on), n=sum(i.get("n", 0) for i in x), lists=len(on))
        last = max(last, *(i.get("at", 0) for i in x), 0)
        err = "; ".join(f"{shield.FEEDS[i]['name']}: {c['feeds'][i]['error']}" for i in on if c.get("feeds", {}).get(i, {}).get("error"))
    elif k == "geo":
        err = "" if geo_at() > last else err                     # downloaded by hand since then
        last = max(last, geo_at())
    elif k == "crl":
        x = [i for i, _, s in crl_all(nginx_files()) if s["src"]]
        o.update(used=bool(x), n=len(x))
    elif k == "check":
        u = jload(STATE + "/updates.json", {})
        last = max(last, u.get("at", 0))
        err = "; ".join(u.get("errors", []))[:300]
        o["n"] = len(u.get("packages", []))
    return {**o, "plan": p, "last": last, "next": plan.following(p, last, bool(err)) if o["used"] else 0, "error": err}


def op_plans(a):
    return {"plans": {k: plan_state(k) for k in ([str(a["kind"])] if a.get("kind") else [x for x in plan.KINDS if x not in ("app", "install")])}, "now": time.strftime("%H:%M"), "zone": time.strftime("%Z"), "reboot": need_reboot()}


def op_plan_set(a):
    k = str(a["kind"])
    need(k not in ("app", "install"), "unknown schedule")
    was = plan_state(k)
    p = plan.clean(k, {**a, "was": was["plan"]["every"] if was["plan"]["every"] != "off" else was["back"]})
    if k == "dnf":
        need(os.path.exists("/etc/dnf/automatic.conf"), "the package dnf-automatic is not installed")
        if p["every"] != "off":
            o = {**dnf_options(), **{x: a[x] for x in ("type", "reboot") if x in a}}
            need(o["type"] in ("security", "default") and o["reboot"] in ("never", "when-needed"), "unknown setting")
            t = read("/etc/dnf/automatic.conf")
            for key, v in (("upgrade_type", o["type"]), ("apply_updates", "yes"), ("reboot", o["reboot"])):
                t, n = re.subn(rf"(?m)^#?\s*{key}\s*=.*$", f"{key} = {v}", t, count=1)
                if not n:                                        # an older file without this line
                    t = re.sub(r"(?m)^\[commands\]\s*$", f"[commands]\n{key} = {v}", t, count=1)
            write("/etc/dnf/automatic.conf", t)
        timer_set(TIMERS[k], p)
        config(plans={**config().get("plans", {}), k: p})
    else:
        if k == "geo" and own_geo():
            timer_set(TIMERS[k], p)
            config(geo_timer=True)
        if k in ("crs", "stack"):                                # switched on now, but it waits for its time
            p["since"] = int(time.time())
        config(plans={**config().get("plans", {}), k: p})
    return plan_state(k)


def op_plan_run(a):
    """Runs one update now and waits for it."""
    k = a["kind"]
    need(k in ("et", "lists", "check", "crl"), "unknown schedule")
    if k == "check":
        look_for_updates()
    elif k == "crl":
        ran("crl", crl_update(nginx_files()))
    else:
        op_feeds_update({"only": k})
    return plan_state(k)


def run_plans(f: dict) -> None:
    """Called all the time by the background loop; starts what is due."""
    for k in ("check", "crl", "et", "lists", "geo", "crs", "stack"):
        s = _plan_state(k)
        new = k == "lists" and set(shield.read(f)["feeds"]) - set(config().get("feeds", {}))
        if k == "geo" and own_geo():                             # a schedule chosen before the key was stored
            p = config().get("plans", {}).get("geo")
            if p and not config().get("geo_timer"):
                timer_set(TIMERS["geo"], p)
                config(geo_timer=True)
            continue
        if not s["used"] or not new and not plan.due(s["plan"], s.get("count", s["last"]), bool(s["error"]) and "count" not in s):
            continue
        if k in ("crs", "stack"):
            with contextlib.suppress(AgentError):                # another job is running, it starts after that
                op_job_start({"kind": "stack-auto" if k == "stack" else k, "user": "auto"})
                ran(k)
        elif k == "check":
            look_for_updates()
        elif k == "crl":
            ran("crl", crl_update(f))
        elif k == "geo":
            code, out = run("bash", STACK + "/stack.sh", "geo", timeout=300)
            ran("geo", "" if not code else out.strip()[-300:] or "download failed")
            countries.clear()
        else:
            op_feeds_update({"only": k})


# --------------------------------------------------------------------- WAF

_rules: dict = {"key": None, "list": []}


def op_waf_summary(_):
    """Layers of protection with their size and results, and what is known about the published applications."""
    op_rules({})
    f = nginx_files()
    w, et = published(f), _rules.get("et", [])
    apply = [r for r in et if not r[2] or r[2] in w["apps"]]
    count = {}
    for r in et:
        count[r[2]] = count.get(r[2], 0) + 1
    return {"count": count, "crs": len(_rules["list"]), "et": {**config().get("et", {}), "rows": len(et), "used": sum(r[4] for r in et), "apply": len(apply), "products": len([r for r in apply if r[2]])}, "hits": COL.layer_hits(), "found": config().get("apps", {}), **w}


def op_rules(_):
    """All rules of CRS with their number, message, level and file."""
    d = model.WAF + "/crs/rules"
    key = [(p, os.path.getmtime(p)) for p in sorted(glob.glob(d + "/*.conf"))]
    if _rules["key"] != key:
        out = []
        for p, _ in key:
            if re.search(r"-(?:901|905|949|959|980)-", p):        # preparation and final evaluation, there is nothing to switch
                continue
            t = re.sub(r"(?m)^\s*#.*$", "", read(p))
            for m in re.finditer(r'(?m)^Sec(?:Rule|Action)\b(?:.*\\\n)*.*$', t):
                s = m.group(0)
                i, g = re.search(r"[\"',\s]id:'?(\d+)", s), re.search(r"msg:'((?:\\'|[^'])*)'", s)
                if i and g:
                    pl, sv = re.search(r"paranoia-level/(\d)", s), re.search(r"severity:'?(\w+)", s)
                    out.append({"id": int(i.group(1)), "msg": g.group(1), "pl": int(pl.group(1)) if pl else 0, "severity": sv.group(1).lower() if sv else "", "file": os.path.basename(p)[:-5], "tag": (re.search(r"tag:'attack-([\w-]+)'", s) or ["", ""])[1]})
        _rules.update(key=key, list=out)
    with contextlib.suppress(OSError, ValueError, EOFError, zlib.error):
        m = os.path.getmtime(ET_LIST)
        if _rules.get("et_at") != m:
            with gzip.open(ET_LIST, "rt", encoding="utf-8") as x:
                _rules.update(et_at=m, et=json.load(x))
    return {"rules": _rules["list"], "aaa": [[x[0], x[1]] for x in login.RULES], "aaa_on": any(s["enabled"] and s["signin"]["on"] and s["waf"] != "off" for s in model.sites(nginx_files())), "own": [[x[0], x[1], k] for k, l in shield.SIGNATURES.items() for x in l], "et": _rules.get("et", []) if shield.ips_read(nginx_files())["et"] != "off" else [], "hits": COL.rule_hits()}


def op_waf_try(a):
    """Sends a request to a site from this server and finds what the WAF said about it."""
    host, path, method = str(a["host"]), str(a.get("path") or "/"), str(a.get("method") or "GET").upper()
    need(model.NAME.fullmatch(host) and path.startswith("/") and not re.search(r"[\r\n\0]", path), "wrong request")
    need(method in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "PROPFIND"), "unknown method")
    path = re.sub(r"[ \"<>\\^`{|}\x7f-\U0010ffff]", lambda m: "".join("%%%02X" % b for b in m.group().encode()), path)
    body, ct = str(a.get("body") or "").encode(), str(a.get("type") or "application/x-www-form-urlencoded")
    need(len(body) < 1 << 20 and not re.search(r"[\r\n]", ct), "wrong request")
    mark = "SSLProxyAdmin-test-" + os.urandom(6).hex()
    c = ssl.create_default_context()
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    addr = next((x["local"] for d in json.loads(run("ip", "-j", "-4", "addr")[1] or "[]") if d.get("ifname") != "lo" for x in d.get("addr_info", [])), "127.0.0.1")
    start = time.time()
    try:
        with socket.create_connection((addr, 443), 5) as s0, c.wrap_socket(s0, server_hostname=host) as s:
            s.settimeout(20)
            h = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 {mark}\r\nAccept: */*\r\nConnection: close\r\n" + (f"Content-Type: {ct}\r\nContent-Length: {len(body)}\r\n" if body else "") + "\r\n"
            s.sendall(h.encode() + body)
            first = s.recv(4096).split(b"\r\n")[0].decode("latin-1")
    except OSError as e:
        raise AgentError(f"the site did not answer: {e}") from None
    m = re.match(r"HTTP/\S+ (\d+)", first)
    ev = None
    for _ in range(12):
        time.sleep(.4)
        ev = COL.q("SELECT id, score, blocked, rules FROM waf WHERE t>=? AND head LIKE ? ORDER BY id DESC LIMIT 1", int(start) - 2, f"%{mark}%")
        if ev:
            break
    return {"code": int(m.group(1)) if m else 0, "ms": int((time.time() - start) * 1000), "event": {**ev[0], "rules": json.loads(ev[0]["rules"])} if ev else None}


def op_ban_config(a):
    if "on" in a:
        o = {"on": bool(a["on"]), "traps": bool(a.get("traps")), "fake": bool(a.get("fake")), **{k: int(a.get(k) or 0) for k in ("hits", "minutes", "hours", "missing", "limit", "bot")}, "login": int(a.get("login", 20) or 0)}
        need((o["hits"] == 0 or 2 <= o["hits"] <= 1000) and 1 <= o["minutes"] <= 1440 and 1 <= o["hours"] <= 8760 and all(o[k] == 0 or 5 <= o[k] <= 100000 for k in ("missing", "limit", "bot", "login")), "a number is out of range")
        config(ban=o)
    return {"on": False, "hits": 10, "minutes": 10, "hours": 24, "traps": True, "fake": False, "missing": 0, "limit": 0, "bot": 0, "login": 20, **(config().get("ban") or {})}


acts: dict = {}                                                  # {(ip, what): [times]} of the last minutes
ENGINES = {"googlebot": (".googlebot.com", ".google.com"), "bingbot": (".search.msn.com",), "applebot": (".applebot.apple.com",), "seznambot": (".seznam.cz",), "yandexbot": (".yandex.ru", ".yandex.net", ".yandex.com"), "baiduspider": (".baidu.com", ".baidu.jp")}
engines: dict = {}


def fake_engine(ip: str, ua: str) -> bool:
    """A robot that calls itself a search engine but its address does not belong to it. An unclear answer of DNS means no."""
    k = next((k for k in ENGINES if k in ua.lower()), None)
    if not k:
        return False
    if (ip, k) not in engines:
        if len(engines) > 5000:
            engines.clear()
        try:
            name = socket.gethostbyaddr(ip)[0].lower()
            engines[ip, k] = not (name.endswith(ENGINES[k]) and ip in {x[4][0] for x in socket.getaddrinfo(name, None)})
        except socket.herror as e:
            engines[ip, k] = e.errno == 1                        # the address has no name at all
        except OSError:
            return False
    return engines[ip, k]


def behaviour(b: dict, now: int) -> list:
    """Addresses whose behaviour reached one of the limits."""
    out = {}
    for ip, what, ua in COL.acts:
        acts.setdefault((ip, what), []).append(now)
        if what == "trap" and b["traps"]:
            out[ip] = "opened a trap"
        elif what == "fake" and b["fake"] and ip not in out and fake_engine(ip, ua):
            out[ip] = "pretends to be a search engine"
    for k in [k for k, v in acts.items() if v[-1] < now - b["minutes"] * 60]:
        del acts[k]
    for (ip, what), v in acts.items():
        v[:] = [t for t in v if t >= now - b["minutes"] * 60][-100000:]
        if what in ("missing", "limit", "bot", "login") and b[what] and len(v) >= b[what]:
            out.setdefault(ip, {"missing": f"{len(v)} missing pages", "limit": f"{len(v)} times over a limit", "bot": f"{len(v)} refused requests of a robot", "login": f"{len(v)} failed sign-ins before websites"}[what])
    return list(out.items())


def blocklist(changes, user: str, note: str) -> None:
    """changes(list) edits the list of blocked addresses in place."""
    with apply_lock:
        f = {model.BLOCK: read(model.BLOCK)}
        l = model.block_read(f)
        before = json.dumps(l)
        l = changes(l)
        if json.dumps(l) != before:
            r = op_apply({"changes": {model.BLOCK: model.block_write(l, model.allow_read(f))}, "user": user, "note": note})
            need(r["ok"], r.get("error", ""))


def trusted(ip: str) -> bool:
    g = model.geo_read({model.GEO: read(model.GEO)})
    a = ipaddress.ip_address(ip)
    return a.is_loopback or any(a in ipaddress.ip_network(x["net"], strict=False) for x in g["trusted"] + g["admin"] + model.allow_read({model.BLOCK: read(model.BLOCK)}))


def auto_ban(events: list[dict]) -> None:
    b = op_ban_config({})
    ips = {e["ip"] for e in events if e["blocked"]}
    if not b["on"] or not ips and not COL.acts and not acts:
        return
    bad = []
    for ip in ips:
        n = COL.q("SELECT COUNT(*) n FROM waf WHERE ip=? AND blocked=1 AND t>?", ip, int(time.time()) - b["minutes"] * 60)[0]["n"]
        if b["hits"] and n >= b["hits"] and not trusted(ip):
            bad.append((ip, f"{n} attacks"))
    bad += [(ip, why) for ip, why in behaviour(b, int(time.time())) if not trusted(ip) and ip not in {x[0] for x in bad}]
    for ip, _ in bad:
        for k in [k for k in acts if k[0] == ip]:
            del acts[k]
    if bad:
        now = int(time.time())
        nets = lambda l: {x["net"] for x in l}
        add = lambda l: l + [{"net": ip, "note": n, "until": now + b["hours"] * 3600, "by": "auto", "at": now} for ip, n in bad if str(ipaddress.ip_network(ip)) not in nets(l)]
        blocklist(add, "auto", "automatic block: " + ", ".join(ip for ip, _ in bad)[:200])


# ------------------------------------- address list of a MikroTik router

ROUTER: mikrotik.Router | None = None
own_ips: dict = {"at": 0.0, "l": []}


def router_skip() -> list[str]:
    """Networks that are never sent to the router: own ones, addresses of this server and those that are always allowed."""
    if time.time() - own_ips["at"] > 60:
        with contextlib.suppress(ValueError, KeyError):
            own_ips.update(at=time.time(), l=[a["local"] for x in json.loads(run("ip", "-j", "addr")[1]) for a in x.get("addr_info", []) if "local" in a])
    g = model.geo_read({model.GEO: read(model.GEO)})
    return own_ips["l"] + [x["net"] for x in g["trusted"] + g["admin"] + model.allow_read({model.BLOCK: read(model.BLOCK)})]


def real_engine(ip: str, ua: str) -> bool:
    return any(k in ua.lower() for k in ENGINES) and not fake_engine(ip, ua)


def asked(f, *a):
    try:
        return f(*a)
    except mikrotik.RouterError as e:
        raise AgentError(str(e)) from None


def join_allowed(user: str) -> list[str]:
    """Exceptions of the router used to be a list of their own. They move to the addresses that are always allowed, which is common for everything."""
    m = config().get("mikrotik") or {}
    l = mikrotik.settings(m)["skip"]
    if not l:
        return []
    f = nginx_files()
    have = model.allow_read(f)
    fits = [x for x in l if ipaddress.ip_network(x["net"]).prefixlen >= (32 if ":" in x["net"] else 8)]
    new = [x for x in fits if not any(model.inside(x["net"], y["net"]) for y in have)]
    if new:
        r = op_apply({"changes": model.allow_write(f, have + [{"net": x["net"], "note": x["note"], "by": user, "at": int(time.time())} for x in new]), "user": user, "note": "exceptions of the router are always allowed addresses now"})
        if not r["ok"]:
            return []
    config(mikrotik={**m, "skip": [x for x in l if x not in fits]})  # a network too large for the common list stays an exception
    return [x["net"] for x in new]


def op_mikrotik(a):
    router_skip()
    return {**ROUTER.show(a), "ips": [x for x in dict.fromkeys(own_ips["l"]) if not ipaddress.ip_address(x).is_loopback and not ipaddress.ip_address(x).is_link_local][:4]}


def op_mikrotik_suggest(a):
    need(a.get("field") in mikrotik.FIELDS, "unknown field")
    return {"values": ROUTER.values(str(a["field"]), str(a.get("part") or "")[:200], str(a.get("q") or "")[:query.MAX])}


def op_mikrotik_set(a):
    old = mikrotik.settings(config().get("mikrotik"))
    new = asked(mikrotik.check, a, old)
    if old["mode"] == "on" and ROUTER.api and any(new[k] != old[k] for k in ("host", "list4", "list6")):
        with contextlib.suppress(mikrotik.RouterError):      # what stays there expires by itself
            ROUTER.do("leave")
    config(mikrotik=new)
    ROUTER.poke(dirty=True)
    if new["mode"] == "on":
        ROUTER.again()
    return {"ok": True}


def op_mikrotik_try(a):
    old = mikrotik.settings(config().get("mikrotik"))
    return asked(lambda: ROUTER.attempt(mikrotik.check({**a, "mode": "off"}, old)))


def op_mikrotik_do(a):
    need(a.get("what") in ("clear", "sync"), "unknown action")
    if a["what"] == "clear":
        return asked(ROUTER.empty)
    need(mikrotik.settings(config().get("mikrotik"))["mode"] == "on", "sending to the router is off")
    return asked(ROUTER.do, "sync")


def op_mikrotik_ban(a):
    if a.get("remove"):
        ROUTER.drop([str(x) for x in a["remove"]])
    if a.get("net"):
        asked(ROUTER.hand, str(a["net"]), int(a.get("hours") or 24), str(a.get("note") or ""), str(a.get("user") or "admin"))
    return {"ok": True}


# ------------------------------------------------- sign-in before websites

LOGIN, LOGIN_USER = "/etc/sslproxyadmin/login.json", "sslproxyadmin-login"      # what the service reads; only root can change it


def login_conf() -> dict:
    return config().get("login") or {}


def login_ready() -> None:
    """The secret shared by nginx and the service, and the file for the service. Nothing happens when all is there."""
    c = login_conf()
    if not re.fullmatch(r"[0-9a-f]{64}", str(c.get("key"))):
        c = {**c, "key": os.urandom(32).hex()}
        config(login=c)
    t = f'proxy_set_header X-Login-Key "{login_key("nginx")}";\n'
    if read(login.KEY) != t and os.path.isdir(model.ETC):
        write(login.KEY, t, 0o600)
    t = json.dumps(c)
    if read(LOGIN) != t:
        gid = pwd.getpwnam(LOGIN_USER).pw_gid
        os.makedirs(os.path.dirname(LOGIN), mode=0o755, exist_ok=True)
        os.chmod(os.path.dirname(LOGIN), 0o755)
        tmp = LOGIN + ".new"
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(t)
        os.chown(tmp, 0, gid)
        os.chmod(tmp, 0o640)
        os.replace(tmp, LOGIN)
        code, out = run("systemctl", "restart", "sslproxyadmin-login")      # people stay signed in, it keeps them in its database
        if code:
            print("sign-in service:", out.strip()[-300:], flush=True)


def login_key(name: str) -> str:
    return hmac.new(str(login_conf().get("key", "")).encode(), name.encode(), "sha256").hexdigest()


def login_ask(path: str, **a):
    c = http.client.HTTPConnection("127.0.0.1", login.PORT, timeout=8)
    try:
        c.request("POST", "/admin/" + path, json.dumps(a), {"X-Login-Admin": login_key("admin"), "Content-Type": "application/json"})
        r = c.getresponse()
        b = r.read(32 << 20)
        need(r.status == 200, "the sign-in service refused the question")
        return json.loads(b)
    except (OSError, ValueError, http.client.HTTPException):
        raise AgentError("the sign-in service does not answer") from None
    finally:
        c.close()


def login_use() -> dict:
    """{kind: {connector: [sites]}}"""
    out: dict = {"dirs": {}, "otps": {}}
    for s in model.sites(nginx_files()):
        for k, f in (("dirs", "dir"), ("otps", "otp")):
            if s["signin"][f]:
                out[k].setdefault(s["signin"][f], []).append({"id": s["id"], "name": s["names"][0], "on": s["signin"]["on"]})
    return out


def op_login(_):
    c, use = login.shown(login_conf()), login_use()
    for k in login.SECRET:
        for x in c[k]:
            x["sites"] = use[k].get(x["id"], [])
    return {**c, "up": run("systemctl", "is-active", "sslproxyadmin-login")[1].strip() == "active"}


def op_login_set(a):
    c, kind = login_conf(), a.get("kind")
    if kind == "guard":
        config(login={**c, "guard": login.guard(a.get("item") or {})})
        login_ready()
        return {"ok": True}
    need(kind in login.SECRET, "unknown connector")
    l = list(c.get(kind) or [])
    old = next((x for x in l if x["id"] == a.get("id")), None)
    need(old or not a.get("id"), "this connector does not exist any more")
    new = login.connector(kind, a.get("item") or {}, old, {x["id"] for x in l})
    need(len(l) < 50, "the list is too long")
    config(login={**c, kind: [new if x is old else x for x in l] if old else [*l, new]})
    login_ready()
    return {"ok": True, "id": new["id"]}


def op_login_delete(a):
    c, kind, i = login_conf(), a.get("kind"), a.get("id")
    need(kind in login.SECRET, "unknown connector")
    used = login_use()[kind].get(i)
    need(not used, "a website uses this connector: " + ", ".join(x["name"] for x in used or []))
    config(login={**c, kind: [x for x in c.get(kind) or [] if x["id"] != i]})
    login_ready()
    return {"ok": True}


def login_item(a, kind: str) -> dict:
    """A connector from a form that may not be saved yet; the stored password is used only for the same servers."""
    old = next((x for x in login_conf().get(kind) or [] if x["id"] == a.get("id")), None)
    return login.connector(kind, {"name": "test", **{k: v for k, v in (a.get("item") or {}).items() if v not in ("",) or k != "name"}}, old, set())


def op_login_test(a):
    """Steps of a check of a connector: [{step, ok, ...}]. Passwords and codes are never stored or returned."""
    kind, out = a.get("kind"), []
    need(kind in login.SECRET, "unknown connector")
    x, user, pw = login_item(a, kind), str(a.get("user") or "").strip(), str(a.get("password") or "")
    if kind == "otps":
        need(user and pw, "enter a name and a code")
        for s in x["servers"]:                                   # every server alone; a code can be used only once, so the first answer ends it
            try:
                r = radius.ask({**x, "servers": [s]}, user, pw)
                out.append({"step": "radius", "ok": r["answer"] != "reject", "server": s, "answer": r["answer"], "say": r["message"], "ms": r["ms"]})
                break
            except radius.RadiusError as e:
                out.append({"step": "radius", "ok": False, "server": s, "code": e.code, "say": e.say})
        return {"steps": out}

    def seen(what, s, e):
        if what == "failed":
            last = next((o for o in out if o["server"] == s), None)
            o = {"step": "bind" if last else "server", "ok": False, "server": s, "code": e.code, "say": e.say}
            out.append(o)
        else:
            out.append({"step": "server", "ok": True, "server": s, "tls": e.version})
    try:
        for s in x["servers"]:
            with contextlib.suppress(ldap.LdapError):
                people.connect({**x, "servers": [s]}, step=seen).close()
        with people.connect(x) as c:
            b = people.base(c, x)
            out.append({"step": "account", "ok": True, "base": b})
            for g in x["groups"]:
                out.append({"step": "group", "ok": bool(people.group(c, x, g)), "name": g})
            if user:
                e = people.find(c, x, user)
                if not e:
                    out.append({"step": "person", "ok": False})
                    return {"steps": out}
                o, bad = people.person(e, x), people.state(e, x)
                out.append({"step": "person", "ok": not bad, "state": bad, **{k: o[k] for k in ("dn", "sam", "upn", "name", "mail")}})
                for g in dict.fromkeys(x["groups"] + [str(g) for g in a.get("groups") or []][:50]):
                    out.append({"step": "member", "ok": people.member(c, x, e, g), "name": g})
                if pw:
                    try:
                        people.connect(x, o["dn"], pw).close()
                        out.append({"step": "password", "ok": True})
                    except ldap.LdapError as e2:
                        out.append({"step": "password", "ok": False, "code": e2.code, "say": e2.say})
    except ldap.LdapError as e:
        if not any(not o["ok"] for o in out):
            out.append({"step": "account", "ok": False, "code": e.code, "say": e.say})
    return {"steps": out}


def op_login_groups(a):
    """Groups of a directory for the choice in the web."""
    x = login_item(a, "dirs") if a.get("item") else next((x for x in login_conf().get("dirs") or [] if x["id"] == a.get("id")), None)
    need(x, "this connector does not exist any more")
    try:
        with people.connect(x) as c:
            return {"groups": people.seek_groups(c, x, str(a.get("part") or "").strip()[:100])}
    except ldap.LdapError as e:
        return {"groups": [], "error": e.code, "say": e.say}


def op_login_sessions(_):
    l = login_ask("sessions")
    names = {s["id"]: s["names"][0] for s in model.sites(nginx_files())}
    return {"l": [{**x, "host": names.get(x["site"], x["site"])} for x in l]}


def op_login_end(a):
    return login_ask("end", ids=[str(x) for x in a.get("ids") or []], site=str(a.get("site") or ""))


LOGIN_LOG = threading.Lock()
GUESS = ("password", "code", "unknown", "many", "cert_other")    # failures that guessing makes
login_fails: list = []                                           # (ip, "login", program, site) for automatic blocking and the router


def login_log() -> None:
    """New rows of the sign-in service go to the same database as the other logs."""
    with contextlib.suppress(AgentError), LOGIN_LOG:
        last = COL.q("SELECT src, t FROM sign ORDER BY id DESC LIMIT 1") or [{"src": 0, "t": 0}]
        rows = login_ask("log", after=last[0]["src"], since=last[0]["t"] + 1)
        if rows:
            names = {s["id"]: s["names"][0] for s in model.sites(nginx_files())}
            COL.signed([{**r, "host": names.get(r["site"], r["site"]), "cc": country(r["ip"])} for r in rows])
            login_fails.extend((r["ip"], "login", r["ua"], names.get(r["site"], r["site"])) for r in rows if r["act"] == "fail" and r["why"] in GUESS and r["t"] > time.time() - 900)


def op_signins(a):
    """Log of sign-ins before websites."""
    login_log()
    return COL.signs(window(a, 168), str(a.get("q") or "")[:query.MAX], min(200, int(a.get("limit") or 50)), max(0, int(a.get("offset") or 0)))


# ------------------------------------------------- whole backups and restores

CERTS = (model.ETC + "/cert/", model.ETC + "/client-ca/")
STATS = STATE + "/stats.db"
STAGE, COPY = STATE + "/restore", STATE + "/stats.backup"
BIG = 512 << 20
# settings of the whole server; they are only stored, a restore never writes them, the guide says how to use them
SYSTEM = [re.compile(x) for x in (
    r"/etc/(hostname|hosts|resolv\.conf|nsswitch\.conf|fstab|os-release|locale\.conf|chrony\.conf|crontab|sysctl\.conf|GeoIP\.conf)",
    r"/etc/(sysctl\.d|cron\.(d|hourly|daily|weekly|monthly)|logrotate\.d|yum\.repos\.d|sudoers\.d|acme-agent)/[^/]+", r"/etc/dnf/(dnf|automatic)\.conf",
    r"/etc/sysconfig/(iptables|ip6tables|iptables-config|ip6tables-config|nftables\.conf|network|selinux)", r"/etc/sysconfig/network-scripts/(ifcfg|route|route6|rule)-[^/]+",
    r"/etc/NetworkManager/(NetworkManager\.conf|(conf\.d|system-connections|dispatcher\.d)/[^/]+)", r"/etc/(firewalld|nftables)/.+", r"/etc/ssh/(sshd_config|sshd_config\.d/[^/]+)", r"/etc/selinux/config",
    r"/etc/systemd/system/([^/]+\.(service|timer|mount|automount)|[^/]+\.d/[^/]+\.conf)", r"/etc/systemd/(resolved|timesyncd|journald)\.conf", r"/var/spool/cron/[^/]+", re.escape(KEYS))]
SYSTEM_TOPS = ("/etc", "/etc/sysctl.d", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/logrotate.d", "/etc/yum.repos.d", "/etc/sudoers.d", "/etc/acme-agent", "/etc/dnf",
               "/etc/sysconfig", "/etc/sysconfig/network-scripts", "/etc/NetworkManager", "/etc/NetworkManager/conf.d", "/etc/NetworkManager/system-connections", "/etc/NetworkManager/dispatcher.d", "/etc/ssh", "/etc/ssh/sshd_config.d",
               "/etc/selinux", "/etc/systemd", "/etc/systemd/system", "/var/spool/cron", "/root/.ssh")
RESTORED = ("nginx", "certs", "app")
NO_FOLDER = ("/etc", "/usr", "/boot", "/dev", "/proc", "/sys", "/run", "/root", "/home", "/bin", "/sbin", "/lib", "/lib64", "/tmp", "/var/tmp", "/var/run", "/var/lock", "/var/lib", "/var/spool", "/var/log", "/var/cache", "/var/backups/sslproxyadmin",
             "/opt", "/lost+found")


def backup_kind(p: str) -> str:
    """nginx: its configuration with the WAF; certs: certificates and keys; app: data of this helper; system: settings of the server, never put back; empty: never in a backup."""
    if not p.startswith("/") or os.path.normpath(p) != p or "\0" in p or os.path.basename(p).startswith(".spa-"):
        return ""
    if p == model.ADMIN:                                         # belongs to the installation, it has the name of this server
        return "system"
    if any(p.startswith(x) for x in CERTS):
        return "certs"
    if p.startswith(model.ETC + "/"):                            # modules are programs and belong to the installed nginx
        return "" if p.startswith(model.ETC + "/modules/") or re.search(r"\.so(\.|$)", p) else "nginx"
    if p in (STATS, CONFIG, SENT) or re.fullmatch(re.escape(HIST) + r"/[\d-]{10,40}\.json", p):
        return "app"
    if p in (JOURNAL, CHECKS) or LOGS.fullmatch(p):
        return "log"
    return "system" if any(x.fullmatch(p) for x in SYSTEM) else ""


# logs go only into exported packages, never back
LOGS = re.compile(r"/var/log/(?!journal/|lastlog$)[^\0]+")                    # the journal is stored as text
JOURNAL, SENT, CHECKS = STATE + "/journal.txt", STATE + "/mikrotik.json", STATE + "/monitors.json"
# An exported package also holds the rest of /etc as information for people. Passwords of the system, private keys and large generated files stay out.
ETC_OUT = re.compile(r"/etc/(g?shadow-?|ld\.so\.cache|selinux/[^/]+/(policy|active|contexts)/.*|pki/ca-trust/extracted/.*|udev/hwdb\.bin|security/opasswd|ssh/ssh_host_[^/]*key|.*\.(key|p12|pfx|keytab|jks|so(\..*)?))")
ETC_MAX = 2 << 20


def etc_kind(p: str) -> str:
    """system for a file of /etc that only an exported package holds."""
    if not p.startswith("/etc/") or os.path.normpath(p) != p or "\0" in p or ETC_OUT.fullmatch(p) or p.startswith(model.ETC + "/") or any(p.startswith(x) for x in CERTS):
        return ""
    return "system"


def log_files(days: int) -> set:
    """Every log of the server with the rotated ones, the journal as text, the addresses sent to the router and the changes of checks. With `days` only files written since then."""
    out = {os.path.join(d, n) for d, _, names in os.walk("/var/log") for n in names}
    out = {p for p in out if LOGS.fullmatch(p) and os.path.isfile(p) and not os.path.islink(p) and (not days or time.time() - os.path.getmtime(p) < days * 86400)}
    with os.fdopen(os.open(JOURNAL, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f, contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(["journalctl", "--no-pager", "-o", "short-iso", "-n", "300000", "--since", f"-{days or 90}d"], stdout=f, stderr=subprocess.DEVNULL, timeout=240, check=False)
    return out | {JOURNAL, *([CHECKS] if os.path.isfile(CHECKS) else [])}


def is_program(p: str) -> bool:
    """A script or a program. The executable bit alone means nothing, files copied from Windows often have it."""
    if not os.stat(p).st_mode & 0o111:
        return False
    with open(p, "rb") as f:
        return f.read(4).startswith((b"#!", b"\x7fELF"))


def op_backup_files(a):
    """Every file a whole backup holds. What cannot be stored is listed, so that nobody relies on it."""
    write(SENT, json.dumps({"addresses": ROUTER.q("SELECT * FROM ban ORDER BY at")} if ROUTER else {}, ensure_ascii=False, indent=1), 0o600)
    paths = {CONFIG, SENT, *glob.glob(HIST + "/*.json")}
    for d in SYSTEM_TOPS:
        with contextlib.suppress(OSError):
            paths |= {os.path.join(d, n) for n in os.listdir(d)}
    for d in glob.glob("/etc/systemd/system/*.d"):
        paths |= {os.path.join(d, n) for n in os.listdir(d)}
    for top in (model.ETC, "/etc/firewalld", "/etc/nftables"):
        for d, _, names in os.walk(top):
            paths |= {os.path.join(d, n) for n in names}
    with contextlib.suppress(OSError):
        os.unlink(COPY)
    if a.get("log"):
        need(shutil.disk_usage(STATE).free > 2 * os.path.getsize(STATS) + (100 << 20), "there is not enough free space on this server")
        COL.save(COPY)
        paths.add(STATS)
    if "logs" in a:
        paths |= log_files(int(a["logs"]))
    wide = {os.path.join(d, n) for d, _, names in os.walk("/etc") for n in names} - paths if a.get("all") else set()
    paths |= wide
    out, skipped, links = [], [], []
    for p in sorted(paths):
        kind = backup_kind(p)
        if kind == "log" and "logs" not in a:
            continue
        if p in wide and kind != "nginx":
            kind = etc_kind(p)
            if not kind or os.path.realpath(p) != p or not os.path.isfile(p) or os.path.getsize(p) > ETC_MAX:
                continue
            with open(p, "rb") as f:
                if b"PRIVATE KEY-----" in f.read():
                    continue
        try:
            if kind in ("nginx", "certs") and os.path.islink(p):     # the target is stored under its own name, or listed as missing
                links.append([p, os.readlink(p)])
                if os.path.isfile(p) and not backup_kind(os.path.realpath(p)):
                    skipped.append(p)
                continue
            st = os.stat(COPY if p == STATS else p)
        except OSError:
            continue
        if not kind or not stat.S_ISREG(st.st_mode):
            continue
        if kind == "nginx" and is_program(p):
            kind = "system"
        if st.st_size > BIG and p != STATS:
            skipped.append(p)
            continue
        try:
            who = pwd.getpwuid(st.st_uid)[0], grp.getgrgid(st.st_gid)[0]
        except KeyError:
            who = "root", "root"
        out.append({"path": p, "kind": kind, "size": st.st_size, "mode": st.st_mode & 0o777, "owner": who[0], "group": who[1]})
    return {"files": out, "skipped": skipped, "links": links, "system": system_info() if a.get("system") else ""}


def system_info() -> str:
    """What a new server should look like, as text for people."""
    out = []
    for title, cmd in (("System", ["cat", "/etc/os-release"]), ("Kernel", ["uname", "-a"]), ("Addresses", ["ip", "address"]), ("Routes", ["ip", "route"]), ("Routes IPv6", ["ip", "-6", "route"]), ("Disks", ["lsblk", "-f"]),
                       ("Mounted", ["findmnt", "--real"]), ("nginx", ["nginx", "-V"]), ("SELinux booleans", ["semanage", "boolean", "-l", "-C"]), ("SELinux ports", ["semanage", "port", "-l", "-C"]),
                       ("Enabled services", ["systemctl", "list-unit-files", "--state=enabled", "--no-pager", "--no-legend"]), ("Packages", ["rpm", "-qa"]), ("Running services", ["systemctl", "list-units", "--type=service", "--no-pager", "--no-legend"]), ("Listening", ["ss", "-lntup"]), ("Last logins", ["last", "-n", "200"]), ("Failed logins", ["lastb", "-n", "200"]),
                       ("Settings of the kernel", ["sysctl", "-a"])):
        code, text = run(*cmd)
        if code:
            continue
        if title == "Packages":
            text = "\n".join(sorted(text.splitlines()))
        out.append(f"# {title}: {' '.join(cmd)}\n\n{text.strip()}\n")
    return "\n".join(out)


def op_backup_read(a):
    p = str(a["path"])
    kind = backup_kind(p)
    if not kind and etc_kind(p):
        with open(p, "rb") as f:
            need(b"PRIVATE KEY-----" not in f.read(ETC_MAX + 1), "this file does not belong to a backup")
        kind = "log"                                             # the same strict check of links
    need(kind and os.path.realpath(p) == p if kind == "log" else kind and not (kind in ("nginx", "certs") and os.path.islink(p)), "this file does not belong to a backup")
    with open(COPY if p == STATS else p, "rb") as f:
        f.seek(int(a.get("pos", 0)))
        b = f.read(4 << 20)
    if p in (STATS, JOURNAL) and not b:
        os.unlink(COPY if p == STATS else JOURNAL)
    return {"data": base64.b64encode(b).decode()}


restore_lock = threading.Lock()


def staged(p: str) -> str:
    return os.path.join(STAGE, sha(p))


def op_restore_put(a):
    """Collects the files of a restore; nothing is used before op_restore_apply."""
    with restore_lock:
        if a.get("first"):
            shutil.rmtree(STAGE, ignore_errors=True)
            os.mkdir(STAGE, 0o700)
        need(backup_kind(str(a["path"])) in RESTORED, "this file does not belong to a backup")
        b = base64.b64decode(a["data"])
        need(shutil.disk_usage(STAGE).free > len(b) + (100 << 20), "there is not enough free space on this server")
        with open(staged(str(a["path"])), "ab") as f:
            f.write(b)
    return {"ok": True}


def sha_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def op_restore_compare(a):
    """Which files of a package differ from the ones here: {path: same, changed, new}."""
    out = {}
    for p, want in a["files"].items():
        need(backup_kind(p) in RESTORED, "this file does not belong to a backup")
        out[p] = "new" if not os.path.isfile(p) else "same" if sha_file(p) == want else "changed"
    return {"files": out}


def op_restore_apply(a):
    """Replaces files as one step: nginx tries them on a copy, then they are written and loaded. When nginx refuses them, the old files come back.
    With dry=True it only tries whether nginx accepts the whole configuration.
    With partial=True files that are not in the package stay, except the ones listed in `gone`."""
    with restore_lock:
        try:
            return _restore(a)
        finally:
            shutil.rmtree(STAGE, ignore_errors=True)


def _restore(a) -> dict:
    files = {str(f["path"]): f for f in a["files"]}
    for p, f in files.items():
        need(backup_kind(p) in RESTORED, "this file does not belong to a backup")
        need(os.path.isfile(staged(p)) and sha_file(staged(p)) == f["sha"], "the backup is damaged")
    web = [p for p in files if backup_kind(p) != "app"]
    for p in files:                                              # everything is looked at before the first change
        if p == STATS:
            c = sqlite3.connect(staged(p))
            try:
                need(c.execute("PRAGMA quick_check").fetchone()[0] == "ok", "the backup is damaged")
            except sqlite3.DatabaseError:
                raise AgentError("the backup is damaged") from None
            finally:
                c.close()
        elif backup_kind(p) == "app":
            d = jload(staged(p), None)
            need(isinstance(d, dict), "the backup is damaged")
            need(p == CONFIG or p == SENT and isinstance(d.get("addresses", []), list) or isinstance(d.get("id"), str) and d.get("kind") in ("nginx", "firewall", "system") and all(isinstance(d.get(k), dict) for k in ("before", "after")), "the backup is damaged")
    with apply_lock:
        todo: dict = {}
        before: dict = {}
        for p in web:
            if os.path.islink(p) and backup_kind(p) == "certs":  # managed by another program, for example an ACME client
                continue
            d = os.path.dirname(p)
            need(os.path.realpath(d) == d and not os.path.islink(p) and (not os.path.exists(p) or os.path.isfile(p) and not is_program(p)), f"{p}: not a data file")
            with open(staged(p), "rb") as f:
                data = f.read()
            cur = None
            if os.path.exists(p):
                with open(p, "rb") as f:
                    cur = f.read()
            if cur != data:
                todo[p], before[p] = data, cur
        if a.get("partial"):
            here = nginx_files()
            for p in a.get("gone") or []:
                need(isinstance(p, str) and EDITABLE.fullmatch(p) and p != model.ADMIN, f"{p} cannot be edited here")
                if p in here and p not in files and not os.path.islink(p):
                    todo[p], before[p] = None, here[p].encode()
        elif any(backup_kind(p) == "nginx" for p in web):        # a site that is not in the backup would stay published
            for p, t in nginx_files().items():
                if p not in files and p != model.ADMIN and not os.path.islink(p):
                    todo[p], before[p] = None, t.encode()
        if todo:
            text = {p: b.decode("utf-8", "replace") for p, b in todo.items() if b is not None and EDITABLE.fullmatch(p)}
            if not a.get("dry"):
                prepare(text)
            ok, out = nginx_test(todo)
            need(ok, "nginx refused the configuration of the backup, nothing was changed: " + out)
        if a.get("dry"):
            return {"changed": sorted(todo)}
        modes = {}

        def put(ch: dict) -> None:
            for p, b in ch.items():
                if b is None:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(p)
                    continue
                os.makedirs(os.path.dirname(p), mode=0o755, exist_ok=True)
                write(p, b, modes.get(p))

        if todo:
            for p, b in before.items():
                if b is not None:
                    modes[p] = os.stat(p).st_mode & 0o777
            old = dict(modes)
            modes.update({p: int(files[p].get("mode", 0o600)) & (0o600 if p.endswith(".key") else 0o644) | 0o600 for p in todo if p in files})
            try:
                put(todo)
                nginx_reload()
            except BaseException as e:
                modes.clear()
                modes.update(old)
                put(before)
                with contextlib.suppress(AgentError):
                    nginx_reload()
                if isinstance(e, AgentError):
                    raise AgentError(f"nginx refused the configuration of the backup, the old one is back: {e}") from None
                raise
        for p in files:
            if p == CONFIG:
                d = jload(staged(p), {})
                if isinstance(d.get("ban"), dict):
                    op_ban_config(d["ban"])                      # the same checks as from the web
                if re.fullmatch(r"[0-9a-f]{64}", str(d.get("secret"))):
                    config(secret=d["secret"])
                config(**{k: d[k] for k in ("feeds", "et", "ran") if isinstance(d.get(k), dict)})
                if isinstance(d.get("apps"), dict) and all(isinstance(x, dict) for x in d["apps"].values()):        # rules against known attacks are chosen by it
                    config(apps=d["apps"])
                if isinstance(d.get("cert_added"), dict):        # client certificates added in advance, they only give names to the list
                    config(cert_added={**config().get("cert_added", {}), **{s: x for s, x in d["cert_added"].items() if CC_SITE.fullmatch(s) and isinstance(x, dict) and all(
                        re.fullmatch(r"[0-9a-f]{40}", k) and isinstance(y, dict) and all(isinstance(y.get(n), str) for n in ("subject", "issuer", "serial")) and all(isinstance(y.get(n), int) for n in ("to", "at", "trusted")) for k, y in x.items())}})
                if isinstance(d.get("plans"), dict):
                    with contextlib.suppress(plan.PlanError, AttributeError):
                        config(plans={k: {**plan.clean(k, x), **({"since": int(time.time())} if k in ("crs", "stack") else {})} for k, x in d["plans"].items()})
                if isinstance(d.get("keep_days"), int):
                    config(keep_days=d["keep_days"])
                if isinstance(d.get("mikrotik"), dict):
                    with contextlib.suppress(mikrotik.RouterError, TypeError, ValueError, AttributeError):
                        m = mikrotik.settings(d["mikrotik"])
                        op_mikrotik_set({**m, "mode": m["mode"] if m["password"] or m["mode"] != "on" else "off"})
                        join_allowed(str(a.get("user", ""))[:80])
                if isinstance(d.get("login"), dict):
                    login_restore(d["login"])
            elif p == STATS:
                COL.load(staged(p))
            elif backup_kind(p) == "app" and p != SENT:
                write(p, read(staged(p)), 0o600)
        if SENT in files and ROUTER:                             # after the settings, they say what is never sent
            ROUTER.load(jload(staged(SENT), {}).get("addresses") or [])
        hist = {p for p in todo if EDITABLE.fullmatch(p)}
        if hist:
            s = lambda b: None if b is None else b.decode("utf-8", "replace")
            remember({p: s(before[p]) for p in hist}, {p: s(todo[p]) for p in hist}, str(a.get("user", ""))[:80], "imported from a package" if a.get("partial") else "restored from a backup")
        return {"changed": sorted([*todo, *[p for p in files if backup_kind(p) == "app"]])}


def login_restore(d: dict) -> None:
    """Connectors of a backup, with the same checks as from the web. Those without a password are left out unless they are here already."""
    c = login_conf()
    for kind, sec in login.SECRET.items():
        l = list(c.get(kind) or [])
        for x in d.get(kind) or []:
            with contextlib.suppress(model.ModelError, TypeError, ValueError, AttributeError):
                old = next((y for y in l if y["id"] == x.get("id")), None)
                if not login.ID.fullmatch(str(x.get("id"))) or not x.get(sec) and not old:
                    continue
                new = {**login.connector(kind, x, old, {y["id"] for y in l}), "id": x["id"]}
                l = [new if y is old else y for y in l] if old else [*l, new]
        c = {**c, kind: l}
    with contextlib.suppress(model.ModelError):
        c["guard"] = login.guard({**login.GUARD, **(d.get("guard") or {})})
    config(login=c)
    login_ready()


cert_gone_lock = threading.Lock()
_cc: dict = {}                                                   # file of the log -> (what it was like, its certificates by site and fingerprint)
CC_SITE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}")


def cert_add(by: dict, k, r: dict) -> None:
    """Joins what is known about one certificate: how many times it came, since when, and from where the last time."""
    x = by.setdefault(k, r)
    if x is not r:
        x["n"] += r["n"]
        x["first"] = min(x["first"], r["first"])
        if r["t"] >= x["t"]:
            x.update(t=r["t"], ip=r["ip"], ua=r["ua"])


def cert_log(site: str) -> list[dict]:
    """Client certificates that came to a site, every one once. What was deleted from the list counts from that time again."""
    gone, by = config().get("cert_gone", {}), {}
    files = sorted((p for p in glob.glob(clientcert.LOG + "*") if os.path.isfile(p)), key=os.path.getmtime)[-12:]
    for p in files:
        st = os.stat(p)
        sig = (st.st_ino, st.st_size, st.st_mtime, gone)
        if _cc.get(p, (None,))[0] != sig:
            l: dict = {}
            for r in tail_lines(p, one_json, 20000) if not p.endswith(".gz") else packed_lines(p):
                with contextlib.suppress(KeyError, ValueError, TypeError, AttributeError):
                    k, t, g = (str(r["site"]), str(r["fp"])), float(r["t"]), gone.get(str(r["site"]), {})
                    if t > max(g.get("all", 0), g.get("fp", {}).get(k[1], 0)):
                        cert_add(l, k, {"fp": k[1], "subject": str(r["dn"]), "issuer": str(r["issuer"]), "serial": str(r["serial"]), "to": int(ssl.cert_time_to_seconds(r["end"])), "n": 1, "first": t, "t": t,
                                        "ip": str(r.get("ip", ""))[:45], "ua": str(r.get("ua", ""))[:200]})
            _cc[p] = (sig, l)
        for (s, fp), r in _cc[p][1].items():
            if s == site:
                cert_add(by, fp, dict(r))
    for p in set(_cc) - set(files):
        _cc.pop(p, None)
    return list(by.values())


def cert_pick(a) -> tuple:
    """The list as the page asks for it: certificates from the log, those added in advance and allowed or blocked ones that are in neither."""
    site = str(a.get("site") or "")
    need(CC_SITE.fullmatch(site), "wrong request")
    need(a.get("sort", "new") in clientcert.SORTS and a.get("state", "") in ("", *clientcert.STATES), "wrong request")
    try:
        c, bad = clientcert.clean(a.get("cert") or {}), ""
    except model.ModelError as e:
        c, bad = None, str(e)
    l, added = cert_log(site), config().get("cert_added", {}).get(site, {})
    have = {x["fp"] for x in l}
    empty = {"subject": "", "issuer": "", "serial": "", "to": 0, "t": 0, "n": 0, "first": 0, "ip": "", "ua": ""}
    for x in l:
        if x["fp"] in added:
            x.update(added=added[x["fp"]]["at"], trusted=added[x["fp"]]["trusted"])
    l += [{**empty, **{k: x[k] for k in ("subject", "issuer", "serial", "to", "trusted")}, "fp": fp, "added": x["at"]} for fp, x in added.items() if fp not in have]
    have |= set(added)
    seen = list(l)
    l += [{**empty, "fp": fp, "name": n, "lost": True} for fp, n in {b["fp"]: b["name"] for k in ("known", "block") for b in (c or {}).get(k, [])}.items() if fp not in have]
    rows, count = clientcert.choose(l, c, time.time(), str(a.get("q") or "")[:200], str(a.get("state") or ""), a.get("sort", "new"))
    return c, bad, seen, l, rows, count


def op_client_certs(a):
    """One page of client certificates of a site, with what settings that are not saved yet do with them. open: a name of the site where a browser shows its certificate and it is recorded."""
    c, bad, seen, l, rows, count = cert_pick(a)
    at, n = max(0, int(a.get("offset") or 0)), min(2000, max(1, int(a.get("limit") or 10)))
    kinds = {r["k"] for r in (c or {}).get("rules", [])} | {str(k) for k in (a.get("kinds") or [])[:20]} & set(clientcert.KINDS)
    hints = {k: collections.Counter(v for x in seen for v in [clientcert.value(x, k)] if v).most_common(1000) for k in kinds}
    f = nginx_files()
    s = next((s for s in model.sites(f) if s["id"] == a["site"] and s["enabled"] and s["mtls"]), None)
    name = next((n for n in s["names"] if re.fullmatch(r"[A-Za-z0-9.-]+", n)), "") if s and clientcert.LOG in f.get(clientcert.snippet_path(s["id"]), "") else ""
    return {"rows": rows[at:at + n], "total": len(rows), "count": count, "all": len(l), "bad": bad, "hints": hints, "open": name}


def op_client_cert_add(a):
    """Puts certificates on the list before they come. Only what is public is kept: names, numbers and validity. fps: those from the log that should stay when the log is gone."""
    site, files = str(a.get("site") or ""), a.get("files") or []
    sites = {s["id"] for s in model.sites(nginx_files())}
    need(site in sites, "the site is not here any more")
    need(isinstance(files, list) and len(files) <= 200, "the list is too long")
    out, wrong = [], []
    for x in files:
        try:
            out += cert_people(base64.b64decode(str(x.get("data") or ""), validate=True), str(a.get("ca") or ""))
        except (AgentError, ValueError, AttributeError):
            wrong.append(re.sub(r"[\x00-\x1f]", " ", str(x.get("name") if isinstance(x, dict) else ""))[:100])
    fps = {str(x) for x in (a.get("fps") or [])[:200]}
    out += [{**x, "trusted": True} for x in cert_log(site) if x["fp"] in fps]
    with cert_gone_lock:
        g = dict(config().get("cert_added", {}))
        l = dict(g.get(site, {}))
        for c in out:
            l[c["fp"]] = {**{k: c[k] for k in ("subject", "issuer", "serial", "to", "trusted")}, "at": int(time.time())}
        need(len(l) <= 5000, "the list is too long")
        config(cert_added={**{k: x for k, x in g.items() if k in sites}, site: l})
    return {"added": [{k: c[k] for k in ("fp", "subject", "issuer", "serial", "trusted")} for c in out], "wrong": wrong}


def op_client_cert_forget(a):
    """Deletes certificates from the list. Their lines in the log stay, they are only not counted any more; a certificate that comes again is listed again."""
    *_, rows, _count = cert_pick(a)
    if "fps" in a:
        need(isinstance(a["fps"], list), "wrong request")
        rows = [x for x in rows if x["fp"] in set(map(str, a["fps"]))]
    rows = [x for x in rows if not x.get("lost")]
    site, now, out = str(a["site"]), time.time(), {x["fp"] for x in rows}
    with cert_gone_lock:
        g, add = dict(config().get("cert_gone", {})), dict(config().get("cert_added", {}))
        old = g.get(site, {})
        if {x["fp"] for x in cert_log(site)} - out:
            g[site] = {"all": old.get("all", 0), "fp": {**{k: t for k, t in old.get("fp", {}).items() if t > now - 400 * 86400}, **{x["fp"]: now for x in rows if x["t"]}}}
        else:
            g[site] = {"all": now, "fp": {}}
        add[site] = {k: x for k, x in add.get(site, {}).items() if k not in out}
        config(cert_gone=g, cert_added={k: x for k, x in add.items() if x})
    return {"n": len(rows)}


def one_json(l: str):
    with contextlib.suppress(ValueError):
        return json.loads(l)
    return None


def packed_lines(p: str) -> list[dict]:
    out = []
    with contextlib.suppress(OSError, EOFError, ValueError), gzip.open(p, "rb") as f:
        for l in f.read(20 << 20).decode("utf-8", "replace").splitlines():
            with contextlib.suppress(ValueError):
                out.append(json.loads(l))
    return out


def cert_people(b: bytes, ca: str = "") -> list[dict]:
    """Certificates of people in one file (only the public part is needed), and whether an authority of the site made them. Authorities in the same file are left out."""
    need(0 < len(b) < 200000, "the certificate is not in the PEM format")
    ca = ca or ca_path()
    need(not ca or ca == ca_path() or model.CA_FILE.fullmatch(ca), "choose an authority from the list")
    l = [{**i[0], "fp": hashlib.sha1(ssl.PEM_cert_to_DER_cert(p.strip() + "\n")).hexdigest(), "pem": p} for p in certfile.read(b)[0][:50] for i in [cert_info(p)] if i]
    need(l, "there is no certificate in this file; choose a .crt, .cer or .pem file, not a .p12 file with the key")
    l = [x for x in l if len(l) == 1 or not any(y["issuer"] == x["subject"] for y in l)] or l
    return [{k: v for k, v in x.items() if k != "pem"} | {"trusted": not (ca and os.path.exists(ca)) or run("openssl", "verify", "-CAfile", ca, "-no-CApath", "-no_check_time", stdin=x["pem"])[0] == 0} for x in l]


def op_admin_refused(_):
    """Who was refused by the administration: addresses with the number of attempts."""
    by: dict = {}
    for r in tail_log("/var/log/nginx/sslproxyadmin-refused.log", collect.parse_access, 5000, "refused"):
        if r:
            x = by.setdefault(r["ip"], {"ip": r["ip"], "cc": r["cc"], "n": 0, "t": 0, "ua": ""})
            x["n"] += 1
            if r["t"] >= x["t"]:
                x.update(t=r["t"], ua=r.get("ua", "")[:200])
    return {"refused": sorted(by.values(), key=lambda x: -x["t"])[:200]}


def op_folder(a):
    """A folder for backups on this server. An existing one is never given to anybody else, only a new one belongs to the web application."""
    p = str(a["path"])
    if not p.startswith("/") or os.path.normpath(p) != p or p.count("/") < 2 or any(p == x or p.startswith(x + "/") for x in NO_FOLDER):
        raise AgentError("backups cannot be stored in this folder, choose another one, for example /srv/sslproxyadmin-backups")
    need(os.path.realpath(p) == p, "the folder must not lead through a symbolic link")
    if os.path.isdir(p):
        return {"made": False}
    up = p
    while not os.path.isdir(up := os.path.dirname(up)):
        pass
    u = pwd.getpwnam(USER)
    need(os.stat(up).st_uid in (0, u.pw_uid) and not os.stat(up).st_mode & 0o022, "the folder above does not belong to root, create this one by hand")
    q = up
    while q != "/":
        m = os.stat(q)
        need(m.st_mode & 0o001 or m.st_uid == u.pw_uid, f"the account sslproxyadmin may not enter the folder {q}, choose another one, for example /srv/sslproxyadmin-backups")
        q = os.path.dirname(q)
    old = os.umask(0o022)                                        # the folders above have to let the web application through
    try:
        os.makedirs(p, 0o755)
    finally:
        os.umask(old)
    os.chown(p, u.pw_uid, u.pw_gid)
    os.chmod(p, 0o700)
    return {"made": True}


# ------------------------------------------------------------- application

def op_update(a):
    data, sig = base64.b64decode(a["data"]), base64.b64decode(a["signature"])
    release.stage(a["version"], data, sig)
    return {"ok": True}


def op_update_status(_):
    return release.status()


def op_ping(_):
    return {"version": __version__}


def probe(url: str, bind: dict | None = None) -> dict:
    u = urlsplit(url)
    port, t = u.port or (443 if u.scheme == "https" else 80), time.time()                     # tcp:// always has a port
    try:
        s = backtest.connect((u.hostname, port), 4, bind)
        if u.scheme == "https":
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            s = c.wrap_socket(s)
        s.close()
        return {"ok": True, "ms": int((time.time() - t) * 1000), "at": int(time.time())}
    except OSError as e:
        return {"ok": False, "error": (e.strerror or str(e) or "no answer")[:200], "at": int(time.time())}


def op_probe(a):
    u = str(a["url"])
    return probe("tcp://" + balance.server_addr(u[6:]) if u.startswith("tcp://") else model._target(u), leaves(a))


def op_port_test(a):
    """Tries servers of a published port or of a group; the form may not be saved yet."""
    proto, port, name = a.get("proto") or "tcp", str(a.get("port") or ""), str(a.get("name") or "").strip().lower()
    need(proto in ("tcp", "udp"), "choose TCP or UDP for a port")
    l = list(dict.fromkeys(balance.server_addr(balance.with_port(s, port if port.isdigit() else "")) for s in (a.get("servers") or [])[:backtest.MOST]))
    need(l, "a group needs at least one server")
    need(not name or model.NAME.fullmatch(name), f"{name} is not a host name")
    o = {"proto": proto, "tls": bool(a.get("tls")) and proto == "tcp", "pp": bool(a.get("pp")), "out": backend_cert(a.get("out")), "name": name.replace("*", "www", 1), "bind": leaves(a), "info": lambda pem: (cert_info(pem) or [{}])[0]}
    with ThreadPoolExecutor(1) as ex:
        w = ex.submit(watched, a, l, nginx_files())
        return monitor.into(backtest.ports(l, o), "server", w.result())


def backend_cert(o) -> dict:
    """The certificate that a test shows to a server, only one from the list."""
    o = o if isinstance(o, dict) else {}
    c, x = str(o.get("cert") or ""), None
    if c:
        x = next((x for x in library(nginx_files())[0] if x["path"] == c), None)
        need(x, "choose a certificate from the list")
    need(str(o.get("protocols") or "") in model.OUT_PROTOCOLS and re.fullmatch(r"[A-Za-z0-9:+!@_-]{0,2000}", str(o.get("ciphers") or "")), "wrong list of ciphers")
    return {"cert": c, "key": x["key_path"] if x else "", "protocols": str(o.get("protocols") or ""), "ciphers": str(o.get("ciphers") or "")}


def op_backend_test(a):
    """One real request to a backend with the settings of a form that may not be saved yet."""
    u, host = model._target(a["url"]), str(a.get("host") or "").strip().lower()
    need(model.NAME.fullmatch(host) and "*" not in host, "enter at least one host name")
    path, loc, mod, name = str(a.get("path") or "/"), str(a.get("loc") or "/"), str(a.get("mod") or ""), str(a.get("name") or "").strip().lower()
    need(re.fullmatch(r"/[!-~]{0,900}", path), f"wrong path {path}")
    need(not name or model.NAME.fullmatch(name) and "*" not in name, f"{name} is not a host name")
    f = nginx_files()
    site = next((s for s in model.sites(f) if host in s["names"]), None)
    ca = site["ca"] if site and os.path.isfile(site["ca"]) else model.CA_BUNDLE
    m = re.search(r"(?m)^\s*proxy_buffer_size\s+(\d+)([kKmM]?);", f.get(model.SNIP + "/proxy.conf", ""))
    group = next((p for p in balance.pools(f) if p["name"] == urlsplit(u).hostname), None)
    o = {"host": host, "name": name or site and site["ssl_name"] or host, "bind": leaves(a, f), "verify": bool(a.get("verify")), "ca": ca, "out": backend_cert(a.get("out")), "path": path, "uri": backtest.uri(u, loc, mod, path), "agent": f"SSLProxyAdmin/{__version__}",
                            "buffer": int(m[1]) * {"": 1, "k": 1024, "m": 1 << 20}[m[2].lower()] if m else 4096, "info": lambda pem: (cert_info(pem) or [{}])[0]}
    l = [s["addr"] for s in group["servers"] if not s["down"]] if group else None
    x = urlsplit(u)
    alone = f"{x.netloc if x.port else x.netloc + (':443' if x.scheme == 'https' else ':80')}"
    with ThreadPoolExecutor(1) as ex:
        w = ex.submit(watched, {**a, "watch": [{"group": group["name"]}] if group else [{"monitor": a["monitor"], "servers": [alone]}] if a.get("monitor") else []}, l if group else [alone], f)
        return monitor.into(backtest.run(u, o, l), "server", w.result())


# --------------------------------------- reputation, signatures, DH parameters

def op_shield_info(_):
    """What the configuration can use on this server, and the state of downloaded lists."""
    c = config()
    if not c.get("secret"):
        c = config(secret=os.urandom(32).hex())
    st = c.get("feeds", {})
    return {"secret": c["secret"], "geo_module": os.path.exists("/usr/lib64/nginx/modules/ngx_stream_geoip2_module.so"), "feeds": {k: {**{x: v[x] for x in ("name", "about")}, **st.get(k, {})} for k, v in shield.FEEDS.items()}, "et": c.get("et", {}),
            "guard": run("systemctl", "is-active", "sslproxyadmin-guard")[1].strip() == "active"}


def fetch(url: str, limit=40 << 20, timeout=60) -> bytes:
    import urllib.request
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": f"SSLProxyAdmin/{__version__}"}), timeout=timeout) as r:
        b = r.read(limit + 1)
    need(len(b) <= limit, "the file is too large")
    return b


def download(url: str) -> str:
    return fetch(url).decode("utf-8", "replace")


def networks(text: str) -> list[str]:
    """Public networks from a list; own and too large ones are left out."""
    g = model.geo_read({model.GEO: read(model.GEO)})
    own = [ipaddress.ip_network(x["net"], strict=False) for x in g["trusted"] + g["admin"]]
    four, six = [], []
    for l in text.splitlines():
        m = re.match(r"\s*([0-9a-fA-F.:]{3,45}(?:/\d{1,3})?)\b", l)
        try:
            n = ipaddress.ip_network(m.group(1), strict=False) if m else None
        except ValueError:
            continue
        if n and n.is_global and n.prefixlen >= (8 if n.version == 4 else 19) and not any(o.version == n.version and o.overlaps(n) for o in own):
            (four if n.version == 4 else six).append(n)
    return [str(n) for l in (four, six) for n in ipaddress.collapse_addresses(l)]


ET_URL = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"


feeds_lock = threading.Lock()
ET_RAW, ET_LIST = STATE + "/et.rules.gz", STATE + "/et.json.gz"


def published(f: dict) -> dict:
    """Applications of the websites: chosen by the owner or recognised."""
    return apps.wanted(shield.ips_read(f), model.sites(f), config().get("apps", {}))


def et_for(f: dict) -> str:
    """What the converted rules depend on."""
    ips = shield.ips_read(f)
    return json.dumps([ips["et"], apps.choice(ips, published(f)), __version__])


# How far the change of signatures is: {step, at} and how long each step took the last time. Only for the window that shows it.
_et_work: dict = {"step": "", "at": 0.0, "took": {"choose": 4, "check": 8, "load": 10}}


def et_step(name: str) -> None:
    w, now = _et_work, time.monotonic()
    if w["step"]:
        w["took"][w["step"]] = max(.5, now - w["at"])
    w.update(step=name, at=now)


def op_et_progress(_):
    w = _et_work
    return {"step": w["step"], "secs": round(time.monotonic() - w["at"], 1) if w["step"] else 0, "took": w["took"]}


def et_build(raw: str, ips: dict, f: dict) -> tuple[dict, bool]:
    """Writes signatures for the published applications. Returns (its state, was anything changed). The old file stays when nginx refuses the new one."""
    index: list = []
    t, n, skip = shield.convert(raw, ips["et"], only=apps.choice(ips, published(f)), index=index)
    need(len(index) > 100, "the list is empty")
    old = read(shield.ET)
    if t != old:
        et_step("check")
        with apply_lock:
            write(shield.ET, t, 0o644)
            ok, out = nginx_test({})
            bad = set()
            for _ in range(40):                                  # a rule that ModSecurity does not understand is left out
                m = None if ok else re.search(r"ips-et\.conf\. Line: (\d+)", out)
                if not m:
                    break
                L = t.split("\n")
                i = int(m.group(1)) - 1
                while i and not L[i].startswith("SecRule"):
                    i -= 1
                j = i + 1
                while j < len(L) and L[j].startswith("  "):
                    j += 1
                bad.add(int((re.search(r'"id:(\d+)', L[i]) or [0, 0])[1]))
                t = "\n".join(L[:i] + L[j:])
                write(shield.ET, t, 0o644)
                ok, out = nginx_test({})
            if not ok:
                write(shield.ET, old, 0o644)
                raise AgentError("nginx refused the rules: " + out[-300:])
            n, skip, index = n - len(bad), skip + len(bad), [x for x in index if x[0] not in bad]
    write(ET_LIST, gzip.compress(json.dumps(index).encode(), 6), 0o600)
    return {**config().get("et", {}), "n": n, "all": len(index), "left": skip, "for": et_for(f)}, t != old


def op_et_use(_=None):
    """Chooses signatures again from those already downloaded, without the internet."""
    with feeds_lock:
        f = nginx_files()
        ips = shield.ips_read(f)
        if ips["et"] == "off" or config().get("et", {}).get("for") == et_for(f):
            return {"et": config().get("et", {}), "changed": False}
        et_step("choose")
        try:
            try:
                with gzip.open(ET_RAW, "rt", encoding="utf-8") as x:
                    raw = x.read()
            except (OSError, EOFError, zlib.error):
                return {**_feeds_update("et"), "changed": True}
            try:
                et, new = et_build(raw, ips, f)
            except AgentError as e:
                config(et={**config().get("et", {}), "error": str(e)[:300], "tried": int(time.time())})
                raise
            config(et={**et, "error": ""})
            if new:
                et_step("load")
                with apply_lock:
                    nginx_reload()
        finally:
            et_step("")
        return {"et": config()["et"], "changed": new}


def op_apps(a):
    """Applications behind the websites. look: a website to ask again, * for all of them."""
    f, look = nginx_files(), a.get("look")
    if look:
        apps_look(f, None if look == "*" else str(look))
        if shield.ips_read(f)["et"] != "off":
            op_et_use()
    return {"sites": config().get("apps", {}), **{k: v for k, v in published(f).items() if k != "sites"}, "et": config().get("et", {})}


def apps_look(f: dict, only: str | None = None) -> None:
    """Asks servers of websites for their ordinary page. What was found once stays, so a server that is down does not take its signatures away."""
    pools = {p["name"]: [s["addr"] for s in p["servers"] if not s["down"]] for p in balance.pools(f)}
    now, out = int(time.time()), {}
    for s in model.sites(f):
        if s["admin"] or not s["enabled"] or only and s["id"] != only:
            continue
        old = config().get("apps", {}).get(s["id"], {}).get("bases", {})
        bases, asked, tried, answered = {}, set(), set(), False                # every server of a website is known on its own
        bind = leaves({"source": {"vips": s["vips"], "src": s["source"]}}, f)
        for l in s["locations"]:
            if l["kind"] != "proxy" or l["mod"] in ("~", "~*") or len(asked) > 8:
                continue
            u = urlsplit(l["target"])
            for path in dict.fromkeys((l["path"], "/")) if l["path"] == "/" or not u.path else (l["path"],):
                base = f"{u.scheme}://{(pools.get(u.hostname or '') or [u.netloc])[0]}"
                k = (base, backtest.uri(l["target"], l["path"], l["mod"], path))
                if k in asked or not path.startswith(l["path"]):
                    continue
                asked.add(k)
                bases.setdefault(base, set(old.get(base, [])))
                with contextlib.suppress(OSError, ValueError, AgentError, http.client.HTTPException):
                    head, body = page(*k, s["names"][0].replace("*", "www", 1), bind)
                    answered = True
                    bases[base] |= set(apps.recognise(head, body))
                    if apps.WINDOWS.search(head) and path == "/" and base not in tried:
                        tried.add(base)
                        bases[base] |= windows_apps(base, s["names"][0].replace("*", "www", 1), bind)
        out[s["id"]] = {"apps": sorted(set().union(*bases.values())), "bases": {k: sorted(v) for k, v in bases.items()}, "rest": [k for k, v in bases.items() if not v], "at": now, "answer": answered}
    have = {s["id"] for s in model.sites(f)}
    config(apps={k: v for k, v in {**config().get("apps", {}), **out}.items() if k in have})


def windows_apps(base: str, host: str, bind) -> set:
    """Services of Microsoft have their own addresses, the first page of IIS says nothing. A server that answers to everything is not believed."""
    def there(path):
        code: list = []
        with contextlib.suppress(OSError, ValueError, AgentError, http.client.HTTPException):
            page(base, path, host, bind, code)
        return bool(code) and code[0] in (200, 401)
    if there("/sslproxyadmin-no-such-page/"):
        return set()
    return {k for p, k in apps.PATHS.items() if there(p)}


def page(base: str, path: str, host: str, bind, code: list | None = None) -> tuple[str, str]:
    """The page of a server with its headers. code gets the status of the first answer. Redirects are followed only on the same server."""
    u, heads = urlsplit(base), ""
    c = ssl.create_default_context()
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE       # nothing is sent there, only marks of an application are read
    for _ in range(4):
        h = http.client.HTTPConnection(host, timeout=6)
        h.sock = backtest.connect((u.hostname, u.port or (443 if u.scheme == "https" else 80)), 4, bind)
        if u.scheme == "https":
            h.sock = c.wrap_socket(h.sock, server_hostname=host)
        h.sock.settimeout(6)
        try:
            h.request("GET", path, headers={"Host": host, "User-Agent": f"Mozilla/5.0 SSLProxyAdmin/{__version__}", "Accept": "text/html,*/*", "X-Forwarded-Proto": "https", "X-Forwarded-Host": host, "Connection": "close"})
            r = h.getresponse()
            body = r.read(400000).decode("utf-8", "replace")
            heads += str(r.headers)
            to = urlsplit(r.getheader("Location") or "")
        finally:
            h.close()
        if code is not None:
            code.append(r.status)
            return str(r.headers), body
        if r.status not in (301, 302, 303, 307, 308) or to.hostname and to.hostname != host or to.path == path and not to.query:
            return heads, body
        path = (to.path if to.path.startswith("/") else path.rsplit("/", 1)[0] + "/" + to.path) + ("?" + to.query if to.query else "")
    return heads, body


def run_apps(f: dict) -> None:
    """Called by the background loop: a new website is asked at once, the others once a day. Signatures follow."""
    ips = shield.ips_read(f)
    if not ips["installed"]:
        return
    known, now = config().get("apps", {}), time.time()
    for s in model.sites(f):
        if s["enabled"] and not s["admin"] and now - known.get(s["id"], {}).get("at", 0) > (86400 if known.get(s["id"], {}).get("apps") else 3600):
            apps_look(f, s["id"])
    if ips["et"] != "off" and config().get("et", {}).get("for") != et_for(f) and now - config().get("et", {}).get("tried", 0) > 600:
        op_et_use()


def op_feeds_update(a):
    """Downloads lists and signatures that are switched on, or only one of them. A failed download keeps the previous one."""
    with feeds_lock:
        return _feeds_update(str(a.get("only") or ""))


def _feeds_update(only: str) -> dict:
    f = nginx_files()
    s, ips = shield.read(f), shield.ips_read(f)
    st, changed, now = dict(config().get("feeds", {})), False, int(time.time())
    arrange(s["feeds"])                                          # keeps whole lists of an older version before they are replaced
    for k in s["feeds"] if only != "et" else ():
        p = f"{RAW}/{k}.list"
        try:
            l = networks(download(shield.FEEDS[k]["url"]))
            need(l, "the list is empty")
            t = "".join(f"{n} 1;\n" for n in l)
            if t != read(p):
                write(p, t, 0o600)
            st[k] = {"at": now, "n": len(l), "error": ""}
        except (OSError, AgentError, ValueError) as e:
            st[k] = {**st.get(k, {}), "error": str(getattr(e, "reason", None) or e)[:200], "tried": now}
    config(feeds=st)
    if only != "et":
        changed = arrange(s["feeds"])
        ran("lists")
    et = dict(config().get("et", {}))
    if ips["et"] != "off" and only != "lists":
        try:
            raw = shield.et_rules(fetch(ET_URL))
            et, new = et_build(raw, ips, f)                      # checked by nginx before the downloaded rules are kept
            changed = changed or new
            write(ET_RAW, gzip.compress(raw.encode(), 6), 0o600)
            et = {**et, "at": now, "error": ""}
        except (OSError, EOFError, zlib.error, tarfile.TarError, AgentError, ValueError) as e:
            et = {**et, "error": str(getattr(e, "reason", None) or e)[:300], "tried": now}
        config(et=et)
    if changed:
        with apply_lock:
            nginx_reload()
    return {"feeds": st, "et": et}


def op_dh(a):
    """name ffdheN: a group of RFC 7919, immediately. delete: a file that nothing uses. title: {name, text}, what people call it."""
    f = nginx_files()
    used = balance.dh_used(f)
    os.makedirs(balance.DH, mode=0o755, exist_ok=True)
    if a.get("delete"):
        n = str(a["delete"])
        need(re.fullmatch(r"[a-z0-9-]{1,40}", n) and n not in used, "these parameters are in use")
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f"{balance.DH}/{n}.pem")
    if a.get("name"):
        need(a["name"] in ("ffdhe2048", "ffdhe3072", "ffdhe4096"), "wrong name of parameters")
        _, t = run("openssl", "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:" + a["name"], ok=True)
        write(f"{balance.DH}/{a['name']}.pem", t, 0o644)
    if a.get("title"):
        n = str(a["title"].get("name"))
        need(re.fullmatch(r"[a-z0-9-]{1,40}", n) and os.path.isfile(f"{balance.DH}/{n}.pem"), "these parameters do not exist")
        write(f"{balance.DH}/{n}.pem", certfile.titled(read(f"{balance.DH}/{n}.pem"), str(a["title"].get("text") or "")), 0o644)
    out = []
    for p in sorted(glob.glob(balance.DH + "/*.pem")):
        n = os.path.basename(p)[:-4]
        code, t = run("openssl", "dhparam", "-in", p, "-noout", "-text")
        m = re.search(r"(\d+) bit|ffdhe(\d+)", t)
        out.append({"name": n, "title": certfile.title(read(p)), "bits": int(m.group(1) or m.group(2)) if m else 0, "at": int(os.path.getmtime(p)), "used": used.get(n, []), "ok": not code})
    return {"list": out}


# ---------------------------------------------------------- advice on resources

advisor: dict = {"at": 0, "list": [], "facts": {}}


def tree_rss(name: str) -> list[int]:
    return [int(l.split()[0]) * 1024 for l in run("ps", "-C", name, "-o", "rss=,args=")[1].splitlines() if l.split() and "master" not in l]


def real_memory(name: str) -> int:
    """Memory that processes of a program really take together. What they share is counted once."""
    n = 0
    for p in run("ps", "-C", name, "-o", "pid=")[1].split():
        with contextlib.suppress(OSError):
            n += sum(int(x) for x in re.findall(r"(?m)^Pss:\s+(\d+)", read(f"/proc/{int(p)}/smaps_rollup", ""))) * 1024
    return n


def memory_need(used: int, nginx: int) -> int:
    """What the machine needs: what it uses now, the second copy of nginx during a reload and a small reserve."""
    return max(2 << 30, used + nginx + (300 << 20))


def op_advice(a):
    """Compares load of the last days with what the machine has and what is switched on. Each item: id, level 0-3, values for the text, and a setting that solves it."""
    if not a.get("now") and time.time() - advisor["at"] < 600:
        return advisor
    now, f = int(time.time()), nginx_files()
    h = COL.q("SELECT cpu, mem FROM sys WHERE t>?", now - 7 * 86400)
    hours = len(h) / 60                                           # one sample a minute
    p95 = lambda l: sorted(l)[int(len(l) * .95)] if l else 0
    cpu, mem, cpus, m = p95([x["cpu"] for x in h]), p95([x["mem"] for x in h]), os.cpu_count() or 1, collect.meminfo()
    gb = 1 << 30
    w = tree_rss("nginx")
    each = max(w or [0])
    waf_sites = sum(1 for s in model.sites(f) if s["enabled"] and s["waf"] != "off")
    o = balance.options_read(f)["values"]
    workers = cpus if o["worker_processes"] in ("", "auto") else int(o["worker_processes"])
    ips, sh = shield.ips_read(f), shield.read(f)
    ram = memory_need(m["MemTotal"] - m["MemAvailable"], real_memory("nginx"))
    st = os.statvfs("/")
    free, total = st.f_bavail * st.f_frsize, st.f_blocks * st.f_frsize
    logs = sum(os.path.getsize(p) for p in glob.glob(collect.LOGS + "/**/*", recursive=True) if os.path.isfile(p))
    s = COL.stats(168)["total"]
    conn = stub().get("active", 0)
    L: list = []
    add = lambda i, level, **v: L.append({"id": i, "level": level, **v})
    need_cpu = max(2, -(-int(cpu * cpus) // 60))
    if hours > 6 and cpu > 70:
        add("cpu", 3 if cpu > 88 else 2, have=cpus, want=max(need_cpu, cpus + 1), load=round(cpu))
    elif cpus < 2:
        add("cpu1", 2, have=cpus, want=2)
    if m["MemTotal"] < ram * .93 or mem > 88:
        add("ram", 3 if mem > 92 else 2, have=m["MemTotal"], want=max(-(-int(ram) // gb), -(-int(m["MemTotal"] * max(mem, 1) / 70) // gb)) * gb, load=round(mem))
    if free < 3 * gb or free < total * .1:
        add("disk", 3 if free < gb else 2, have=free, want=total + 20 * gb, logs=logs)
    if not m.get("SwapTotal") and m["MemTotal"] < 6 * gb:
        add("swap", 1)
    wc = int(o["worker_connections"] or 512)
    if conn > wc * workers * .5:
        add("connections", 3, have=wc, want=wc * 2, set={"worker_connections": str(wc * 2)})
    if o["worker_processes"] not in ("", "auto") and int(o["worker_processes"]) != cpus:
        add("workers", 2, have=o["worker_processes"], want=cpus, set={"worker_processes": "auto"})
    if o["gzip"] != "on":
        add("gzip", 1, set={"gzip": "on", "gzip_types": "text/css application/javascript text/javascript application/json image/svg+xml", "gzip_min_length": "1024", "gzip_proxied": "any", "gzip_vary": "on"})
    for x in crl_worries(f):
        add("crl", 3 if x["over"] else 2, **x)
    for x in failing(now):
        add("errors", 2, **x)
    day = COL.stats(24)["total"]
    if day["total"] > 1000 and day["limited"] > day["total"] * .03:
        add("limits", 2, n=day["limited"], share=round(100 * day["limited"] / day["total"], 1))
    single = [x["names"][0] for x in model.sites(f) if x["enabled"] and not x["admin"] and not any(l["target"].split("://")[-1].split("/")[0] in {p["name"] for p in balance.pools(f)} for l in x["locations"])]
    if single:
        add("single", 0, n=len(single))
    calm = hours > 24 and cpu < 35 and mem < 75
    if calm and ips["installed"] and ips["et"] == "off" and m["MemTotal"] > 3.5 * gb:
        add("room_et", 1)
    if calm and model.waf_global(f)["detect_pl"] < 2:
        add("room_level", 1)
    if hours > 72 and cpus > 2 and cpu < 12 and mem < 35 and m["MemTotal"] > ram * 1.8:
        add("less", 0, cpu=max(2, need_cpu), ram=-(-int(ram) // gb) * gb)
    if sh["installed"] and any(x.get("all") for x in sh["sites"].values()) and run("systemctl", "is-active", "sslproxyadmin-guard")[1].strip() != "active":
        add("guard", 3)
    if any(s["signin"]["on"] for s in model.sites(f)) and run("systemctl", "is-active", "sslproxyadmin-login")[1].strip() != "active":
        add("login", 3)
    advisor.update(at=now, list=sorted(L, key=lambda x: -x["level"]), facts={"cpu": round(cpu), "mem": round(mem), "cpus": cpus, "ram": m["MemTotal"], "want_ram": int(ram), "want_cpu": need_cpu, "workers": workers, "worker_rss": each, "waf_sites": waf_sites, "hours": round(hours),
                   "requests": s["total"], "conn": conn, "et": config().get("et", {}).get("n", 0) if ips["et"] != "off" else 0, "nets": sum(x.get("n", 0) for k, x in config().get("feeds", {}).items() if k in sh["feeds"])})
    return advisor


# ------------------------------------------------------------- background

def failing(now: int) -> list[dict]:
    """Sites whose backend fails now: many errors in three hours and some of them in the last half an hour."""
    l = COL.q("SELECT site, SUM(total) total, SUM(server) n, SUM(CASE WHEN t>? THEN server ELSE 0 END) fresh FROM minute WHERE t>? AND site<>'' GROUP BY site", now - 1800, now - 3 * 3600)
    return [{"site": x["site"], "n": x["n"], "share": round(100 * x["n"] / x["total"], 1)} for x in sorted(l, key=lambda x: -x["n"]) if x["n"] >= 10 and x["fresh"] and x["n"] > x["total"] * .03][:3]


def watch_logs():
    n, robots_at = 0, None
    while True:
        try:
            m = os.stat(shield.SHIELD).st_mtime if os.path.exists(shield.SHIELD) else 0
            if m != robots_at:
                robots_at = m
                COL.classify = shield.classify(shield.read({shield.SHIELD: read(shield.SHIELD)}) if m else shield.read({}))
            ev = COL.step()
            if n % 2 == 0 and login.in_use(config()):
                login_log()
            fails = [login_fails.pop(0) for _ in range(len(login_fails))]
            COL.acts += [x[:3] for x in fails]
            COL.reqs += fails
            if ev or COL.acts or acts:
                auto_ban(ev)
            if ROUTER and (ev or COL.reqs):
                ROUTER.feed(ev, [x for x in COL.reqs if x[1] != "fake" or fake_engine(x[0], x[2])])
            n += 1
            if n % 2 == 1:
                live.update(COL.sample())
                if n % 20 == 1:
                    COL.keep_sample(live)
            if n % 20000 == 1:
                COL.prune(int(config().get("keep_days", 30)))
        except Exception as e:                                  # noqa: BLE001
            print("logs:", repr(e), flush=True)
            time.sleep(10)
        time.sleep(2)


def sources(f: dict, groups: dict) -> dict:
    """{server: source addresses} for servers that one service with its own address asks."""
    t, out = vip.read(f), {}
    if not t["l"]:
        return {}
    gs = vip.of_groups(f)
    l = [({re.sub(r"^https?://([^/]+).*", r"\1", x["target"]) for x in s["locations"] if x["kind"] == "proxy"}, s["vips"], s["source"]) for s in model.sites(f) if s["enabled"] and not s["admin"]]
    l += [({s["addr"] for s in balance.port_servers(p, {}) if s.get("addr")} | balance.port_groups(p), p.get("vips"), p.get("src") or "") for p in balance.ports(f) if p["enabled"]]
    for to, ids, src in l:
        for h in to:
            v = vip.source(t, ids, vip.prefer(src, [h], gs))
            for a in [s["addr"] for s in groups[h]["servers"]] if h in groups else [h]:
                out.setdefault(a, []).append(vip.bind(v))
    return {a: b[0] for a, b in out.items() if b[0] and all(x == b[0] for x in b)}


def watch_server():
    while True:
        try:
            f = nginx_files()
            want = {re.match(r"https?://[^/]+", l["target"]).group() for s in model.sites(f) if s["enabled"] and not s["admin"] for l in s["locations"] if l["kind"] == "proxy"}
            groups = {p["name"]: p for p in balance.pools(f)}
            for u in [u for u in want if u.split("://")[1] in groups]:
                want.discard(u)
                want |= {u.split("://")[0] + "://" + s["addr"] for s in groups[u.split("://")[1]]["servers"] if not s["down"]}
            want |= {"tcp://" + s["addr"] for p in groups.values() if not p["used"] and not p["ports"] for s in p["servers"] if not s["down"]}
            want |= {"tcp://" + s["addr"] for p in balance.ports(f) if p["enabled"] and p["proto"] == "tcp" for s in balance.port_servers(p, groups) if not s.get("down")}
            out = sources(f, groups)
            for u in want:
                backends[u] = probe(u, out.get(u.split("://")[1]))
            for u in [u for u in backends if u not in want]:
                backends.pop(u, None)
            outside()
            now = int(time.time())
            if any(0 < x["until"] < now for x in model.block_read(f)):
                blocklist(lambda l: [x for x in l if not 0 < x["until"] < now], "auto", "expired blocks")
            crl_watch(f)
            run_plans(f)
            run_apps(f)
            op_advice({})
        except Exception as e:                                  # noqa: BLE001
            print("server:", repr(e), flush=True)
        time.sleep(30)


# ------------------------------------------------------------------ server

OPS = {k[3:]: v for k, v in list(globals().items()) if k.startswith("op_")}


class Handler(socketserver.StreamRequestHandler):
    allowed: set = set()

    def handle(self):
        uid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        if uid not in self.allowed:
            return
        try:
            q = json.loads(self.rfile.readline(LIMIT))
            op = OPS.get(q.pop("op", ""))
            need(op, "unknown operation")
            r = {"ok": True, "result": op(q)}
        except (AgentError, model.ModelError, model.NgxError, fw.FwError, release.ReleaseError, plan.PlanError, revoked.CrlError) as e:
            r = {"ok": False, "error": str(e)}
        except (KeyError, TypeError, ValueError) as e:
            import traceback
            traceback.print_exc()
            r = {"ok": False, "error": f"incomplete request ({e})"}
        except Exception as e:                                  # noqa: BLE001
            import traceback
            traceback.print_exc()
            r = {"ok": False, "error": f"internal error of the helper: {type(e).__name__}: {e}"}
        with contextlib.suppress(OSError):
            self.wfile.write(json.dumps(r, ensure_ascii=False).encode() + b"\n")


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


def call(op: str, _timeout=330, **args):
    """Used by the web."""
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(_timeout)
            s.connect(SOCK)
            s.sendall(json.dumps({"op": op, **args}).encode() + b"\n")
            with s.makefile("rb") as f:
                b = f.readline()
    except OSError as e:
        raise AgentError(f"the helper does not answer, try again in a few seconds ({e})") from None
    if not b:
        raise AgentError("the helper refused the connection")
    r = json.loads(b)
    if not r["ok"]:
        raise AgentError(r["error"])
    return r["result"]


def main():
    global COL, ROUTER, VIPS, METER
    for d in (STATE, HIST, JOBS):
        os.makedirs(d, mode=0o700, exist_ok=True)
    lock = open(STATE + "/lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    login_ready()
    COL = collect.Collector(STATE + "/stats.db", country)
    with contextlib.suppress(OSError, ValueError, sqlite3.Error):
        if not COL.q("SELECT 1 FROM block LIMIT 1"):             # the log is newer than the list
            COL.blocks_changed([], model.block_read({model.BLOCK: read(model.BLOCK)}), "")
    ROUTER = mikrotik.Router(STATE + "/mikrotik.db", lambda: config().get("mikrotik"), country, router_skip, real_engine)
    with contextlib.suppress(OSError):
        arrange(shield.read({shield.SHIELD: read(shield.SHIELD)})["feeds"])
    u = pwd.getpwnam(USER)
    Handler.allowed = {0, u.pw_uid}
    with contextlib.suppress(FileNotFoundError):
        os.unlink(SOCK)
    srv = Server(SOCK, Handler)
    os.chown(SOCK, 0, u.pw_gid)
    os.chmod(SOCK, 0o660)
    VIPS = vipnet.Keeper(quick_files, STATE + "/vips.json")
    METER = traffic.Meter(quick_files, COL.keep_flow, COL.sent, COL.peaks())
    for f in (watch_logs, watch_server, watch_monitors, ROUTER.run, VIPS.run, METER.run):
        threading.Thread(target=f, daemon=True).start()
    srv.serve_forever()


if __name__ == "__main__":
    main()
