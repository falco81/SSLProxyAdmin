"""Reads the logs of nginx and ModSecurity as they grow and keeps statistics in SQLite. Runs inside the root helper."""
from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import threading
import time
from datetime import datetime

from . import shield

LOGS = "/var/log/nginx"
AUDIT = LOGS + "/modsec/audit.log"
LINE = re.compile(r'(\S+) \[([A-Z-]{2})\] - (\S+) \[([^\]]+)\] "((?:\\.|[^"\\])*)" (\d{3}) (\d+) "((?:\\.|[^"\\])*)" "((?:\\.|[^"\\])*)" (\S+) rt=(\S+) up=(.*?) us=(.*?)(?: sh=(\S*))?(?: id=(\S*))?(?: (ts=.*))?$')
MORE = re.compile(r"(\w+)=(.*?)(?= \w+=|$)")
FILES = re.compile(r"\.(?:m?js|css|map|json|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|wasm)$", re.I)
UID = re.compile(r"([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})")          # the number on the page for refused visitors
COLS = ("total", "ok", "redirect", "client", "server", "geo", "limited", "waf", "bots", "other", "bytes", "ms", "back_n", "back_ms", "slow")
SCHEMA = """
CREATE TABLE IF NOT EXISTS pos(path TEXT PRIMARY KEY, inode INTEGER, off INTEGER);
CREATE TABLE IF NOT EXISTS minute(t INTEGER, site TEXT, {c}, PRIMARY KEY(t, site)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hour(t INTEGER, site TEXT, {c}, PRIMARY KEY(t, site)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dim(t INTEGER, site TEXT, kind TEXT, k TEXT, n INTEGER, bad INTEGER, PRIMARY KEY(t, kind, site, k)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS waf(id INTEGER PRIMARY KEY, t INTEGER, site TEXT, ip TEXT, cc TEXT, method TEXT, uri TEXT, code INTEGER, score INTEGER, blocked INTEGER, uid TEXT, rules TEXT, head TEXT);
CREATE INDEX IF NOT EXISTS waf_t ON waf(t);
CREATE INDEX IF NOT EXISTS waf_ip ON waf(ip, t);
CREATE TABLE IF NOT EXISTS bot(id INTEGER PRIMARY KEY, t INTEGER, site TEXT, ip TEXT, cc TEXT, kind TEXT, name TEXT, act TEXT, path TEXT, req TEXT);
CREATE INDEX IF NOT EXISTS bot_t ON bot(t);
CREATE TABLE IF NOT EXISTS sys(t INTEGER PRIMARY KEY, cpu REAL, mem REAL, rx INTEGER, tx INTEGER);
""".format(c=", ".join(f"{c} INTEGER DEFAULT 0" for c in COLS))


def parse_access(line: str) -> dict | None:
    m = LINE.match(line)
    if not m:
        return None
    ip, cc, user, t, req, status, size, ref, ua, tls, rt, up, us, sh, uid, more = m.groups()
    try:
        ts = int(datetime.strptime(t, "%d/%b/%Y:%H:%M:%S %z").timestamp())
        ms = int(float(rt) * 1000)
    except ValueError:
        return None
    p = req.split(" ")
    x = dict(MORE.findall(more or ""))
    num = lambda k: float(x[k]) if re.fullmatch(r"[\d.]+", x.get(k, "")) else None
    conn, head, back = (_times(x.get(k)) for k in ("uc", "uh", "ut"))
    return {"t": ts, "ip": ip, "cc": cc, "user": user, "method": p[0][:20] if len(p) > 1 else "", "uri": p[1] if len(p) > 1 else req, "proto": p[2] if len(p) > 2 else "",
            "status": int(status), "size": int(size), "ref": ref, "ua": ua, "tls": tls, "ms": ms, "up": up.strip(), "us": us.strip(), "sh": sh or "", "uid": uid or "",
            "ts": num("ts") or float(ts), "host": x.get("vh", ""), "sent": int(num("rq") or 0), "rtt": None if num("rtt") is None else round(num("rtt") / 1000, 1), "conn": conn, "head": head, "back": back, "cipher": x.get("ci", "").strip("-")}


def _times(v: str | None) -> int | None:
    """Milliseconds from "0.001, 0.002 : 0.003": nginx lists every server that it asked."""
    l = re.findall(r"\d+\.\d+", v or "")
    return round(sum(float(x) for x in l) * 1000) if l else None


def summary(rows: list[dict]) -> dict:
    """Times and the most frequent things in the newest requests."""
    def mid(l):
        l = sorted(l)
        return {"n": len(l), "p50": l[len(l) // 2], "p95": l[min(len(l) - 1, int(len(l) * .95))], "max": l[-1]} if l else None

    def top(key, n):
        c: dict = {}
        for r in rows:
            x = c.setdefault(key(r), {"k": key(r), "n": 0, "cc": r["cc"]})
            x["n"] += 1
        return sorted(c.values(), key=lambda x: -x["n"])[:n]
    back = [r for r in rows if r["back"] is not None]
    step = max(1, len(rows) // 500)
    return {"n": len(rows), "since": rows[-1]["ts"] if rows else 0, "back": mid([r["back"] for r in back]), "front": mid([max(0, r["ms"] - r["back"]) for r in back]), "all": mid([r["ms"] for r in rows if r["status"] != 444]), "rtt": mid([r["rtt"] for r in rows if r["rtt"]]),
            "ips": top(lambda r: r["ip"], 8), "slow": sorted(({"uri": r["uri"].split("?")[0], "site": r["site"], "ms": r["ms"]} for r in {(r["site"], r["uri"].split("?")[0]): r for r in sorted(rows, key=lambda r: r["ms"])}.values() if r["ms"] >= 300), key=lambda x: -x["ms"])[:6],
            "points": [[round(r["ts"], 2), r["ms"], r["back"], r["status"]] for r in rows[::step]]}


SEARCH = re.compile(r"Googlebot|bingbot|Applebot/|SeznamBot|YandexBot|Baiduspider|DuckDuckBot", re.I)
L4 = re.compile(r"(\S+) \[([A-Z-]{2})\] \[([^\]]+)\] (\d+) (\w+) (\d+) (\d+) (\d+) ([\d.]+) up=(.*)")


def parse_l4(line: str) -> dict | None:
    m = L4.match(line)
    if not m:
        return None
    ip, cc, t, port, proto, st, sent, got, dur, up = m.groups()
    try:
        ts = int(datetime.strptime(t, "%d/%b/%Y:%H:%M:%S %z").timestamp())
    except ValueError:
        return None
    return {"t": ts, "ip": ip, "cc": cc, "port": int(port), "proto": proto, "status": int(st), "sent": int(sent), "got": int(got), "ms": int(float(dur) * 1000), "up": up, "refused": up.strip().endswith("127.0.0.1:8079")}


def kind(r: dict, site: str) -> str:
    s = r["status"]
    if r.get("sh") and (s in (403, 404, 429, 444) or r["sh"] == "rep"):
        return "geo" if r["sh"] == "rep" else "bots"
    if s == 444:
        return "geo" if site else "other"
    if s == 429:
        return "limited"
    if s == 403 and r["up"] == "-":
        return "waf"
    return "ok" if s < 300 else "redirect" if s < 400 else "client" if s < 500 else "server"


FIELD = re.compile(r'\[(\w+) "((?:\\.|[^"\\])*)"\]')
VAR = re.compile(r"against variable `(.*?)' \(Value: `", re.S)


def parse_rules(lines: list[str]) -> list[dict]:
    out = []
    for l in lines:
        if "[id \"" not in l:
            continue
        f, tags = {}, []
        for k, v in FIELD.findall(l):
            if k == "tag":
                tags.append(v)
            else:
                f.setdefault(k, v)
        if not f.get("msg") and "Access denied" not in l and f.get("id", "").startswith("9"):
            continue                                            # helper rules of CRS only prepare data for others
        v = VAR.search(l) or re.search(r"found within ([A-Z_]+(?::[^:\s]+)?): ", f.get("data", ""))
        var = re.sub(r"^MATCHED_VARS?:", "", v.group(1)[:200]) if v else ""
        if re.match(r"TX\b|MATCHED_|$", var):                    # a value kept by another rule: the part of the request is in the data
            d = re.search(r"\b((?:ARGS|REQUEST|FILES|XML)[A-Z_]*(?::[^:\s]+)?)", f.get("data", ""))
            var = d.group(1) if d else ""
        out.append({"id": int(f.get("id", 0)), "msg": f.get("msg", ""), "data": f.get("data", "")[:500], "var": var, "severity": f.get("severity", ""),
                    "pl": next((int(t[-1]) for t in tags if t.startswith("paranoia-level/")), 0), "file": os.path.basename(f.get("file", "")), "host": f.get("hostname", ""),
                    "tags": [t for t in tags if t.startswith(("attack-", "OWASP_CRS/"))][:6], "deny": "Access denied" in l})
    return out


HIDE = re.compile(r"(?im)^((?:proxy-)?authorization|cookie|x-[\w-]*token|x-api-key):.*$")


def parse_audit(chunk: list[str]) -> dict | None:
    """One transaction of the serial audit log."""
    parts: dict = {}
    cur = None
    for l in chunk:
        m = re.match(r"---?-?(\w+)---([A-Z])--$", l)
        if m:
            cur = parts.setdefault(m.group(2), [])
        elif cur is not None:
            cur.append(l)
    a = re.match(r"\[([^\]]+)\] (\S+) (\S+) (\d+) (\S+) (\d+)", (parts.get("A") or [""])[0])
    b = [x for x in parts.get("B", []) if x]
    rules = parse_rules(parts.get("H", []))
    if not a or not b or not rules:
        return None
    try:
        ts = int(datetime.strptime(a.group(1), "%d/%b/%Y:%H:%M:%S %z").timestamp())
    except ValueError:
        return None
    req = b[0].split(" ")
    host = next((x.split(":", 1)[1].strip() for x in b[1:] if x.lower().startswith("host:")), "") or rules[0]["host"]
    score = 0
    for r in rules:
        m = re.search(r"Total Score: (\d+)", r["msg"])
        if m:
            score = int(m.group(1))
    code = next((int(m.group(1)) for m in (re.match(r"HTTP/\S+ (\d+)", x) for x in parts.get("F", [])) if m), 0)
    blocked = any(r["deny"] for r in rules)
    return {"t": ts, "uid": a.group(2), "ip": a.group(3), "method": req[0][:20], "uri": req[1][:2000] if len(req) > 1 else "", "host": host, "code": code or (403 if blocked else 0),
            "score": score, "blocked": blocked, "rules": rules, "head": HIDE.sub(r"\1: (hidden)", "\n".join(b))[:6000]}


class Collector:
    def __init__(self, path: str, country=lambda ip: "--"):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=20)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;" + SCHEMA)
        self.lock = threading.Lock()
        self.filled = False
        self.classify = shield.classify(shield.read({}))        # replaced when the settings of robots change
        for tab in ("minute", "hour"):                          # columns added by newer versions
            have = {r[1] for r in self.db.execute(f"PRAGMA table_info({tab})")}
            for c in COLS:
                if c not in have:
                    self.db.execute(f"ALTER TABLE {tab} ADD COLUMN {c} INTEGER DEFAULT 0")
        # versions before 1.4.4 moved in the logs but stored nothing on SQLite 3.34 of AlmaLinux 9: what is still in the logs is read again
        if not self.db.execute("SELECT 1 FROM hour LIMIT 1").fetchone() and not self.db.execute("SELECT 1 FROM waf LIMIT 1").fetchone():
            self.db.execute("DELETE FROM pos")
        self.country, self.seen, self.tail, self.moved = country, {}, {}, {}
        self.cpu = self.net = None

    def q(self, sql, *a) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, a)]

    # ---- backups
    def save(self, path: str) -> None:
        """A consistent copy for a backup, made while the statistics keep growing."""
        c = sqlite3.connect(path)
        try:
            with self.lock:
                self.db.backup(c)
            c.execute("PRAGMA journal_mode=DELETE")
        finally:
            c.close()

    def load(self, path: str) -> None:
        """Statistics from a backup in the place of the present ones. Positions in the logs stay, they belong to this server."""
        with self.lock:
            self.db.execute("ATTACH ? AS old", (path,))
            try:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    have = {r[0] for r in self.db.execute("SELECT name FROM old.sqlite_master WHERE type='table'")}
                    for t in ("minute", "hour", "dim", "waf", "bot", "sys"):
                        if t in have:
                            cols = [r[1] for r in self.db.execute(f"PRAGMA main.table_info({t})")]
                            there = {r[1] for r in self.db.execute(f"PRAGMA old.table_info({t})")}
                            c = ", ".join(x for x in cols if x in there)
                            self.db.execute(f"DELETE FROM main.{t}")
                            self.db.execute(f"INSERT INTO main.{t} ({c}) SELECT {c} FROM old.{t}")
                    self.db.execute("COMMIT")
                except BaseException:
                    self.db.execute("ROLLBACK")
                    raise
            finally:
                self.db.execute("DETACH old")

    # ---- reading
    def _new(self, path: str) -> list[str]:
        """Whole new lines since the last call; a rotated file is read from its start."""
        try:
            st = os.stat(path)
        except OSError:
            return []
        p = self.q("SELECT inode, off FROM pos WHERE path=?", path)
        off = p[0]["off"] if p and p[0]["inode"] == st.st_ino and p[0]["off"] <= st.st_size else 0
        if off == st.st_size:
            return []
        if st.st_size - off > 64 << 20:
            off = st.st_size - (64 << 20)
        with open(path, "rb") as f:
            f.seek(off)
            b = f.read(8 << 20)
        end = b.rfind(b"\n") + 1
        if not end:
            return []
        self.moved[path] = (st.st_ino, off + end)                # stored together with what was read
        return b[:end].decode("utf-8", "replace").splitlines()

    def step(self):
        """Reads everything new. Returns WAF events for automatic blocking."""
        self.moved, tail = {}, dict(self.tail)
        try:
            return self._step()
        except sqlite3.Error:                                   # nothing was stored, the same lines are read next time
            self.tail = tail
            raise
        except Exception:                                       # a line that cannot be read must not stop everything after it
            with self.lock:
                self.db.executemany("INSERT OR REPLACE INTO pos VALUES(?,?,?)", [(p, *x) for p, x in self.moved.items()])
            raise

    def robot(self, r: dict, site: str, k: str) -> tuple | None:
        """A record of a robot, a trap or a bad address; None for people."""
        kd, name = self.classify(r["ua"])
        sh = r["sh"]
        if not kd and not sh:
            return None
        act = {"rep": "rep", "trap": "trap", "bot": "block", "ask": "challenge"}.get(sh) or ("limit" if r["status"] == 429 else "else" if k in ("geo", "waf", "other") else "allow")
        return r["t"], site, r["ip"], r["cc"], kd, name, act, r["uri"].split("?")[0][:200], json.dumps({**r, "ua": r["ua"][:400], "uri": r["uri"][:600], "site": site, "kind": k}, ensure_ascii=False)

    def fill(self, names: list[str]) -> list[tuple]:
        """After an upgrade the list of robots starts with what the logs still have."""
        out = []
        for name in names:
            p = self.q("SELECT off FROM pos WHERE path=?", f"{LOGS}/{name}")
            if not p:
                continue
            site = "" if name == "access.log" else name[:-4]
            with open(f"{LOGS}/{name}", "rb") as f:
                f.seek(max(0, p[0]["off"] - (16 << 20)))
                b = f.read(p[0]["off"] - f.tell()) if p[0]["off"] > f.tell() else b""
            for l in b.decode("utf-8", "replace").splitlines():
                r = parse_access(l)
                x = r and self.robot(r, site, kind(r, site))
                if x:
                    out.append(x)
        return sorted(out)[-100000:]

    def _step(self):
        self.reqs = []                                          # (ip, what, program, site) for the address list of a router
        self.acts = []                                          # (ip, what, program) for automatic blocking
        mins: dict = {}
        dims: dict = {}
        try:
            names = sorted(x for x in os.listdir(LOGS) if x.endswith(".log") and x not in ("error.log", "stream.log", "sslproxyadmin-refused.log", "client-certs.log"))
        except OSError:
            names = []
        bots = []
        if not self.filled:
            self.filled = True
            with contextlib.suppress(OSError):
                bots = [] if self.q("SELECT 1 FROM bot LIMIT 1") else self.fill(names)
        for name in names:
            site = "" if name == "access.log" else name[:-4]
            for l in self._new(f"{LOGS}/{name}"):
                r = parse_access(l)
                if not r:
                    continue
                k = kind(r, site)
                x = self.robot(r, site, k)
                if x:
                    bots.append(x)
                if r["t"] > time.time() - 900:
                    w = "trap" if r["sh"] == "trap" else "bot" if k == "bots" and r["sh"] == "bot" else "limit" if k == "limited" else "missing" if r["status"] == 404 and site else "fake" if SEARCH.search(r["ua"]) and r["status"] != 444 else ""
                    if w:
                        self.acts.append((r["ip"], w, r["ua"]))
                    w = w if w and w != "missing" else "noname" if k == "other" else "country" if k == "geo" else "auth" if r["status"] == 401 and site else w
                    if w:
                        self.reqs.append((r["ip"], w, r["ua"], site))
                d = mins.setdefault((r["t"] // 60 * 60, site), dict.fromkeys(COLS, 0))
                d["total"] += 1
                d[k] += 1
                d["bytes"] += r["size"]
                d["ms"] += r["ms"]
                d["slow"] += r["ms"] >= 1000
                if r["back"] is not None:
                    d["back_n"] += 1
                    d["back_ms"] += r["back"]
                bad, h = int(k in ("geo", "waf", "limited", "bots", "other")), r["t"] // 3600 * 3600
                for kd, key in (("cc", r["cc"]), ("ip", r["ip"]), ("path", r["uri"].split("?")[0][:120]), ("status", str(r["status"]))):
                    x = dims.setdefault((h, site, kd, key), [0, 0])
                    x[0] += 1
                    x[1] += bad
        ev, buf = [], self.tail.pop("audit", [])
        for l in self._new(AUDIT):
            buf.append(l)
            if re.match(r"---?-?\w+---Z--$", l):
                e = parse_audit(buf)
                buf = []
                if e:
                    ev.append(e)
        if buf and len(buf) < 5000:
            self.tail["audit"] = buf
        with self.lock:
            c = self.db
            c.execute("BEGIN")
            try:
                up = ", ".join(f"{x}={x}+excluded.{x}" for x in COLS)
                for (t, site), d in mins.items():
                    for tab, tt in (("minute", t), ("hour", t // 3600 * 3600)):
                        c.execute(f"INSERT INTO {tab}(t, site, {', '.join(COLS)}) VALUES({', '.join('?' * (len(COLS) + 2))}) ON CONFLICT(t, site) DO UPDATE SET {up}", (tt, site, *d.values()))
                for (h, site, kd, key), (n, bad) in dims.items():
                    s = self.seen.setdefault((h, kd), set())
                    if key not in s and len(s) > 5000:               # a flood of random addresses or paths must not fill the disk
                        key = "…"
                    s.add(key)
                    c.execute("INSERT INTO dim VALUES(?,?,?,?,?,?) ON CONFLICT(t, kind, site, k) DO UPDATE SET n=n+excluded.n, bad=bad+excluded.bad", (h, site, kd, key, n, bad))
                c.executemany("INSERT INTO bot(t,site,ip,cc,kind,name,act,path,req) VALUES(?,?,?,?,?,?,?,?,?)", bots)
                for e in ev:
                    e["cc"] = self.country(e["ip"])
                    c.execute("INSERT INTO waf(t,site,ip,cc,method,uri,code,score,blocked,uid,rules,head) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                              (e["t"], e["host"].split(":")[0].lower(), e["ip"], e["cc"], e["method"], e["uri"], e["code"], e["score"], int(e["blocked"]), e["uid"], json.dumps(e["rules"], ensure_ascii=False), e["head"]))
                for path, (inode, off) in self.moved.items():
                    c.execute("INSERT OR REPLACE INTO pos VALUES(?,?,?)", (path, inode, off))
                c.execute("COMMIT")
            except BaseException:
                if c.in_transaction:
                    c.execute("ROLLBACK")
                raise
        return ev

    def prune(self, days: int = 30):
        now = int(time.time())
        with self.lock:
            self.db.execute("DELETE FROM minute WHERE t<?", (now - 8 * 86400,))
            self.db.execute("DELETE FROM hour WHERE t<?", (now - 400 * 86400,))
            self.db.execute("DELETE FROM dim WHERE t<?", (now - days * 86400,))
            self.db.execute("DELETE FROM waf WHERE t<? OR id<(SELECT MAX(id) FROM waf)-200000", (now - days * 86400,))
            self.db.execute("DELETE FROM bot WHERE t<? OR id<(SELECT MAX(id) FROM bot)-200000", (now - days * 86400,))
            self.db.execute("DELETE FROM sys WHERE t<?", (now - 8 * 86400,))
        for k in [k for k in self.seen if k[0] < now - 7200]:
            del self.seen[k]

    # ---- the machine
    def sample(self) -> dict:
        with open("/proc/stat") as f:
            c = [int(x) for x in f.readline().split()[1:9]]
        m = meminfo()
        rx = tx = 0
        with open("/proc/net/dev") as f:
            for l in f.readlines()[2:]:
                n, v = l.split(":", 1)
                if n.strip() != "lo":
                    v = v.split()
                    rx, tx = rx + int(v[0]), tx + int(v[8])
        now = time.time()
        o = {"cpu": 0.0, "mem": round(100 * (1 - m["MemAvailable"] / m["MemTotal"]), 1), "rx": 0, "tx": 0}
        if self.cpu:
            d = [a - b for a, b in zip(c, self.cpu)]
            o["cpu"] = round(100 * (1 - (d[3] + d[4]) / max(1, sum(d))), 1)
            dt = max(.5, now - self.net[2])
            o["rx"], o["tx"] = int((rx - self.net[0]) / dt), int((tx - self.net[1]) / dt)
        self.cpu, self.net = c, (rx, tx, now)
        return o

    def keep_sample(self, o):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO sys VALUES(?,?,?,?,?)", (int(time.time()) // 60 * 60, o["cpu"], o["mem"], max(0, o["rx"]), max(0, o["tx"])))

    # ---- questions
    def stats(self, hours: int, site: str | None = None) -> dict:
        now = int(time.time())
        tab, step = ("minute", 60 if hours <= 3 else 600 if hours <= 48 else 3600) if hours <= 168 else ("hour", 3600 if hours <= 168 else 86400)
        since = (now - hours * 3600) // step * step
        w, a = ("AND site=?", [site]) if site is not None else ("", [])
        sums = ", ".join(f"COALESCE(SUM({c}),0) {c}" for c in COLS)
        series = self.q(f"SELECT t/{step}*{step} t, {sums} FROM {tab} WHERE t>=? {w} GROUP BY 1 ORDER BY 1", since, *a)
        h = since // 3600 * 3600
        top = lambda k, n: self.q(f"SELECT k, SUM(n) n, SUM(bad) bad FROM dim WHERE t>=? AND kind=? {w} GROUP BY k ORDER BY n DESC LIMIT {n}", h, k, *a)
        return {"since": since, "step": step, "now": now, "series": series, "total": self.q(f"SELECT {sums} FROM {tab} WHERE t>=? {w}", since, *a)[0],
                "sites": self.q(f"SELECT site, {sums} FROM {tab} WHERE t>=? GROUP BY site ORDER BY total DESC", since),
                "countries": top("cc", 250), "ips": top("ip", 15), "paths": top("path", 15), "status": top("status", 40)}

    def events(self, hours=24, site="", ip="", rule="", q="", blocked=None, before=0, limit=60, offset=0) -> dict:
        hours = int(hours)
        w, a = ["t>=?"], [int(time.time()) - int(hours) * 3600]
        m = UID.fullmatch(q.strip().lower())
        if m:                                                   # a number from a visitor: when it happened does not matter
            w, a, q = ["uid=?"], ["-".join(m.groups())], ""
        for c, v in (("site=?", site), ("ip=?", ip), ("rules LIKE ?", f'%"id": {int(rule)},%' if rule else ""), ("(uri LIKE ? OR rules LIKE ?)", f"%{q}%" if q else "")):
            if v:
                w.append(c)
                a += [v] * c.count("?")
        if blocked is not None:
            w.append("blocked=?")
            a.append(int(blocked))
        cond = " AND ".join(w)
        rows = self.q(f"SELECT id,t,site,ip,cc,method,uri,code,score,blocked,uid,rules,head FROM waf WHERE {cond} {'AND id<' + str(int(before)) if before else ''} ORDER BY id DESC LIMIT {int(limit)} OFFSET {int(offset)}", *a)
        for r in rows:
            r["rules"] = [x for x in json.loads(r["rules"])]
            m = re.search(r"(?im)^user-agent:\s*(.*)$", r.pop("head") or "")
            r["ua"] = m[1].strip()[:400] if m else ""
        out = {"events": rows, "total": self.q(f"SELECT COUNT(*) n FROM waf WHERE {cond}", *a)[0]["n"]}
        if not before:
            cnt: dict = {}
            for r in self.q(f"SELECT rules FROM waf WHERE {cond} ORDER BY id DESC LIMIT 5000", *a):
                for x in {x["id"]: x for x in json.loads(r["rules"])}.values():
                    if x["id"] not in (949110, 959100, 980170):
                        c = cnt.setdefault(x["id"], {"id": x["id"], "msg": x["msg"], "pl": x["pl"], "n": 0})
                        c["n"] += 1
            out["rules"] = sorted(cnt.values(), key=lambda c: -c["n"])[:12]
            out["ips"] = self.q(f"SELECT ip, cc, COUNT(*) n, MAX(t) last FROM waf WHERE {cond} GROUP BY ip ORDER BY n DESC LIMIT 12", *a)
            now, step = int(time.time()), 60 if hours <= 1 else 1800 if hours <= 24 else 3 * 3600 if hours <= 168 else 86400
            out.update(now=now, step=step, since=(now - hours * 3600) // step * step, series=self.q(f"SELECT t/{step}*{step} t, SUM(blocked) stop, SUM(1-blocked) pass FROM waf WHERE {cond} GROUP BY 1 ORDER BY 1", *a),
                       sites=self.q("SELECT site, COUNT(*) n, SUM(blocked) stop, MAX(t) last FROM waf WHERE t>=? GROUP BY site ORDER BY n DESC LIMIT 40", now - hours * 3600))
        return out

    def robots(self, hours=24, site="", kind="", act="", ip="", name="", path="", q="", limit=50, offset=0) -> dict:
        now = int(time.time())
        w, a = ["t>=?"], [now - hours * 3600]
        for c, v in (("site=?", site), ("kind=?", "" if kind == "none" else kind), ("ip=?", ip), ("name=?", name), ("path=?", path), ("act=?", act if act != "stop" else ""), ("(req LIKE ? OR path LIKE ?)", f"%{q}%" if q else "")):
            if v or c == "kind=?" and kind == "none":
                w.append(c)
                a += [v] * c.count("?")
        if act == "stop":
            w.append("act<>'allow'")
        cond = " AND ".join(w)
        top = lambda c, n, more="": self.q(f"SELECT {c} k, COUNT(*) n, SUM(act<>'allow') stop, MAX(t) last{more} FROM bot WHERE {cond} GROUP BY {c} ORDER BY n DESC LIMIT {n}", *a)
        step = 60 if hours <= 1 else 1800 if hours <= 24 else 3 * 3600 if hours <= 168 else 86400
        rows = self.q(f"SELECT id, kind, name, act, req FROM bot WHERE {cond} ORDER BY t DESC, id DESC LIMIT {int(limit)} OFFSET {int(offset)}", *a)
        return {"rows": [{**json.loads(r["req"]), "id": r["id"], "bot": r["kind"], "name": r["name"], "act": r["act"]} for r in rows], "total": self.q(f"SELECT COUNT(*) n FROM bot WHERE {cond}", *a)[0]["n"],
                "kinds": top("kind", 20), "names": [x for x in top("name", 13, ", MAX(kind) kind") if x["k"]], "acts": top("act", 10), "ips": top("ip", 10, ", MAX(cc) cc"), "paths": top("path", 10),
                "sites": self.q("SELECT site k, COUNT(*) n, MAX(t) last FROM bot WHERE t>=? GROUP BY site ORDER BY n DESC LIMIT 40", now - hours * 3600),
                "now": now, "step": step, "since": (now - hours * 3600) // step * step, "series": self.q(f"SELECT t/{step}*{step} t, SUM(act<>'allow') stop, SUM(act='allow') pass FROM bot WHERE {cond} GROUP BY 1 ORDER BY 1", *a)}

    def rule_hits(self, days: int = 30) -> dict:
        """Number of recorded requests for each rule."""
        cnt: dict = {}
        for r in self.q("SELECT rules FROM waf WHERE t>=? ORDER BY id DESC LIMIT 20000", int(time.time()) - days * 86400):
            for i in set(re.findall(r'\{"id": (\d+),', r["rules"])):
                cnt[i] = cnt.get(i, 0) + 1
        return cnt


def meminfo() -> dict:
    with open("/proc/meminfo") as f:
        return {l.split(":")[0]: int(l.split()[1]) * 1024 for l in f}
