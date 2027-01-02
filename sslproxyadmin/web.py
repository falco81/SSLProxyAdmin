"""HTTP API and static files behind nginx. Runs without any rights; everything that touches the server goes through the root helper."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shutil
import struct
import threading
import time
import traceback
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from . import __version__, agent, apps, balance, delivery, fw, mikrotik, model, names, ngx, plan, query, release, remote, shield, store, targets, transfer, vip
from .login import RULES as LOGIN_RULES
from .store import audit, connect, init, one, rows, setting

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PORT = int(os.environ.get("SPA_PORT", "8447"))
COOKIE = "__Host-spa"
ROLES = {"viewer": 0, "operator": 1, "admin": 2}
HOURS = 12
SUDO = 15 * 60                                                   # seconds for which a repeated password is remembered
FAILS: dict = {}


class ApiError(Exception):
    def __init__(self, msg, status=400, code=None, **extra):
        super().__init__(msg)
        self.status, self.extra = status, {**({"code": code} if code else {}), **extra}


class Download:
    """A file sent to the browser piece by piece."""
    def __init__(self, path):
        self.path = path


# ----------------------------------------------------------------- accounts

def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    return "scrypt$" + salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()


def check_pw(pw: str, h: str) -> bool:
    try:
        _, salt, want = h.split("$")
        return hmac.compare_digest(hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex(), want)
    except ValueError:
        return False


DUMMY = hash_pw("x")


def need_pw(p) -> str:
    if len(str(p)) < 10:
        raise ApiError("the password must have at least 10 characters")
    return str(p)


def totp(secret: str, t: float | None = None) -> str:
    d = hmac.new(base64.b32decode(secret + "=" * (-len(secret) % 8)), struct.pack(">Q", int((t or time.time()) // 30)), "sha1").digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"


used_codes: dict = {}


def check_totp(secret: str, code) -> bool:
    code = re.sub(r"\s", "", str(code or ""))
    for d in (0, -30, 30):
        if hmac.compare_digest(totp(secret, time.time() + d), code):
            k = (secret, code)
            if used_codes.get(k, 0) > time.time():
                return False
            for x in [x for x, v in used_codes.items() if v < time.time()]:
                used_codes.pop(x, None)
            used_codes[k] = time.time() + 120
            return True
    return False


# ------------------------------------------------------------------ routing

ROUTES: list = []


def route(method: str, path: str, role: str | None = "viewer", sudo=False):
    """sudo: the password must have been entered in the last minutes, for changes that could lock people out or open the server."""
    rx = re.compile("/api" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", path))

    def deco(fn):
        ROUTES.append((method, rx, fn, role, sudo))
        return fn
    return deco


class Req:
    def __init__(self, h, q):
        self.h, self.q, self.user, self.token, self.cookie = h, q, None, "", None
        self.ip = (h.headers.get("X-Real-IP") or "")[:64]
        self.agent = (h.headers.get("User-Agent") or "")[:255]
        c = SimpleCookie()
        with contextlib.suppress(Exception):
            c.load(h.headers.get("Cookie") or "")
        if COOKIE in c:
            self.token = hashlib.sha256(c[COOKIE].value.encode()).hexdigest()

    @property
    def name(self):
        return self.user["name"] if self.user else ""

    def audit(self, action, detail=""):
        with connect() as c:
            audit(c, self.name, self.ip, action, detail)


def session(r: Req):
    if not r.token:
        return None
    now = int(time.time())
    with connect() as c:
        u = one(c, "SELECT u.id, u.name, u.role, u.prefs, u.totp<>'' two, s.seen, s.sudo FROM sessions s JOIN users u ON u.id=s.user WHERE s.token=? AND u.active AND s.seen>?", r.token, now - HOURS * 3600)
        if u and u["seen"] < now - 60:
            c.execute("UPDATE sessions SET seen=? WHERE token=?", (now, r.token))
    return u


# --------------------------------------------------------------------- sign in

def throttle(ip: str, name: str, fail=False, ok=False):
    now = time.time()
    for k in [k for k, v in FAILS.items() if now - v[-1] > 900]:
        FAILS.pop(k, None)
    ks = ("i:" + ip, "u:" + name.lower())
    if ok:
        for k in ks:
            FAILS.pop(k, None)
    elif fail:
        for k in ks:
            FAILS.setdefault(k, []).append(now)
    elif any(len(FAILS.get(k, [])) >= 10 for k in ks):
        raise ApiError("too many attempts, try again in 15 minutes", 429)


@route("POST", "/login", None)
def login(r, d):
    name, pw = str(d.get("name", ""))[:64], str(d.get("password", ""))[:1024]
    throttle(r.ip, name)
    with connect() as c:
        u = one(c, "SELECT * FROM users WHERE name=? AND active", name)
    if not check_pw(pw, u["password"] if u else DUMMY) or not u:
        throttle(r.ip, name, fail=True)
        with connect() as c:
            audit(c, name, r.ip, "login.failed")
        raise ApiError("wrong name or password", 401)
    if u["totp"]:
        if not d.get("code"):
            raise ApiError("enter the code from your authenticator", 401, code="totp")
        if not check_totp(u["totp"], d["code"]):
            throttle(r.ip, name, fail=True)
            with connect() as c:
                audit(c, name, r.ip, "login.failed", "code")
            raise ApiError("the code is wrong or was already used", 401, code="totp")
    throttle(r.ip, name, ok=True)
    tok, now = secrets.token_urlsafe(32), int(time.time())
    with connect() as c:
        c.execute("DELETE FROM sessions WHERE seen<?", (now - HOURS * 3600,))
        c.execute("INSERT INTO sessions(token,user,ip,agent,at,seen,sudo) VALUES(?,?,?,?,?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), u["id"], r.ip, r.agent, now, now, now))
        c.execute("UPDATE users SET last=? WHERE id=?", (now, u["id"]))
        audit(c, name, r.ip, "login")
    r.cookie = f"{COOKIE}={tok}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={HOURS * 3600}"
    return public(u)


def clock() -> dict:
    """How times are shown to everybody. The zone is a name, so summer and winter time change by themselves."""
    return {"zone": setting("clock.zone") or "Europe/Prague", "h12": setting("clock.h12") == "1"}


FLOWS = ("particles", "stream", "metro", "fibres", "conveyor", "pulse")      # looks of the moving picture of requests, the first is the default


def flow_look() -> str:
    v = setting("look.flow")
    return v if v in FLOWS else FLOWS[0]


def public(u):
    return {"name": u["name"], "role": u["role"], "prefs": json.loads(u["prefs"]), "clock": clock(), "flow": flow_look(), "two": bool(u.get("two", u.get("totp"))), "version": __version__, "update": new_version() if u["role"] == "admin" else "", "backup": u["role"] == "admin" and remote.trouble()}


@route("POST", "/logout")
def logout(r, d):
    with connect() as c:
        c.execute("DELETE FROM sessions WHERE token=?", (r.token,))
    r.cookie = f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
    return {"ok": True}


@route("GET", "/me")
def me(r, d):
    return public(r.user)


@route("POST", "/sudo")
def sudo(r, d):
    throttle(r.ip, r.name)
    with connect() as c:
        ok = check_pw(str(d.get("password", "")), one(c, "SELECT password FROM users WHERE id=?", r.user["id"])["password"])
    if not ok:
        throttle(r.ip, r.name, fail=True)
        raise ApiError("the password is wrong", 400)
    with connect() as c:
        c.execute("UPDATE sessions SET sudo=? WHERE token=?", (int(time.time()), r.token))
    return {"ok": True}


@route("POST", "/me")
def me_save(r, d):
    with connect() as c:
        u = one(c, "SELECT * FROM users WHERE id=?", r.user["id"])
        if "prefs" in d:
            c.execute("UPDATE users SET prefs=? WHERE id=?", (json.dumps({k: str(v)[:20] for k, v in d["prefs"].items() if k in ("lang", "theme")}), u["id"]))
        if "password" in d:
            if not check_pw(str(d.get("old", "")), u["password"]):
                raise ApiError("the current password is wrong")
            c.execute("UPDATE users SET password=? WHERE id=?", (hash_pw(need_pw(d["password"])), u["id"]))
            c.execute("DELETE FROM sessions WHERE user=? AND token<>?", (u["id"], r.token))
            audit(c, r.name, r.ip, "password.changed")
    return {"ok": True}


pending_totp: dict = {}


@route("POST", "/me/totp", sudo=True)
def me_totp(r, d):
    """start: a new secret. code: turns it on. off: turns it off."""
    uid = r.user["id"]
    if d.get("start"):
        s = base64.b32encode(secrets.token_bytes(20)).decode()
        pending_totp[uid] = s
        return {"secret": s, "uri": f"otpauth://totp/SSLProxyAdmin:{r.name}?secret={s}&issuer=SSLProxyAdmin"}
    with connect() as c:
        if d.get("off"):
            c.execute("UPDATE users SET totp='' WHERE id=?", (uid,))
            audit(c, r.name, r.ip, "totp.off")
        else:
            s = pending_totp.get(uid)
            if not s or not check_totp(s, d.get("code")):
                raise ApiError("the code does not match, check the time of your phone")
            c.execute("UPDATE users SET totp=? WHERE id=?", (s, uid))
            pending_totp.pop(uid, None)
            audit(c, r.name, r.ip, "totp.on")
    return {"ok": True}


@route("GET", "/users", "admin")
def users(r, d):
    with connect() as c:
        return {"users": rows(c, "SELECT id,name,role,active,totp<>'' two,created,last FROM users ORDER BY name"), "sessions": [dict(x, mine=x.pop("token") == r.token) for x in rows(
            c, "SELECT s.rowid id, s.token, u.name, s.ip, s.agent, s.at, s.seen FROM sessions s JOIN users u ON u.id=s.user WHERE s.seen>? ORDER BY s.seen DESC", int(time.time()) - HOURS * 3600)]}


AUDIT = {"person": ("is", "user"), "action": ("is", "action"), "address": ("ip", "ip"), "detail": ("text", "detail")}


def audit_rows(r, sql: str, more: tuple = (), tail: str = "") -> list[dict]:
    try:
        since, until = query.span(r.q)
    except ValueError as e:
        raise ApiError(str(e)) from None
    cond, a = query.sql(query.parse(r.q.get("q", ""), AUDIT), AUDIT, ("user", "action", "detail", "ip"))
    with connect() as c:
        query.prepare(c)
        return rows(c, f"{sql} WHERE at>=? AND at<=? AND {cond} {tail}", since, until or 1 << 40, *a, *more)


@route("GET", "/audit", "admin")
def audit_list(r, d):
    return {"audit": audit_rows(r, "SELECT at,user,ip,action,detail FROM audit", tail="ORDER BY id DESC LIMIT 5000")}


@route("GET", "/audit/suggest", "admin")
def audit_suggest(r, d):
    if r.q.get("field") not in AUDIT:
        raise ApiError("unknown field")
    col = AUDIT[r.q["field"]][1]
    return {"values": audit_rows(r, f"SELECT {col} k, COUNT(*) n FROM audit", (query.like(r.q.get("part", "")),), f"AND {col} LIKE ? ESCAPE '\\' AND {col}<>'' GROUP BY 1 ORDER BY n DESC LIMIT 40")}


@route("GET", "/access", "admin")
def access(r, d):
    """From where the administration can be opened, who signed in and who was refused."""
    f = files()["files"]
    s = next((s for s in model.sites(f) if s["admin"]), None)
    with connect() as c:
        log = rows(c, "SELECT at,user,ip,action FROM audit WHERE action IN ('login','login.failed') ORDER BY id DESC LIMIT 200")
    return {"ip": r.ip, "names": s["names"] if s else [], "admin": model.geo_read(f)["admin"], "signed": log, **agent.call("admin_refused")}


@route("POST", "/users", "admin", sudo=True)
def user_save(r, d):
    with connect() as c:
        if not d.get("id"):
            if not re.fullmatch(r"[A-Za-z0-9._@-]{2,64}", str(d.get("name", ""))):
                raise ApiError("use 2 to 64 letters, digits, dots or dashes for the name")
            if one(c, "SELECT 1 x FROM users WHERE name=?", d["name"]):
                raise ApiError("this name is already taken")
            if d.get("role") not in ROLES:
                raise ApiError("unknown role")
            c.execute("INSERT INTO users(name,password,role,created) VALUES(?,?,?,?)", (d["name"], hash_pw(need_pw(d.get("password", ""))), d["role"], int(time.time())))
            audit(c, r.name, r.ip, "user.created", d["name"])
            return {"ok": True}
        u = one(c, "SELECT * FROM users WHERE id=?", d["id"])
        if not u:
            raise ApiError("this account does not exist any more", 404)
        if "role" in d and d["role"] not in ROLES:
            raise ApiError("unknown role")
        gone = d.get("delete") or d.get("active") is False or d.get("role", "admin") != "admin"
        if u["role"] == "admin" and u["active"] and gone and one(c, "SELECT COUNT(*) n FROM users WHERE role='admin' AND active")["n"] < 2:
            raise ApiError("at least one active administrator must remain")
        if d.get("delete"):
            c.execute("DELETE FROM users WHERE id=?", (u["id"],))
        else:
            if "role" in d:
                c.execute("UPDATE users SET role=? WHERE id=?", (d["role"], u["id"]))
            if "active" in d:
                c.execute("UPDATE users SET active=? WHERE id=?", (int(bool(d["active"])), u["id"]))
            if d.get("notwo"):
                c.execute("UPDATE users SET totp='' WHERE id=?", (u["id"],))
            if d.get("password"):
                c.execute("UPDATE users SET password=? WHERE id=?", (hash_pw(need_pw(d["password"])), u["id"]))
            if d.get("password") or d.get("active") is False:
                c.execute("DELETE FROM sessions WHERE user=? AND token<>?", (u["id"], r.token))
        audit(c, r.name, r.ip, "user.deleted" if d.get("delete") else "user.changed", u["name"])
    return {"ok": True}


@route("POST", "/sessions/end", "admin")
def session_end(r, d):
    with connect() as c:
        c.execute("DELETE FROM sessions WHERE rowid=? AND token<>?", (int(d["id"]), r.token))
    return {"ok": True}


# ---------------------------------------------------- configuration of nginx

def files():
    return agent.call("files")


def change(r: Req, f: dict, ch: dict, note: str, d: dict):
    """Sends changed files to the helper. With dry the differences are only shown."""
    ch = balance.follow(f["files"], ch)
    res = agent.call("apply", changes=ch, base={p: f["sha"].get(p) for p in ch}, dry=bool(d.get("dry")), user=r.name, note=note)
    if not res["ok"]:
        raise ApiError("nginx refused the change, nothing was changed", 422, code="nginx", detail=res["error"], changed=res["changed"])
    if not d.get("dry") and res["changed"]:
        r.audit("config", note)
    return res


@route("GET", "/sites")
def sites(r, d):
    f = files()["files"]
    l = model.sites(f)
    for x in l:
        for p in x["locations"]:
            veil(r, p.get("monitor"))
    return {"sites": l, "geo": {k: v for k, v in model.geo_read(f).items() if k in ("mode", "countries")}, "waf": model.waf_global(f), "apis": {x["id"]: n for x in l if (n := len(model.waf_site(f, x["id"])["api"]))}}


@route("POST", "/cache", "operator")
def cache_save(r, d):
    """Size of the memory of answers and how long it keeps what nobody asks for."""
    f = files()
    return change(r, f, {delivery.CACHE: delivery.cache_text(str(d.get("size") or "2g").lower(), d.get("keep") or "7d")}, "memory of answers", d)


def own_cert(s: dict) -> None:
    """A site names only its certificate, the key that belongs to it is known here."""
    t = s.get("tls")
    if isinstance(t, dict) and t.get("cert") is not None:
        x = next((x for x in agent.call("certs")["list"] if x["path"] == t["cert"]), None) if t["cert"] else {"key_path": ""}
        if x:
            t["key"] = x["key_path"]
    for l in s.get("locations") or []:
        if isinstance(l, dict):
            out_key(l.get("out"))
            out_key(l.get("monitor"))


def out_key(o) -> None:
    """The same for a certificate that is shown to a server."""
    for x in o.get("more") or [] if isinstance(o, dict) else []:
        out_key(x)
    if isinstance(o, dict) and o.get("cert") is not None:
        x = next((x for x in agent.call("certs")["list"] if x["path"] == o["cert"]), None) if o["cert"] else {"key_path": ""}
        if x:
            o["key"] = x["key_path"]


@route("POST", "/certs/use", "admin")
def cert_use(r, d):
    """A certificate or an authority for all sites that do not have their own."""
    f, ca = files(), d.get("kind") == "ca"
    x = next((x for x in agent.call("certs")["cas" if ca else "list"] if x["id"] == d.get("id")), None)
    if not x:
        raise ApiError("the certificate is not here any more")
    return change(r, f, model.ca_default(f["files"], x["path"]) if ca else model.tls_default(f["files"], x["path"], x["key_path"]), "certificate for all sites", d)


def known_ways(s: dict) -> None:
    """A site can ask for signing in only through connectors that exist."""
    who = s.get("signin")
    if isinstance(who, dict) and who.get("on"):
        ways = agent.call("login")
        for k, l in (("dir", "dirs"), ("otp", "otps")):
            model.need(not who.get(k) or any(x["id"] == who[k] for x in ways[l]), "this connector does not exist any more")


@route("POST", "/sites", "operator")
def site_save(r, d):
    f = files()
    own_cert(d["site"])
    known_ways(d["site"])
    ch, sid = model.site_save(f["files"], d.get("id"), d["site"])
    return {**change(r, f, ch, f"site {d['site']['names'][0]}", d), "site": sid, "walls": web_walls(d)}


@route("POST", "/sites/{id}/delete", "operator")
def site_delete(r, d):
    f = files()
    return {**change(r, f, model.site_delete(f["files"], r.q["id"]), f"site {r.q['id']} deleted", d), "walls": web_walls(d)}


@route("GET", "/files", "operator")
def file_list(r, d):
    return files()


@route("POST", "/files", "admin")
def file_save(r, d):
    f = files()
    for p, t in d["changes"].items():
        if t and not p.startswith(model.WAF):
            try:
                ngx.parse(t)
            except ngx.NgxError as e:
                raise ApiError(f"{p}: {e}", 422) from None
        if d.get("sha", {}).get(p) and d["sha"][p] != f["sha"].get(p):
            raise ApiError(f"conflict: {p} was changed in the meantime, load the page again", 409)
    return change(r, f, d["changes"], "text of " + ", ".join(p.rsplit("/", 1)[1] for p in d["changes"]), d)


@route("GET", "/geo")
def geo(r, d):
    f = files()["files"]
    return {**model.geo_read(f), "blocked": model.block_read(f), "db": agent.call("geo_db"), "siteids": {n: s["id"] for s in model.sites(f) for n in s["names"]}, "sitenames": [n for s in model.sites(f) if not s["admin"] for n in s["names"]]}


@route("POST", "/geo", "operator")
def geo_save(r, d):
    f = files()
    g = model.geo_read(f["files"])
    if "admin" in d and d["admin"] != g["admin"]:
        if ROLES[r.user["role"]] < 2:
            raise ApiError("your account does not allow this", 403)
        a = ipaddress.ip_address(r.ip)
        if not any(a in ipaddress.ip_network(model.network(x["net"]), strict=False) for x in d["admin"]):
            raise ApiError(f"your own address {r.ip} would not be in the networks of the administration, you would lose access")
    for k in ("trusted", "admin", "mode", "countries"):
        if k in d:
            g[k] = d[k]
    if g["mode"] == "allow" and not g["countries"]:
        raise ApiError("choose at least one country, otherwise nobody from the internet gets through")
    return change(r, f, {model.GEO: model.geo_write(g)}, "countries and networks", d)


@route("POST", "/block", "operator")
def block(r, d):
    """add: {net, note, hours}; remove: [networks]."""
    f = files()
    l = model.block_read(f["files"])
    if d.get("add"):
        x = d["add"]
        n = model.network(x["net"])
        net = ipaddress.ip_network(n)
        g = model.geo_read(f["files"])
        for t in [*g["trusted"], *g["admin"]]:
            o = ipaddress.ip_network(model.network(t["net"]))
            if o.version == net.version and o.overlaps(net):
                raise ApiError(f"{n} belongs to your own network {o}")
        for t in model.allow_read(f["files"]):
            if model.inside(n, t["net"]):
                raise ApiError(f"{n} is on the list of allowed addresses, remove it from there first")
        h = int(x.get("hours") or 0)
        l = [y for y in l if y["net"] != n] + [{"net": n, "note": x.get("note", ""), "until": int(time.time()) + h * 3600 if h else 0, "by": r.name, "at": int(time.time())}]
        note = f"blocked {n}"
    else:
        rm = set(d["remove"])
        l = [y for y in l if y["net"] not in rm]
        note = "unblocked " + ", ".join(sorted(rm))[:200]
    return change(r, f, {model.BLOCK: model.block_write(l, model.allow_read(f["files"]))}, note, d)


@route("POST", "/allow", "operator")
def allow(r, d):
    """add: {net, note, waf}, old: the changed network; or remove: [networks]."""
    f = files()
    l = model.allow_read(f["files"])
    if d.get("add"):
        x = d["add"]
        n = model.network(x["net"])
        if ipaddress.ip_network(n).prefixlen < (8 if ":" not in n else 32):
            raise ApiError(f"{n} is too large")
        l = [y for y in l if y["net"] not in (n, d.get("old"))] + [{"net": n, "note": x.get("note", ""), "waf": bool(x.get("waf")), "by": r.name, "at": int(time.time())}]
        note = f"always allowed {n}"
    else:
        rm = set(d["remove"])
        l = [y for y in l if y["net"] not in rm]
        note = "no longer always allowed " + ", ".join(sorted(rm))[:200]
    return change(r, f, model.allow_write(f["files"], l), note, d)


@route("GET", "/security")
def security(r, d):
    f = files()["files"]
    return {"limits": model.limits_read(f), "tls": model.tls_read(f), "ban": agent.call("ban_config"), "blocked": model.block_read(f), "allowed": model.allow_read(f)}


@route("POST", "/security", "operator")
def security_save(r, d):
    f = files()
    cur, ch = dict(f["files"]), {}
    for k, fn in (("limits", model.limits_write), ("tls", model.tls_write)):
        if k in d:
            x = fn(cur, d[k])
            cur.update(x)
            ch.update(x)
    return change(r, f, ch, "limits" if "limits" in d else "TLS", d)


@route("POST", "/ban", "operator")
def ban(r, d):
    r.audit("ban", json.dumps(d))
    return agent.call("ban_config", **d)


# ----------------------------------------------------- groups of servers, ports

def veil(r, mon) -> None:
    """A header of a check may be a key, who can only look does not see it."""
    for m in (mon, *mon.get("more", [])) if mon and r.user["role"] == "viewer" else ():
        m["headers"] = [[k, "…"] for k, _ in m.get("headers", [])]


@route("GET", "/balance")
def balance_get(r, d):
    f, s = files()["files"], agent.call("shield_info")
    pools = balance.pools(f)
    ps = balance.ports(f)
    for p in [*pools, *ps]:
        veil(r, p.get("monitor"))
    return {"pools": pools, "monitors": agent.call("monitors"), "ports": ps, "dual": balance.dual(f), "geo_module": s["geo_module"], "countries": model.geo_read(f)["countries"], "mode": model.geo_read(f)["mode"], "backends": agent.call("overview")["backends"]}


@route("POST", "/pools", "operator")
def pool_save(r, d):
    f = files()
    out_key((d.get("pool") or {}).get("monitor"))
    ch = balance.pool_delete(f["files"], d["delete"]) if d.get("delete") else balance.pool_save(f["files"], d.get("old"), d["pool"])
    return change(r, f, ch, "group " + (f"{d['delete']} deleted" if d.get("delete") else d["pool"]["name"]), d)


def port_rules(p: dict | None, name: str = "", before: dict | None = None) -> dict:
    """{v4, v6}: rules of the firewall with what a published port needs; empty when nothing has to change. Without a port its rules are removed."""
    st, out = agent.call("fw"), {}
    for k, l in (before or {}).items():                          # several ports in one change
        st[k]["text"] = fw.write(st[k]["text"], l, k == "v6")
    nets = {"own": [x["net"] for x in model.geo_read(files()["files"])["trusted"]], "nets": p.get("nets") or []}.get(p["access"], [""]) if p else []
    others = [x for x in balance.ports(files()["files"]) if x["enabled"] and x["id"] != (p["id"] if p else name)]
    tab, known = vip.table(vip.read(files()["files"])), {x["id"] for x in balance.ports(files()["files"])} | {QUIC} | {p["id"] if p else name}
    for v in (4, 6):
        # a virtual address opens only itself; services of the default one listen on all addresses
        ids = (p.get("vips") or [vip.MAIN]) if p and p.get("family") in (None, "", str(v)) else []
        dests = [""] if vip.MAIN in ids else [tab[i][f"v{v}"] for i in ids if i in tab and tab[i][f"v{v}"]]
        q = p if dests else None
        if not q and any(r["simple"] and r["comment"] == f"published port {p['id'] if p else name}" and any(r["proto"] == x["proto"] and r["ports"] == x["listen"].replace("-", ":") and x.get("family") in (None, "", str(v)) for x in others)
                         for r in fw.read(st[f"v{v}"]["text"])["rules"]):
            continue                                             # another published port uses this rule now
        text, rules = st[f"v{v}"]["text"], None
        lost = [r for r in fw.read(text)["rules"] if r["simple"] and r["comment"].startswith("published port ") and r["comment"][15:] not in known and (r["proto"], r["ports"]) == (p["proto"], p["listen"].replace("-", ":"))] if q else []
        if lost:                                                 # left by a port that has another name now, so they belong to this one
            rules = [{**r, "comment": f"published port {p['id']}"} if r in lost else r for r in fw.read(text)["rules"]]
            text = fw.write(text, rules, v == 6)
        new = fw.for_port(text, v, f"published port {p['id'] if p else name}", q and q["proto"], q and q["listen"], nets if q else [], dests)
        new = rules if new is None else new
        if new is not None:
            out[f"v{v}"] = new
    return out


@route("POST", "/ports", "operator")
def port_save(r, d):
    """Publishes a port in nginx. The firewall is a separate step with its own confirmation."""
    f = files()
    if d.get("delete"):
        return {**change(r, f, balance.port_delete(f["files"], d["delete"]), f"port {d['delete']} deleted", d), "extra": list(port_rules(None, d["delete"]))}
    out_key(d["port"].get("out"))
    out_key(d["port"].get("monitor"))
    out_key(d["port"].get("tls"))
    ch = balance.port_save(f["files"], d.get("old"), d["port"], agent.call("shield_info")["geo_module"])
    return {**change(r, f, ch, f"port {d['port']['name']}", d), "closed": list(port_rules({**d["port"], "id": d["port"]["name"]}))}


QUIC = "HTTP/3"                                                 # sites need it, so it is not among published ports
WEB = "websites on "                                            # the same for a virtual address of sites


def special(i: str) -> dict | None:
    """Ports that sites need and that are not among published ones."""
    l = [s for s in model.sites(files()["files"]) if s["enabled"]]
    if i == QUIC:
        return {"id": QUIC, "proto": "udp", "listen": "443", "access": "any"} if any(s["deliver"]["http3"] for s in l) else None
    v = i[len(WEB):].partition(" ")[0]
    l = [s for s in l if v in s["vips"]]
    if i.endswith(" udp"):
        l = [s for s in l if s["deliver"]["http3"]]
        return {"id": i, "proto": "udp", "listen": "443", "access": "any", "vips": [v]} if l else None
    return {"id": i, "proto": "tcp", "listen": "80,443", "access": "any", "vips": [v]} if l else None


def walls(ids) -> list[str]:
    """What has to change in the firewall so that it lets through exactly what listens on these virtual addresses."""
    l, out = balance.ports(files()["files"]), []
    for i in ids:
        out += [x["id"] for x in l if x["enabled"] and i in (x.get("vips") or []) and x["id"] not in out and port_rules(x)]
        out += [n for n in (WEB + i, WEB + i + " udp") if port_rules(special(n), n)]
    return out


def web_walls(d) -> list[str]:
    """The same for all virtual addresses after a change of a site."""
    return [] if d.get("dry") else [x for x in walls([x["id"] for x in vip.read(files()["files"])["l"]]) if x.startswith(WEB)]


@route("GET", "/vips")
def vips(r, d):
    """Virtual addresses, their state and what uses them. The default one is the address of the server."""
    f = files()["files"]
    s, ps, t = agent.call("vips"), balance.ports(f), vip.read(f)
    u = vip.users(f, ps)
    one = lambda x: {**x, "used": u.get(x["id"], [])}
    m = s["main"]
    return {"l": [one({"id": vip.MAIN, "name": "", "note": "", "v4": m["v4"], "v6": m["v6"] if "listen [::]" in f.get(model.DEFAULT, "") else "", "dev": "", "state": {a: {"state": "up", "dev": m["dev"]} for a in (m["v4"], m["v6"]) if a}}),
                  *(one({**x, "state": {a: s["state"].get(a, {"state": "wait"}) for a in (x["v4"], x["v6"]) if a}}) for x in t["l"])], "cards": s["cards"]}


@route("POST", "/vips/try", "admin")
def vip_try(r, d):
    """First step: the address is added for a while. When this browser still gets here, the second step saves it."""
    return agent.call("vip_try", vip=d["vip"], old=d.get("old"), client=r.ip)


@route("POST", "/vips", "admin")
def vip_save(r, d):
    f = files()
    ps = balance.ports(f["files"])
    if d.get("delete"):
        x = vip.table(vip.read(f["files"])).get(d["delete"])
        ch, i = vip.delete(f["files"], d["delete"], ps), d["delete"]
        return {**change(r, f, ch, f"virtual address {x['name']} deleted", d), "walls": [] if d.get("dry") else walls([i])}
    ch, i = vip.save(f["files"], d.get("old"), d["vip"], ps)
    return {**change(r, f, ch, f"virtual address {d['vip']['name']}", d), "id": i, "walls": [] if d.get("dry") else walls([i])}


@route("POST", "/ports/join", "operator")
def port_join(r, d):
    """Two ports that differ only in the version of IP become one service; each version still leads to its own servers."""
    f = files()
    ch, name = balance.port_join(f["files"], d["a"], d["b"], agent.call("shield_info")["geo_module"])
    res = change(r, f, ch, f"ports {d['a']} and {d['b']} joined", d)
    return {**res, "name": name, "walls": [] if d.get("dry") or not port_rules(next(p for p in balance.ports(files()["files"]) if p["id"] == name)) else [name]}


@route("POST", "/ports/direct", "operator")
def port_direct(r, d):
    """A dual service leads to its two addresses itself, without a group of Load balancing."""
    f = files()
    return change(r, f, balance.port_direct(f["files"], str(d["id"]), agent.call("shield_info")["geo_module"]), f"port {d['id']} without a group", d)


@route("POST", "/ports/open", "admin")
def port_firewall(r, d):
    """Lets a published port through the firewall, on trial like every other change of it."""
    ids, a = [str(i) for i in d["id"]][:50] if isinstance(d["id"], list) else [str(d["id"])], {}
    for i in ids:
        p = special(i) if i == QUIC or i.startswith(WEB) else next((p for p in balance.ports(files()["files"]) if p["id"] == i), None)
        if not p and not d.get("close") and not isinstance(d["id"], list):
            raise ApiError("this port does not exist any more", 404)
        new = port_rules(p, i, a)
        a.update(new)
        if new:
            r.audit("firewall", f"port {p['listen']}/{p['proto']}" if p else f"port {i} closed")
    if not a:
        return {"changed": []}
    return agent.call("fw_apply", **a, user=r.name, client=r.ip, dry=bool(d.get("dry")))


# ------------------------------------------------ robots, signatures, security

@route("GET", "/shield")
def shield_get(r, d):
    f, i = files()["files"], agent.call("shield_info")
    s = shield.read(f)
    s.pop("secret")
    with_rules = {k: [{"id": x[0], "name": x[1]} for x in l] for k, l in shield.SIGNATURES.items()}
    return {**s, "names": shield.BOTS, "defaults": shield.DEFAULTS, "traplist": shield.TRAPS, "state": {k: v for k, v in i.items() if k != "secret"}, "ips": {**shield.ips_read(f), "rules": with_rules}, "hosts": [x["names"][0] for x in model.sites(f) if not x["admin"]]}


_shield_work: dict = {"at": 0.0, "took": 8.0}


@route("GET", "/shield/progress")
def shield_progress(r, d):
    """How far the change of signatures is, {step, pct}. Parts of a step are guessed from its last length."""
    w, now, steps = agent.call("et_progress"), time.monotonic(), {"settings": (0, 30), "choose": (30, 45), "check": (45, 72), "load": (72, 99)}
    step, secs, took = ("settings", now - _shield_work["at"], _shield_work["took"]) if _shield_work["at"] else (w["step"], w["secs"], w["took"].get(w["step"], 5))
    if not step:
        return {"step": "", "pct": None}
    a, b = steps[step]
    return {"step": step, "pct": int(a + (b - a) * min(.95, secs / max(took, .5)))}


@route("POST", "/shield", "operator")
def shield_save(r, d):
    f = files()
    ch, cur = {}, dict(f["files"])
    for k, w in (("shield", lambda x: shield.write(cur, x, agent.call("shield_info")["secret"])), ("ips", lambda x: shield.ips_write(cur, x))):
        if k in d:
            new = w(d[k])
            cur.update(new)
            ch.update(new)
    if not d.get("dry"):
        _shield_work["at"] = time.monotonic()
    try:
        res = change(r, f, ch, "robots and reputation" if "shield" in d else "signatures of attacks", d)
    finally:
        if _shield_work["at"]:
            _shield_work.update(took=time.monotonic() - _shield_work["at"], at=0.0)
    if not d.get("dry") and res["changed"]:
        old, new = shield.read(f["files"]), shield.read(cur)
        if set(new["feeds"]) - set(old["feeds"]):
            res["feeds"] = agent.call("feeds_update", only="lists")
        if shield.ips_read(cur)["et"] != "off" and "ips" in d:
            res["et"] = agent.call("et_use")
    return res


@route("POST", "/openapi", "operator")
def openapi(r, d):
    return shield.openapi(str(d["text"]))


@route("POST", "/waf/api", "operator")
def waf_api(r, d):
    f = files()
    if d["site"] not in {s["id"] for s in model.sites(f["files"]) if not s["admin"]}:
        raise ApiError("the site does not exist any more", 404)
    w = model.waf_site(f["files"], d["site"])
    w["api"] = d["api"]
    return change(r, f, model.waf_site_write(f["files"], d["site"], w), f"API of {d['site']}", d)


@route("GET", "/sites/{id}/guard")
def guard_get(r, d):
    f = files()["files"]
    out = {"guard": balance.guard_read(f, r.q["id"]), "csp": balance.CSP, "permissions": balance.PERMISSIONS, "dh": agent.call("dh")["list"]}
    if r.q.get("profile"):
        out["advice"] = balance.advice(f, r.q["id"], shield.summary(f), r.q["profile"])
    return out


@route("POST", "/sites/{id}/guard", "operator")
def guard_save(r, d):
    """guard: settings of the site. fixes: parts proposed by the check; they can touch the site, TLS, limits and robots at once."""
    f, i = files(), r.q["id"]
    cur, ch = dict(f["files"]), {}

    def put(x):
        ch.update(x)
        for p, t in x.items():
            cur.pop(p, None) if t is None else cur.__setitem__(p, t)
    fx: dict = {"guard": dict(d.get("guard") or {})}
    for x in d.get("fixes") or []:
        for k, v in x.items():
            if isinstance(v, dict):
                fx.setdefault(k, {}).update(v)
            else:
                fx.setdefault(k, [])
                fx[k].append(v)
    if fx["guard"]:
        put(balance.guard_write(cur, i, fx["guard"]))
    if fx.get("site"):
        s = next(s for s in model.sites(cur) if s["id"] == i)
        put(model.site_save(cur, i, {**s, **fx["site"]})[0])
    if fx.get("tls"):
        put(model.tls_write(cur, {**model.tls_read(cur), **fx["tls"]}))
    if fx.get("limits"):
        put(model.limits_write(cur, {**model.limits_read(cur), **fx["limits"]}))
    feeds = False
    for w in fx.get("shield") or []:
        s = shield.read(cur)
        if w == "ips":
            o = shield.ips_read(cur)
            put(shield.ips_write(cur, {**o, "sets": {k: "on" if k != "llm" and v == "off" else v for k, v in o["sets"].items()}}))
            continue
        if w == "bots":
            s["bots"] = {**s["bots"], "scanner": "block", "seo": "block"}
            s["traps"] = s["traps"] or shield.TRAPS
        if w == "ai":
            s["bots"] = {**s["bots"], "ai": "block"}
        if w == "rep":
            s["feeds"], feeds = s["feeds"] or shield.PRESET["feeds"], True
        put(shield.write(cur, s, agent.call("shield_info")["secret"]))
    res = change(r, f, {p: t for p, t in ch.items() if f["files"].get(p) != t}, f"security of {i}", d)
    if feeds and not d.get("dry"):
        res["feeds"] = agent.call("feeds_update")
    return res


@route("POST", "/publish", "operator")
def publish(r, d):
    """The wizard of a new site: a group of servers when there are more, the site and its protection in one change."""
    f = files()
    cur, ch, s = dict(f["files"]), {}, dict(d["site"])
    own_cert(s)
    known_ways(s)

    def put(x):
        ch.update(x)
        for p, t in x.items():
            cur.pop(p, None) if t is None else cur.__setitem__(p, t)
    sv = [x for x in d["servers"] if str(x.get("addr") or "").strip()]
    group = str(d.get("group") or "")
    if group and group not in {p["name"] for p in balance.pools(cur)}:
        raise ApiError("this group does not exist any more")
    if d.get("scheme") not in ("http", "https") or not sv and not group:
        raise ApiError("enter at least one server")
    for x in sv:
        balance.server_addr(x["addr"])
    target = group or sv[0]["addr"]
    if len(sv) > 1 and not group:
        names = {p["name"] for p in balance.pools(cur)}
        base = re.sub(r"[^a-z0-9-]", "-", str((s.get("names") or ["site"])[0]).split(".")[0].lower()).strip("-")
        base = base if re.match("[a-z]", base) else "site-" + base
        target = next(n for n in [base, *(f"{base}-{i}" for i in range(2, 99))] if n not in names)
        out_key(d.get("monitor"))
        put(balance.pool_save(cur, None, {"name": target, "servers": sv, "method": d.get("method") or "", "sticky": d.get("sticky") or "", "keepalive": 32, "monitor": d.get("monitor")}))
    prefix = str(d.get("prefix") or "")                          # the path of the application on its server
    if prefix and not re.fullmatch(r"/[\w./~-]*/", prefix):
        raise ApiError(f"wrong path {prefix}")
    for x in s["locations"]:
        if x["kind"] == "proxy":
            x["target"] = f"{d['scheme']}://{target}" + (prefix.rstrip("/") + x["path"] if prefix else "")
    x, sid = model.site_save(cur, None, s)
    put(x)
    sh = shield.summary(cur)
    g: dict = {}
    for a in balance.advice(cur, sid, sh, d.get("profile") or "web"):
        if a["on"] and a["fix"] and "guard" in a["fix"]:
            g.update(a["fix"]["guard"])
    if d.get("own"):
        g["nets"] = [x["net"] for x in model.geo_read(cur)["trusted"]]
        if not g["nets"]:
            raise ApiError("own networks are not set, add them in Countries")
    put(balance.guard_write(cur, sid, g))
    res = change(r, f, {p: t for p, t in ch.items() if f["files"].get(p) != t}, f"site {s['names'][0]}", d)
    return {**res, "site": sid, "walls": web_walls(d)}


@route("GET", "/dh")
def dh_get(r, d):
    return {**agent.call("dh"), "tls": model.tls_read(files()["files"])}


@route("POST", "/dh", "admin")
def dh_post(r, d):
    """name: makes a standard group. delete: removes. use: for all sites (empty switches them off). sites: exactly these sites have `of`. title: a name for people."""
    if "sites" in d:
        f = files()
        return change(r, f, balance.dh_sites(f["files"], str(d.get("of") or ""), d["sites"]), "Diffie-Hellman parameters", d)
    if "use" in d:
        f = files()
        return change(r, f, balance.dh_set(f["files"], d["use"]), "Diffie-Hellman parameters", d)
    r.audit("dh", d.get("name") or d.get("delete") or (d.get("title") or {}).get("name"))
    return agent.call("dh", **{k: d[k] for k in ("name", "delete", "title") if k in d})


# ----------------------------------------------------- everything about nginx

@route("GET", "/nginx")
def nginx_get(r, d):
    return balance.options_read(files()["files"])


@route("POST", "/nginx", "operator")
def nginx_post(r, d):
    f = files()
    return change(r, f, balance.options_write(f["files"], d["values"]), "settings of nginx", d)


@route("POST", "/tree", "operator")
def tree(r, d):
    """Structure of a text; with op it is changed first. Nothing is stored here."""
    t = str(d["text"])
    if d.get("op"):
        t = balance.tree_edit(t, d["op"])
    return {"text": t, "tree": balance.tree(t)}


# ---------------------------------------------------------------------- WAF

@route("GET", "/waf")
def waf(r, d):
    f = files()["files"]
    return {"global": model.waf_global(f), "sites": [{"id": s["id"], "name": s["names"][0], "names": s["names"], "mode": s["waf"], "enabled": s["enabled"], **{k: v for k, v in model.waf_site(f, s["id"]).items() if k != "mode"}} for s in model.sites(f) if not s["admin"]],
            "off": model.waf_off(f), "custom": model.waf_custom(f)}


@route("POST", "/waf", "operator")
def waf_save(r, d):
    f = files()
    return change(r, f, model.waf_global_write(f["files"], d["global"]), "WAF", d)


@route("POST", "/waf/custom", "admin")
def waf_custom(r, d):
    f = files()
    return change(r, f, model.waf_custom(f["files"], str(d["text"])), "own rules of the WAF", d)


@route("POST", "/waf/exception", "operator")
def waf_exception(r, d):
    """add: {rule, path, target, ip, note, msg} or a list of them, or remove: id, for sites: [ids]."""
    f, ch = files(), {}
    add = d.get("add") or []
    add = add if isinstance(add, list) else [add]
    cur = dict(f["files"])
    have = {s["id"] for s in model.sites(cur) if not s["admin"]}
    for sid in d["sites"]:
        if sid not in have:
            raise ApiError("the site does not exist any more", 404)
        w = model.waf_site(cur, sid)
        for a in add:
            e = {k: a.get(k) for k in ("rule", "path", "target", "ip", "note", "msg")}
            if not any(all(str(x.get(k) or "") == str(e.get(k) or "") for k in ("rule", "path", "target", "ip")) for x in w["exceptions"]):
                w["exceptions"].append({**e, "by": r.name, "at": int(time.time())})
        if not add:
            w["exceptions"] = [x for x in w["exceptions"] if x["id"] != d["remove"]]
        x = model.waf_site_write(cur, sid, w)
        cur.update(x)
        ch.update(x)
    if add and all(f["files"].get(p) == t for p, t in ch.items()):
        raise ApiError("this exception already exists")
    return change(r, f, ch, "exception removed" if not add else f"exception for address {add[0]['ip']}" if add[0].get("ip") else f"exception for rule {', '.join(dict.fromkeys(str(a['rule']) for a in add))}", d)


@route("POST", "/waf/rule", "operator")
def waf_rule(r, d):
    """Switches one rule off or on again on all sites."""
    f, rule = files(), int(d["rule"])
    l = [x for x in model.waf_off(f["files"]) if x["rule"] != rule]
    if d.get("off"):
        l.append({"rule": rule, "msg": d.get("msg"), "note": d.get("note"), "by": r.name, "at": int(time.time())})
    return change(r, f, model.waf_off_write(f["files"], l), f"rule {rule} switched {'off' if d.get('off') else 'on'} on all sites", d)


@route("GET", "/waf/summary")
def waf_summary(r, d):
    f = files()["files"]
    s, x = shield.read(f), agent.call("waf_summary")
    return {**{k: v for k, v in x.items() if k != "count"}, "ips": shield.ips_read(f), "own": {k: len(l) for k, l in shield.SIGNATURES.items()}, "robots": {"bots": s["bots"], "traps": len(s["traps"] or []), "feeds": len(s["feeds"])}, "products": {k: [*v[:2], x["count"].get(k, 0)] for k, v in apps.PRODUCTS.items()},
            "list": [{"id": x["id"], "name": x["names"][0], "waf": x["waf"], "pl": x["pl"], "aaa": x["signin"]["on"]} for x in model.sites(f) if x["enabled"] and not x["admin"]], "aaa": len(LOGIN_RULES), "pl": model.waf_global(f)["pl"], "custom": len(re.findall(r"(?m)^\s*Sec(?:Rule|Action)\b", model.waf_custom(f)))}


@route("GET", "/waf/rules")
def waf_rules(r, d):
    return agent.call("rules")


@route("GET", "/waf/events/{id}")
def waf_event(r, d):
    e = agent.call("event", id=r.q["id"])
    try:
        ip = ipaddress.ip_address(e["ip"])
        e["banned"] = next((x["net"] for x in model.block_read(files()["files"]) if ip in ipaddress.ip_network(x["net"]) and not (x["until"] and x["until"] < time.time())), "")
    except ValueError:
        pass
    return e


@route("POST", "/waf/try", "operator")
def waf_try(r, d):
    return agent.call("waf_try", host=d["host"], path=d.get("path"), method=d.get("method"), body=d.get("body"), type=d.get("type"))


# --------------------------------------- passed to the helper without changes

def proxy(method, path, op, role="viewer", sudo=False, keys=(), note=None):
    @route(method, path, role, sudo)
    def fn(r, d):
        src = r.q if method == "GET" else d
        a = {k: src[k] for k in keys if k in src}
        res = agent.call(op, **a, **({"user": r.name} if method == "POST" and op in USERS else {}), **({"client": r.ip} if op == "fw_apply" else {}))
        if note and not d.get("dry") and not d.get("test"):
            said = {**a, **({"item": a["item"].get("name", "")} if isinstance(a.get("item"), dict) else {})}       # a connector carries passwords
            r.audit(note, ", ".join(f"{k}={v}" for k, v in said.items() if k not in ("password", "key", "data", "cert", "v4", "v6", "sha", "sysctl", "add", "src", "files"))[:300])
        return res


USERS = {"mikrotik_ban", "fw_apply", "crl_set", "history_back", "job_start", "machine", "ssh_set"}
proxy("GET", "/advice", "advice", keys=("now",))
proxy("POST", "/feeds/update", "feeds_update", "operator", keys=("only",), note="feeds")
proxy("GET", "/plan/{kind}", "plans", keys=("kind",))
proxy("GET", "/overview", "overview")
TIME = ("hours", "from", "to")
proxy("GET", "/traffic", "traffic", keys=("since",))
proxy("GET", "/traffic/log", "traffic_log", keys=("k", "hours"))
proxy("GET", "/stats", "stats", keys=(*TIME, "site"))
proxy("GET", "/suggest", "suggest", keys=(*TIME, "kind", "field", "part", "q"))
proxy("GET", "/log", "log", keys=(*TIME, "kind", "q", "pages", "sum", "limit"))
proxy("GET", "/log/sum", "log_sum", keys=(*TIME, "kind", "q"))
proxy("GET", "/waf/events", "events", keys=(*TIME, "q", "limit", "offset"))
proxy("GET", "/blocks", "blocks", keys=(*TIME, "q", "limit", "offset"))
proxy("GET", "/checks", "checks", keys=(*TIME, "q", "limit", "offset"))
proxy("GET", "/signins", "signins", keys=(*TIME, "q", "limit", "offset"))


@route("GET", "/login-ways")
def login_ways(r, d):
    """Connectors. Those who may not change them see only names."""
    c = agent.call("login")
    return c if r.user["role"] == "admin" else {**c, **{k: [{x: y[x] for x in ("id", "name", "kind", "groups", "sites") if x in y} for y in c[k]] for k in ("dirs", "otps")}}


proxy("POST", "/login-ways", "login_set", "admin", keys=("kind", "id", "item"), note="login.set")
proxy("POST", "/login-ways/delete", "login_delete", "admin", keys=("kind", "id"), note="login.delete")
proxy("POST", "/login-ways/test", "login_test", "admin", keys=("kind", "id", "item", "user", "password", "groups"))
proxy("POST", "/login-ways/groups", "login_groups", "operator", keys=("id", "part", "item"))
proxy("GET", "/login-people", "login_sessions")
proxy("POST", "/login-people/end", "login_end", "operator", keys=("ids", "site"), note="login.end")
proxy("GET", "/apps", "apps")
proxy("POST", "/apps", "apps", "operator", keys=("look",))
proxy("GET", "/cache", "cache")
proxy("POST", "/cache/clear", "cache_clear", "operator", note="cache cleared")
proxy("GET", "/robots", "robots", keys=(*TIME, "q", "limit", "offset"))
NAMED = {"/log", "/log/sum", "/waf/events", "/robots", "/suggest", "/mikrotik", "/geo", "/access", "/audit", "/balance", "/sites", "/overview", "/users", "/security", "/blocks", "/checks", "/signins", "/login-people"}      # answers with names of their addresses


@route("GET", "/names")
def names_get(r, d):
    """Names of addresses that were not known when the page was opened. null: still being looked up."""
    l = [a for a in map(names.address, r.q.get("ips", "").split(",")[:200]) if a]
    return {"ptr": names.find(dict.fromkeys(l))}


@route("GET", "/cc")
def countries(r, d):
    """Countries of addresses, for flags in lists that do not have them."""
    return agent.call("cc", ips=r.q.get("ips", "").split(",")[:100])


ROUTER = (*(k for k in mikrotik.BASE if k != "skip"), "modules")
proxy("GET", "/mikrotik", "mikrotik", "admin", keys=("q", "limit", "offset"))
proxy("GET", "/mikrotik/suggest", "mikrotik_suggest", "admin", keys=("field", "part", "q"))
proxy("POST", "/mikrotik", "mikrotik_set", "admin", keys=ROUTER, note="mikrotik")
proxy("POST", "/mikrotik/try", "mikrotik_try", "admin", keys=ROUTER)
proxy("POST", "/mikrotik/do", "mikrotik_do", "admin", keys=("what",), note="mikrotik")
proxy("POST", "/mikrotik/ban", "mikrotik_ban", "admin", keys=("net", "hours", "note", "remove"), note="mikrotik")
proxy("GET", "/geo/lookup", "geo_lookup", keys=("ip",))
proxy("POST", "/geo/key", "geo_key", "admin", keys=("account", "key"), note="geoip.key")
proxy("POST", "/probe", "probe", "operator", keys=("url", "source",))
proxy("POST", "/backend/test", "backend_test", "operator", keys=("url", "source", "host", "path", "loc", "mod", "name", "verify", "out", "monitor"))
proxy("POST", "/monitors/test", "monitor_test", "operator", keys=("servers", "source", "monitor"))
proxy("POST", "/monitors/back", "monitor_back", "operator", keys=("group", "addr"), note="server returned to its group")
proxy("POST", "/ports/test", "port_test", "operator", keys=("servers", "source", "proto", "port", "tls", "pp", "name", "out", "watch"))
proxy("GET", "/firewall", "fw", "operator")
proxy("POST", "/firewall", "fw_apply", "admin", keys=("v4", "v6", "sha", "dry"), note="firewall")
proxy("POST", "/firewall/confirm", "fw_confirm", "admin", note="firewall.confirmed")
proxy("POST", "/firewall/cancel", "fw_cancel", "admin", note="firewall.cancelled")
CERTS = ("site", "cert", "q", "state", "sort")
proxy("POST", "/clientcert/list", "client_certs", "operator", keys=(*CERTS, "offset", "limit", "kinds"))


@route("POST", "/clientcert/add", "operator")
def _(r, d):
    res = agent.call("client_cert_add", **{k: d[k] for k in ("site", "files", "fps", "ca") if k in d})
    r.audit("clientcert.add", f"{d.get('site')}, {len(res['added'])}")
    return res


@route("POST", "/clientcert/forget", "operator")
def _(r, d):
    res = agent.call("client_cert_forget", **{k: d[k] for k in (*CERTS, "fps") if k in d})
    r.audit("clientcert.forget", f"{d.get('site')}, {res['n']}")
    return res


proxy("GET", "/certs", "certs", "operator")
proxy("POST", "/certs", "cert_put", "admin", True, ("kind", "cert", "key", "id", "new", "add", "title"), "certificate")
proxy("POST", "/certs/name", "cert_name", "admin", keys=("id", "title"), note="certificate")
proxy("POST", "/certs/crl", "crl_set", "admin", True, ("id", "on", "stale", "src", "files", "test"), "certificate")
proxy("POST", "/certs/crl/find", "crl_find", "admin", keys=("id", "want", "seen"))
proxy("POST", "/certs/crl/look", "crl_look", "admin", keys=("id", "file"))
proxy("POST", "/certs/read", "cert_files", "admin", keys=("files", "have"))
proxy("POST", "/certs/delete", "cert_delete", "admin", True, ("kind", "id"), "certificate")
proxy("GET", "/history", "history", "operator", keys=("limit",))
proxy("GET", "/history/{id}", "history_get", "operator", keys=("id",))
proxy("POST", "/history/back", "history_back", "admin", keys=("id", "mode", "dry"), note="history")
proxy("GET", "/services", "services", "operator")
proxy("POST", "/services", "service", "admin", keys=("name", "action"), note="service")
proxy("GET", "/system", "system", "operator")
proxy("GET", "/zones", "zones", "admin")
proxy("POST", "/system", "machine", "admin", keys=("hostname", "zone", "ntp", "sysctl"), note="system")
proxy("GET", "/selinux", "selinux", "operator", keys=("full",))
proxy("POST", "/selinux", "selinux", "admin", True, ("mode",), "selinux")
proxy("POST", "/selinux/bool", "sebool", "admin", True, ("name", "on"), "selinux")
proxy("POST", "/power", "power", "admin", True, ("action",), "power")
proxy("POST", "/rootpw", "root_password", "admin", True, ("password",), "root.password")
proxy("GET", "/ssh", "ssh", "admin")
proxy("POST", "/ssh", "ssh_set", "admin", True, ("options",), "ssh")
proxy("POST", "/ssh/key", "ssh_key", "admin", True, ("add", "remove"), "ssh.key")
proxy("GET", "/network", "network", "operator")
proxy("POST", "/network", "network_set", "admin", True, ("dev", *(f"ipv{v}.{k}" for v in (4, 6) for k in ("method", "addresses", "gateway", "dns"))), "network")
proxy("POST", "/network/confirm", "network_confirm", "admin", note="network.confirmed")
proxy("POST", "/network/cancel", "network_cancel", "admin", note="network.cancelled")
proxy("GET", "/updates", "updates", "operator", keys=("check",))
proxy("GET", "/jobs", "jobs", "operator")
proxy("POST", "/jobs", "job_start", "admin", keys=("kind",), note="job")
proxy("GET", "/jobs/{id}", "job_log", "operator", keys=("id", "off"))


# ------------------------------------------------------------- whole backups

@route("GET", "/rbackup", "admin")
def rbackup(r, d):
    return remote.view()


@route("GET", "/rbackup/file", "admin")
def rbackup_file(r, d):
    """A file prepared by a finished task. Only the administrator who sees its random name can take it."""
    st = remote.STAGED.get(r.q.get("id", ""))
    if not st or "file" not in st:
        raise ApiError("backup not found", 404)
    r.audit("remote.download", os.path.basename(st["file"]))
    return Download(st["file"])


def rb_settings(d, by, ip):
    with remote.LOCK:
        old = store.get("rbackup", remote.DEFAULT)
        s = remote.clean(d, old)
        store.put("rbackup", s)
        if (s["enabled"], s["time"], s["weekday"]) != (old["enabled"], old["time"], old["weekday"]) or not old["password"]:
            store.put("rbackup_state", {**remote.STATUS, "last": datetime.now().isoformat()})      # the first one comes at the chosen time
    remote.audit(by, ip, "remote.settings", json.dumps({k: v for k, v in s.items() if k not in ("password", "old_password", "hint")}) + (" password changed" if s["password"] != old["password"] else ""))
    return {"ok": True}


def rb_target(d, by, ip):
    t = remote.set_target(d)
    remote.audit(by, ip, "remote.target", f"{t['name']} ({t['kind']})")
    return {"target": targets.public(t)}


def rb_switch(d, by, ip):
    t = remote.find(d["id"])
    remote.change(t["id"], enabled=bool(d["enabled"]))
    remote.audit(by, ip, "remote.target", f"{t['name']} {'on' if d['enabled'] else 'off'}")
    return {"ok": True}


def rb_remove(d, by, ip):
    with remote.LOCK:
        t = remote.find(d["id"])
        remote.save_targets([x for x in remote.load_targets() if x["id"] != t["id"]])
    remote.audit(by, ip, "remote.target.delete", t["name"])
    return {"ok": True}


def rb_stored(d):
    return remote.find(d["id"])


def rb_test(d, by, ip):
    """Tests what is in the form, also before it is saved. Stored secrets are used when they were not typed again."""
    if d.get("id"):
        old = rb_stored(d)
        t = targets.clean(d, old) if "path" in d else old
    else:
        t = targets.clean(d)
    r = targets.test(t)
    if d.get("id"):
        remote.change(t["id"], tested={"at": int(time.time()), "ok": r["ok"], "error": r.get("error", "")})
    return r


def rb_key(d, by, ip):
    """The SSH key of a target: a new one, an own one, forgotten or shown."""
    t, do = rb_stored(d), d["do"]
    if t["kind"] not in ("sftp", "scp"):
        raise ApiError("this kind of target has no SSH key")
    if do == "make":
        k, pub = targets.make_key(f"sslproxyadmin@{remote.HOST}")
        remote.change(t["id"], key=targets.seal(k), pub=pub, key_pass=None, ssh_cert="")
    elif do == "own":
        pw = str(d.get("password") or "")
        k, pub = targets.public_half(str(d["text"]), pw)
        remote.change(t["id"], key=targets.seal(k), pub=pub, key_pass=targets.seal(pw) if pw else None, ssh_cert="")
    elif do == "forget":
        remote.change(t["id"], key=None, pub=None, key_pass=None, ssh_cert="")
    else:
        raise ApiError("unknown action")
    remote.audit(by, ip, "remote.key." + do, t["name"])
    return {"target": targets.public(rb_stored(d))}


def rb_key_text(d, by, ip):
    t = rb_stored(d)
    if not t.get("key"):
        raise ApiError("there is no key")
    remote.audit(by, ip, "remote.key.download", t["name"])
    return {"text": targets.secret(t, "key")}


def rb_hostkey(d, by, ip):
    """Host key of the server: shown, trusted (only the one the server shows right now) or forgotten."""
    t, do = rb_stored(d), d["do"]
    if do == "forget":
        remote.change(t["id"], hostkey=None)
    else:
        now = targets.keyscan(t)
        if do == "show":
            return {"fingerprints": targets.fingerprints(now), "known": t.get("hostkey") == now}
        if sorted(targets.fingerprints(now)) != sorted(d.get("fingerprints") or []):
            raise ApiError("the server shows a different host key than a moment ago, compare it again")
        remote.change(t["id"], hostkey=now)
    remote.audit(by, ip, "remote.hostkey." + do, t["name"])
    return {"target": targets.public(rb_stored(d))}


def rb_cert(d, by, ip):
    """Client certificate for FTPS."""
    t, do = rb_stored(d), d["do"]
    if t["kind"] != "ftps":
        raise ApiError("this kind of target has no certificate")
    if do == "forget":
        remote.change(t["id"], client_cert=None, client_key=None)
    else:
        k, c = targets.make_cert(f"sslproxyadmin@{remote.HOST}") if do == "make" else targets.own_cert(base64.b64decode(d["data"]), str(d.get("password") or ""))
        remote.change(t["id"], client_cert=c, client_key=targets.seal(k))
    remote.audit(by, ip, "remote.cert." + do, t["name"])
    return {"target": targets.public(rb_stored(d))}


def rb_forget(d, by, ip):
    """Removes entries from the list of runs or of tried backups. The backups stay where they are."""
    key = {"runs": "rbackup_runs", "verified": "rbackup_verified"}[d["list"]]
    with remote.LOCK:
        l = store.get(key, {"l": []})["l"]
        store.put(key, {"l": [x for x in l if "at" in d and x["at"] != d["at"]]})
    if "at" not in d:
        remote.audit(by, ip, "remote.list.clear", d["list"])
    return {"ok": True}


def rb_erase(d, by, ip):
    t = rb_stored(d)
    remote.erase(t, str(d["name"]))
    remote.audit(by, ip, "remote.backup.delete", f"{d['name']} ({t['name']})")
    return {"ok": True}


def export_package(d, by, ip, step):
    logs = None if d.get("logs") in (None, "") else max(0, min(3650, int(d["logs"])))
    r = transfer.export(step, str(d.get("password") or ""), logs, bool(d.get("safe")))
    remote.audit(by, ip, "transfer.export", r["name"] + (", without secrets" if d.get("safe") else ""))
    return r


RB = {
    "erase": rb_erase,
    "settings": rb_settings, "target": rb_target, "switch": rb_switch, "remove": rb_remove, "test": rb_test, "key": rb_key, "keytext": rb_key_text, "hostkey": rb_hostkey, "cert": rb_cert, "forget": rb_forget,
    "job": lambda d, by, ip: remote.job(),
    "guide": lambda d, by, ip: remote.guide(),
    "list": lambda d, by, ip: {"items": remote.listing(rb_stored(d))},
    "upload": lambda d, by, ip: remote.upload(d),
    "run": lambda d, by, ip: remote.start("backup", lambda step: remote.verify_sent(remote.run(step, by, ip), by, ip)),
    "verify": lambda d, by, ip: remote.start("verify", lambda step: remote.verify(step, str(d.get("id") or ""), str(d.get("name") or ""), by, ip)),
    "download": lambda d, by, ip: remote.start("fetch" if d.get("id") else "download", lambda step: remote.offer(step, str(d.get("id") or ""), str(d.get("name") or ""))),
    "inspect": lambda d, by, ip: remote.start("inspect", lambda step: remote.inspect(step, str(d.get("id") or ""), str(d.get("name") or ""), str(d.get("upload") or ""), str(d.get("password") or ""))),
    "export": lambda d, by, ip: remote.start("export", lambda step: export_package(d, by, ip, step)),
    "contents": lambda d, by, ip: transfer.contents(str(d["staged"])),
    "preview": lambda d, by, ip: transfer.preview(str(d["staged"]), list(d["items"]), bool(d.get("exact")), ip),
    "import": lambda d, by, ip: remote.start("import", lambda step: transfer.bring(step, str(d["staged"]), list(d["items"]), bool(d.get("exact")), by, ip)),
    "restore": lambda d, by, ip: remote.start("restore", lambda step: remote.restore(step, str(d["staged"]), list(d["parts"]), by, ip)),
}

# what lets data out of the server or replaces it asks for the password again
RB_SUDO = {"target", "download", "keytext", "restore", "export", "import"}


@route("POST", "/rbackup/{act}", "admin")
def rbackup_do(r, d):
    act = r.q["act"]
    f = RB.get(act)
    if not f:
        raise ApiError("unknown action", 404)
    if (act in RB_SUDO or act == "settings" and d.get("password")) and time.time() - r.user["sudo"] > SUDO:
        raise ApiError("enter your password again", 403, code="sudo")
    return f(d, r.name, r.ip)


# ------------------------------------------------- updates of this application

def new_version():
    """The newest version found by the last check, empty once it is installed."""
    v = setting("update.new")
    return v if v and release.number(v) > release.number(__version__) else ""


def update_url():
    return setting("update.url") or release.DEFAULT_URL


@route("GET", "/app/update", "admin")
def app_update(r, d):
    o = {"version": __version__, "url": update_url(), "default": release.DEFAULT_URL, "auto": setting("update.auto") != "0", "checked": int(setting("update.at") or 0), "status": agent.call("update_status"), "versions": []}
    if r.q.get("check"):
        o["versions"] = look_for_releases()
        o["checked"] = int(time.time())
    return o


@route("POST", "/app/update", "admin")
def app_update_set(r, d):
    if "url" in d:
        setting("update.url", release.clean_url(d["url"]))
    if "auto" in d:
        setting("update.auto", "1" if d["auto"] else "0")
    r.audit("update.settings")
    return {"ok": True}


@route("POST", "/app/look", "admin")
def app_look(r, d):
    """The look of the moving picture of requests, the same for everybody."""
    if d.get("flow") not in FLOWS:
        raise ApiError("unknown look")
    setting("look.flow", d["flow"])
    r.audit("look", d["flow"])
    return {"ok": True, "flow": flow_look()}


@route("POST", "/app/clock", "admin")
def app_clock(r, d):
    zone = str(d["zone"])
    if not re.fullmatch(r"[A-Za-z0-9_+-]{1,32}(/[A-Za-z0-9_+-]{1,32}){0,2}", zone) or not os.path.isfile("/usr/share/zoneinfo/" + zone):
        raise ApiError("unknown time zone")
    setting("clock.zone", zone)
    setting("clock.h12", "1" if d.get("h12") else "0")
    r.audit("clock", f"{zone}, {12 if d.get('h12') else 24} h")
    return {"ok": True, "clock": clock()}


@route("POST", "/app/update/install", "admin")                # without the password: only a signed package can be installed
def app_update_install(r, d):
    install_release(str(d["version"]))
    r.audit("update.installed", d["version"])
    return {"ok": True}


def install_release(version: str) -> None:
    """The helper checks the signature and installs."""
    if remote.JOB["running"]:                                    # the installation restarts the service in the middle of it
        raise ApiError("a backup is running, install the update when it finishes")
    data, sig = release.download(update_url(), version)
    agent.call("update", version=version, data=base64.b64encode(data).decode(), signature=base64.b64encode(sig).decode())


def install_plan() -> dict:
    return {**plan.DEFAULTS["install"], **store.get("install.plan", {})}


def install_last() -> int:
    """A schedule that was just switched on waits for its time."""
    return max(int(setting("install.at") or 0), install_plan().get("since", 0))


def install_state() -> dict:
    p, last, st = install_plan(), install_last(), agent.call("update_status")
    return {"kind": "install", "options": plan.KINDS["install"], "used": True, "own": "", "plan": p, "back": plan.back("install", p), "last": max(int(setting("install.at") or 0), st.get("at", 0)), "next": plan.following(p, last), "new": new_version(),
            "error": f"version {st.get('version')} could not be installed" if st.get("state") == "failed" and release.number(st["version"]) > release.number(__version__) else ""}


def install_newest() -> None:
    """The scheduled installation. A version that failed once is left for the administrator."""
    st = agent.call("update_status")
    if remote.JOB["running"] or st.get("state") == "running" or any(j["state"] == "running" for j in agent.call("jobs")["jobs"]):
        return                                                   # tried again in a minute
    setting("install.at", str(int(time.time())))
    v = look_for_releases()
    if v and not (st.get("state") == "failed" and st.get("version") == v[0]["version"]):
        install_release(v[0]["version"])
        remote.audit("", "", "update.installed", v[0]["version"])


def app_plan() -> dict:
    p = {**plan.DEFAULTS["app"], **store.get("update.plan", {})}
    return {**p, "every": "off"} if setting("update.auto") == "0" else p


def app_state() -> dict:
    p, last, err = app_plan(), int(setting("update.at") or 0), setting("update.error") or ""
    return {"kind": "app", "options": plan.KINDS["app"], "used": True, "own": "", "plan": p, "back": plan.back("app", store.get("update.plan", {})), "last": last, "next": plan.following(p, last, bool(err)), "error": err, "new": new_version()}


def look_for_releases() -> list:
    """Only looks; a new version is installed by the administrator."""
    setting("update.at", str(int(time.time())))
    try:
        v = release.available(update_url())
    except (release.ReleaseError, OSError, ValueError) as e:
        setting("update.error", str(e)[:300])
        raise
    setting("update.error", "")
    setting("update.new", v[0]["version"] if v else "")
    return v


def watch_releases():
    while True:
        time.sleep(60)
        with contextlib.suppress(Exception):
            s = app_state()
            if plan.due(s["plan"], s["last"], bool(s["error"])):
                look_for_releases()
        with contextlib.suppress(Exception):
            if plan.due(install_plan(), install_last()):
                install_newest()


@route("GET", "/plans", "admin")
def plans(r, d):
    o = agent.call("plans")
    o["plans"].update(app=app_state(), install=install_state())
    return o


@route("POST", "/plans", "admin")
def plans_set(r, d):
    k = str(d["kind"])
    p = plan.clean(k, d)
    if k == "app":
        now = app_plan()["every"]
        was = now if now != "off" else app_state()["back"]
        setting("update.auto", "0" if p["every"] == "off" else "1")
        store.put("update.plan", {**p, "every": was, "was": was} if p["every"] == "off" else p)
    elif k == "install":
        now = install_plan()["every"]
        store.put("install.plan", {**plan.clean(k, {**p, "was": now if now != "off" else install_state()["back"]}), "since": int(time.time())})
    else:
        agent.call("plan_set", kind=k, **p, **{x: str(d[x]) for x in ("type", "reboot") if x in d})
    r.audit("plan", f"{k}: {p['every']} {p['time']}")
    return app_state() if k == "app" else {"ok": True}


@route("POST", "/plans/run", "admin")
def plans_run(r, d):
    k = str(d["kind"])
    r.audit("plan.run", k)
    if k == "app":
        look_for_releases()
        return app_state()
    return agent.call("plan_run", kind=k)


# ------------------------------------------------------------------- server

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cross-Origin-Opener-Policy": "same-origin", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
mimetypes.add_type("font/woff2", ".woff2")
mimetypes.add_type("text/javascript", ".js")
MAX_BODY = 70 << 20


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "SSLProxyAdmin", ""
    timeout = 120

    def log_message(self, *a):
        pass

    def out(self, status, body: bytes, ctype, extra=()):
        self.send_response(status)
        for k, v in {**HEADERS, "Content-Type": ctype, "Content-Length": str(len(body)), **dict(extra)}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def js(self, o, status=200, cookie=None):
        self.out(status, json.dumps(o, ensure_ascii=False, separators=(",", ":")).encode(), "application/json", {"Cache-Control": "no-store", **({"Set-Cookie": cookie} if cookie else {})})

    def handle_any(self):
        u = urlsplit(self.path)
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return self.js({"error": "the request is too large"}, 413)
        body = self.rfile.read(n) if n else b""
        if not u.path.startswith("/api/"):
            return self.static(u.path)
        r = None
        try:
            hit = next(((fn, role, sudo, m) for method, rx, fn, role, sudo in ROUTES for m in [rx.fullmatch(u.path)] if m and method == self.command), None)
            if not hit:
                raise ApiError("not found", 404)
            fn, role, sudo, m = hit
            r = Req(self, {**dict(parse_qsl(u.query)), **{k: unquote(v) for k, v in m.groupdict().items()}})
            d = {}
            if self.command == "POST":
                # a page of another site can send neither this header nor the cookie
                if self.headers.get("X-SPA") != "1":
                    raise ApiError("missing request header", 403)
                try:
                    d = json.loads(body or b"{}")
                except ValueError:
                    d = None
                if not isinstance(d, dict):
                    raise ApiError("invalid JSON")
            if role is not None:
                r.user = session(r)
                if not r.user:
                    raise ApiError("sign in first", 401, code="login")
                if ROLES[r.user["role"]] < ROLES[role]:
                    raise ApiError("your account does not allow this", 403)
                if sudo and not d.get("dry") and time.time() - r.user["sudo"] > SUDO:
                    raise ApiError("enter your password again", 403, code="sudo")
            res = fn(r, d)
            if isinstance(res, Download):
                return self.file(res.path)
            if self.command == "GET" and r.user and u.path.removeprefix("/api") in NAMED:
                res = {**res, "ptr": names.among(res)}
            self.js(res, 200, r.cookie)
        except ApiError as e:
            self.js({"error": str(e), **e.extra}, e.status)
        except (model.ModelError, ngx.NgxError, release.ReleaseError, remote.RemoteError, targets.TargetError, plan.PlanError) as e:
            self.js({"error": str(e)}, 422)
        except agent.AgentError as e:
            s = str(e)
            self.js({"error": s[10:] if s.startswith("conflict: ") else s}, 409 if s.startswith("conflict: ") else 422)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            traceback.print_exc()
            self.js({"error": f"incomplete request ({e})"}, 400)
        except Exception as e:                                  # noqa: BLE001
            traceback.print_exc()
            self.js({"error": f"internal error: {type(e).__name__}"}, 500)

    def file(self, path):
        with open(path, "rb") as f:
            self.send_response(200)
            for k, v in {**HEADERS, "Content-Type": "application/octet-stream", "Content-Length": str(os.path.getsize(path)), "Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="{os.path.basename(path)}"'}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                shutil.copyfileobj(f, self.wfile, 1 << 20)

    def static(self, path):
        if self.command not in ("GET", "HEAD"):
            return self.js({"error": "not found"}, 404)
        name = path[8:] if path.startswith("/static/") else "icon.svg" if path == "/favicon.ico" else "index.html"
        p = os.path.realpath(os.path.join(STATIC, name))
        if not p.startswith(STATIC + os.sep) or not os.path.isfile(p):
            return self.js({"error": "not found"}, 404)
        tag = f'"{__version__}-{int(os.path.getmtime(p))}"'
        if self.headers.get("If-None-Match") == tag:
            return self.out(304, b"", "text/plain", {"ETag": tag})
        with open(p, "rb") as f:
            b = f.read()
        t = mimetypes.guess_type(p)[0] or "application/octet-stream"
        self.out(200, b, t + ("; charset=utf-8" if t.startswith("text/") else ""), {"ETag": tag, "Cache-Control": "public, max-age=31536000, immutable" if p.endswith(".woff2") or "/flags/" in p else "no-cache"})

    do_GET = do_HEAD = do_POST = handle_any


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def main():
    init()
    names.start()
    threading.Thread(target=watch_releases, daemon=True).start()
    threading.Thread(target=remote.scheduler, daemon=True).start()
    Server(("127.0.0.1", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
