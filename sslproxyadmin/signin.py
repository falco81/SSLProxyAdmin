"""Signs visitors in before a website: a page that asks for a code and a password, and an answer to nginx whether a request comes from somebody who is signed in.

A separate service without any rights. Codes are never made or checked here, a RADIUS server does it; passwords are checked by the directory and never stored.
Of a cookie only its fingerprint is stored. Whatever is not clear means no."""
from __future__ import annotations

import collections
import contextlib
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from . import login, people, radius, revoked
from .clientcert import ROUND
from .ldap import LdapError, Unreachable

CONF = os.environ.get("SPA_LOGIN", "/etc/sslproxyadmin/login.json")
DB = os.environ.get("STATE_DIRECTORY", "/var/lib/sslproxyadmin-login") + "/login.db"
SNIP = os.environ.get("SPA_LOGIN_SITES", login.SNIP)
COOKIE, FLOW = "__Host-spa_login", "__Host-spa_flow"
FLOW_TIME, KEEP_DAYS, PAUSE = 600, 180, .9
WELL_KNOWN = "/.well-known/acme-challenge/"

LANG, LANGS = "__Host-spa_lang", {"en": "English", "cs": "Čeština"}      # what a visitor can choose on the page

T = {
    "en": {"title": "Sign in", "site": "This website is only for people with an account.", "user": "User name", "password": "Password", "code": "One-time code", "go": "Sign in", "next": "Continue", "again": "Start again", "passed": "The code is right", "account": "Account for the password", "s_code": "Code", "s_password": "Password",
           "bad_password": "The name or the password is wrong.", "bad_code": "The name or the code is wrong.", "groups": "Your account may not open this website.", "disabled": "This account may not be used. Ask your administrator.", "pw_expired": "Your password has expired. Change it and sign in again.",
           "away": "Signing in is not possible right now. Try again in a while.", "many": "Too many wrong attempts. Try again in {n} minutes.", "late": "It took too long. Start again.", "setup": "Signing in to this website is not set up correctly.", "code_hint": "The code from the application in your phone.",
           "as": "Signed in as", "out": "Sign out", "back": "Open the website", "gone": "You are signed out.", "in": "You are signed in", "cert": "This website needs a certificate of your account. Choose it when the browser asks, or install it first.", "cert_other": "The certificate belongs to somebody else than the name you entered.",
           "cert_none": "Your certificate does not belong to an account here. Sign in with a name.", "need": "Sign in first."},
    "cs": {"title": "Přihlášení", "site": "Tento web je jen pro lidi s účtem.", "user": "Uživatelské jméno", "password": "Heslo", "code": "Jednorázový kód", "go": "Přihlásit se", "next": "Pokračovat", "again": "Začít znovu", "passed": "Kód je správný", "account": "Účet pro heslo", "s_code": "Kód", "s_password": "Heslo",
           "bad_password": "Jméno nebo heslo není správné.", "bad_code": "Jméno nebo kód není správný.", "groups": "Váš účet nesmí tento web otevřít.", "disabled": "Tento účet nejde použít. Obraťte se na správce.", "pw_expired": "Heslo vypršelo. Změňte ho a přihlaste se znovu.",
           "away": "Přihlášení teď není možné. Zkuste to za chvíli.", "many": "Příliš mnoho chybných pokusů. Zkuste to znovu za {n} min.", "late": "Trvalo to příliš dlouho. Začněte znovu.", "setup": "Přihlášení k tomuto webu není správně nastavené.", "code_hint": "Kód z aplikace v telefonu.",
           "as": "Přihlášený účet", "out": "Odhlásit se", "back": "Otevřít web", "gone": "Jste odhlášeni.", "in": "Jste přihlášeni", "cert": "Tento web potřebuje certifikát vašeho účtu. Vyberte ho, až se prohlížeč zeptá, nebo ho nejdřív nainstalujte.", "cert_other": "Certifikát patří někomu jinému než zadané jméno.",
           "cert_none": "Váš certifikát tu nepatří k žádnému účtu. Přihlaste se jménem.", "need": "Nejdřív se přihlaste."},
    "sk": {"title": "Prihlásenie", "site": "Tento web je len pre ľudí s účtom.", "user": "Používateľské meno", "password": "Heslo", "code": "Jednorazový kód", "go": "Prihlásiť sa", "next": "Pokračovať", "again": "Začať znova", "passed": "Kód je správny", "account": "Účet pre heslo", "s_code": "Kód", "s_password": "Heslo",
           "bad_password": "Meno alebo heslo nie je správne.", "bad_code": "Meno alebo kód nie je správny.", "groups": "Váš účet nesmie tento web otvoriť.", "disabled": "Tento účet sa nedá použiť. Obráťte sa na správcu.", "pw_expired": "Heslo vypršalo. Zmeňte ho a prihláste sa znova.",
           "away": "Prihlásenie teraz nie je možné. Skúste to o chvíľu.", "many": "Príliš veľa chybných pokusov. Skúste to znova o {n} min.", "late": "Trvalo to príliš dlho. Začnite znova.", "setup": "Prihlásenie k tomuto webu nie je správne nastavené.", "code_hint": "Kód z aplikácie v telefóne.",
           "as": "Prihlásený účet", "out": "Odhlásiť sa", "back": "Otvoriť web", "gone": "Ste odhlásení.", "in": "Ste prihlásení", "cert": "Tento web potrebuje certifikát vášho účtu. Vyberte ho, keď sa prehliadač opýta, alebo ho najprv nainštalujte.", "cert_other": "Certifikát patrí niekomu inému než zadané meno.",
           "cert_none": "Váš certifikát tu nepatrí k žiadnemu účtu. Prihláste sa menom.", "need": "Najprv sa prihláste."}}
STYLE = """:root{color-scheme:light dark;--g:#dcebe8;--c:#f7fbfa;--i:#0c2b2e;--d:#4a6c6d;--l:#b9d3cf;--p:#0d8f72;--pi:#fff;--b:#b3371d;--bb:#fbe3dc}
@media(prefers-color-scheme:dark){:root{--g:#0a1d20;--c:#12303480;--c:#123034;--i:#ecf7f3;--d:#abcac5;--l:#2c5257;--p:#5fe3c0;--pi:#06231f;--b:#ff9b83;--bb:#45241f}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.2rem;background:var(--g);color:var(--i);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;position:relative;overflow-x:hidden}
.bg{position:fixed;inset:0;width:100%;height:100%;z-index:0;pointer-events:none}.bg path{fill:none;stroke:var(--p);stroke-width:1.6;opacity:.3;stroke-dasharray:3 11;stroke-linecap:round;animation:r 2.6s linear infinite}@keyframes r{to{stroke-dashoffset:-56}}
main{position:relative;z-index:1;width:min(100%,25rem);background:var(--c);border-radius:22px;padding:2rem 1.9rem 1.8rem}
h1{font-size:1.65rem;line-height:1.2;margin:0;letter-spacing:-.02em}.host{color:var(--d);margin:.3rem 0 1.5rem;overflow-wrap:anywhere}.host b{color:var(--i);font-weight:600}
ol{display:flex;gap:.6rem;list-style:none;margin:0 0 1.4rem;padding:0;font-size:.9rem;color:var(--d)}ol li{flex:1;border-top:4px solid var(--l);padding-top:.4rem}ol .on{border-color:var(--p);color:var(--i);font-weight:600}ol .ok{border-color:var(--p)}
label{display:block;font-weight:600;font-size:.94rem;margin:0 0 1.1rem}input{display:block;width:100%;margin-top:.35rem;font:inherit;font-size:1.06rem;color:var(--i);background:var(--g);border:1.5px solid var(--l);border-radius:12px;padding:.72rem .85rem}input.code{letter-spacing:.28em;font-variant-numeric:tabular-nums;font-size:1.3rem}
[hidden]{display:none!important}input:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid var(--p);outline-offset:2px}small{display:block;font-weight:400;color:var(--d);margin-top:.35rem}
button,.btn{display:block;width:100%;text-align:center;text-decoration:none;font:inherit;font-weight:650;font-size:1.05rem;border:0;border-radius:12px;padding:.8rem;background:var(--p);color:var(--pi);cursor:pointer}button:active{transform:translateY(1px)}
.q{background:none;color:var(--d);font-weight:500;font-size:.95rem;padding:.7rem;margin-top:.5rem;text-decoration:underline;text-underline-offset:3px}.e{background:var(--bb);color:var(--b);border-radius:12px;padding:.7rem .9rem;margin:0 0 1.2rem;font-weight:550}.n{color:var(--d);margin:1.2rem 0 0;font-size:.92rem}
.lg{display:flex;justify-content:flex-end;gap:.15rem;margin:-.9rem -.6rem .5rem;font-size:.88rem}.lg a{color:var(--d);text-decoration:none;padding:.35rem .6rem;border-radius:8px}.lg a:hover{color:var(--i);text-decoration:underline}.lg [aria-current]{color:var(--i);font-weight:650;background:var(--g)}
.who{display:flex;align-items:center;gap:.7rem;background:var(--g);border-radius:12px;padding:.65rem .8rem;margin:0 0 1.1rem;overflow-wrap:anywhere}.who i{flex:none;width:2.1rem;height:2.1rem;border-radius:50%;background:var(--p);color:var(--pi);display:grid;place-items:center;font-style:normal;font-weight:700}.who small{margin:0}.who b{display:block;font-weight:650;line-height:1.3}
@media(prefers-reduced-motion:reduce){.bg path{animation:none}}"""
WAYS = '<svg class="bg" viewBox="0 0 1200 800" preserveAspectRatio="xMidYMid slice" aria-hidden="true">' + "".join(f'<path d="M-20 {y} C 300 {y}, 380 400, 600 400 S 900 {800 - y}, 1220 {800 - y}"/>' for y in (60, 150, 250, 340, 460, 560, 660, 750)) + "</svg>"
CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

conf: dict = {}
lock = threading.RLock()
sites: dict = {}
memory: dict = {}                                                # fingerprint of a cookie: session
busy: collections.Counter = collections.Counter()
checking: set = set()


class No(Exception):
    """Signing in does not go on. say: a text for the visitor, why: a word for the log."""
    def __init__(self, say: str, why: str = "", code: int = 401, **args):
        super().__init__(say)
        self.say, self.why, self.code, self.args_ = say, why or say, code, args


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def key(name: str) -> str:
    return hmac.new(conf["key"].encode(), name.encode(), "sha256").hexdigest()


def load() -> None:
    with open(CONF, encoding="utf-8") as f:
        c = json.load(f)
    c["guard"] = {**login.GUARD, **(c.get("guard") or {})}
    c["dirs"], c["otps"] = {x["id"]: {**login.DIR, **x} for x in c.get("dirs") or []}, {x["id"]: {**login.OTP, **x} for x in c.get("otps") or []}
    if not re.fullmatch(r"[0-9a-f]{64}", str(c.get("key"))):
        raise ValueError("no key")
    conf.clear()
    conf.update(c)


def policy(site: str) -> dict | None:
    """Settings of a site from its snippet; they apply as soon as the file changes."""
    if not re.fullmatch(r"[\w.-]{1,60}", site):
        return None
    p = f"{SNIP}/login-{site}.conf"
    try:
        at = os.stat(p).st_mtime_ns
        have = sites.get(site)
        if not have or have[0] != at:
            with open(p, encoding="utf-8") as f:
                o = login.settings(f.read())
            have = sites[site] = (at, o, [ipaddress.ip_network(x) for x in o["nets"]] if o else [], h(login.needs_again(o)) if o else "")
    except OSError:
        return None
    o = have[1]
    return {**o, "_nets": have[2], "_sig": have[3]} if o and o["on"] else None


# ---------------------------------------------------------------- database

local = threading.local()


def db() -> sqlite3.Connection:
    c = getattr(local, "c", None)
    if c is None:
        c = local.c = sqlite3.connect(DB, timeout=10, isolation_level=None)
        c.row_factory = sqlite3.Row
    return c


def setup() -> None:
    old = os.umask(0o077)
    c = db()
    c.executescript("""PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS session(h TEXT PRIMARY KEY, id TEXT UNIQUE, site TEXT, sig TEXT, user TEXT, name TEXT, mail TEXT, grp TEXT, dir TEXT, dn TEXT, ip TEXT, ua TEXT, fp TEXT, how TEXT, made INT, seen INT, checked INT);
CREATE TABLE IF NOT EXISTS flow(h TEXT PRIMARY KEY, site TEXT, until INT, d TEXT);
CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY, t INT, site TEXT, act TEXT, why TEXT, user TEXT, ip TEXT, place TEXT, who TEXT, how TEXT, dir TEXT, otp TEXT, ua TEXT, more TEXT, lasted INT);
CREATE TABLE IF NOT EXISTS crl(issuer TEXT PRIMARY KEY, urls TEXT, t INT);
CREATE INDEX IF NOT EXISTS log_t ON log(t); CREATE INDEX IF NOT EXISTS log_who ON log(who, t); CREATE INDEX IF NOT EXISTS log_place ON log(place, t);""")
    os.umask(old)
    for r in c.execute("SELECT * FROM session"):
        memory[r["h"]] = dict(r)


def tidy() -> None:
    """Once a minute: what is over goes away, the time of the last visit is stored, accounts are looked at again."""
    while True:
        time.sleep(60)
        with contextlib.suppress(Exception):
            now, c = int(time.time()), db()
            for k, s in list(memory.items()):
                p = policy(s["site"])
                if p is None and not os.path.exists(f"{SNIP}/login-{s['site']}.conf") or p and over(s, p, now):
                    if forget(k):
                        ended(s, "end", "gone" if p is None else "changed" if s["sig"] != p["_sig"] else "time", p)
                else:
                    c.execute("UPDATE session SET seen=? WHERE h=?", (s["seen"], k))
            c.execute("DELETE FROM flow WHERE until<?", (now,))
            c.execute("DELETE FROM log WHERE t<?", (now - KEEP_DAYS * 86400,))


def forget(k: str) -> dict | None:
    s = memory.pop(k, None)
    db().execute("DELETE FROM session WHERE h=?", (k,))
    return s


def place(ip: str) -> str:
    """The address whose attempts are counted together: a whole home network in IPv6."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    a = getattr(a, "ipv4_mapped", None) or a
    return str(a) if a.version == 4 else str(ipaddress.ip_network(f"{a}/64", strict=False))


def note(act: str, v: dict, why: str = "", who: str = "", user: str = "", p: dict | None = None, more: str = "", lasted: int | None = None) -> None:
    db().execute("INSERT INTO log(t,site,act,why,user,ip,place,who,how,dir,otp,ua,more,lasted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (int(time.time()), v["site"], act, why, user[:256], v["ip"], place(v["ip"]), who, v.get("how", ""), (p or {}).get("dir", ""), (p or {}).get("otp", ""), v.get("ua", "")[:300], more[:300], lasted))


def ended(s: dict, act: str, why: str = "", p: dict | None = None) -> None:
    """The end of a session with its length."""
    note(act, s, why, user=s["user"], p=p or {"dir": s["dir"]}, lasted=max(0, (s["seen"] if why == "time" else int(time.time())) - s["made"]))


@contextlib.contextmanager
def attempt(v: dict, who: str):
    """Counts wrong attempts of a person and of an address, also those that are running right now."""
    g, now, pl = conf["guard"], int(time.time()), place(v["ip"])
    since = now - g["minutes"] * 60
    # signing in as oneself ends the counting of one's own name, but not of the address: otherwise one account would be enough to try all others
    q = lambda col, x: db().execute(f"SELECT COUNT(*), MIN(t) FROM log WHERE {col}=? AND act='fail' AND t>? AND (?='place' OR t>=COALESCE((SELECT MAX(t) FROM log WHERE {col}=? AND act='in'),0))", (x, since, col, x)).fetchone()
    with lock:
        for col, x, most in (("who", who, g["tries"]), ("place", pl, g["ip_tries"])):
            n, first = q(col, x) if x else (0, None)
            if x and n + busy[x] >= most:
                raise No("many", "many", 429, n=max(1, ((first or now) + g["minutes"] * 60 - now + 59) // 60))
        for x in (who, pl):
            busy[x] += 1
    try:
        yield
    finally:
        with lock:
            for x in (who, pl):
                busy[x] -= 1
                if busy[x] <= 0:
                    del busy[x]


# ----------------------------------------------------------- signed in or not

def over(s: dict, p: dict, now: int) -> bool:
    return s["sig"] != p["_sig"] or now - s["seen"] > p["idle"] * 60 or now - s["made"] > p["max"] * 3600


def current(v: dict, p: dict) -> dict | None:
    """The session of a request."""
    for c in v["cookies"].get(COOKIE, []):
        k = h(c)
        s = memory.get(k)
        if not s or s["site"] != v["site"]:
            continue
        now = int(time.time())
        if over(s, p, now):
            if forget(k):
                ended(s, "end", "changed" if s["sig"] != p["_sig"] else "time", p)
            continue
        if p["bind"] and s["ip"] != v["ip"] or s["fp"] and not (v["cert_ok"] and v["fp"] == s["fp"]):
            continue
        s["seen"] = now
        if s["dn"] and now - s["checked"] > conf["guard"]["recheck"] * 60 and k not in checking:
            checking.add(k)
            threading.Thread(target=recheck, args=(k, dict(s), p), daemon=True).start()
        return s
    return None


def recheck(k: str, s: dict, p: dict) -> None:
    """The account can be switched off or leave its group while somebody is signed in."""
    try:
        d = conf["dirs"].get(s["dir"])
        why = "gone"
        if d:
            with people.connect(d) as c:
                e = people.again(c, d, s["dn"])
                why = "gone" if not e else people.state(e, d) or ("" if people.allowed(c, d, e, p["groups"]) else "groups")
        if why:
            if forget(k):
                ended(s, "end", why, p)
        elif k in memory:
            memory[k]["checked"] = int(time.time())
            db().execute("UPDATE session SET checked=? WHERE h=?", (int(time.time()), k))
    except LdapError:                                            # the directory is silent: people who are in stay in, it is tried again in a minute
        if k in memory:
            memory[k]["checked"] = int(time.time()) - conf["guard"]["recheck"] * 60 + 60
    finally:
        checking.discard(k)


def free(v: dict, p: dict) -> bool:
    """Networks and paths that do not need to sign in."""
    try:
        a = ipaddress.ip_address(v["ip"])
        a = getattr(a, "ipv4_mapped", None) or a
        if any(a in n for n in p["_nets"] if n.version == a.version):
            return True
    except ValueError:
        return False
    u = v["uri"]
    if re.search(ROUND, u, re.I) or not u.startswith("/"):
        return False
    path = unquote(u.split("?", 1)[0])
    return path.startswith(WELL_KNOWN) or any(path == x or path.startswith(x if x.endswith("/") else x + "/") for x in p["free"])


# ---------------------------------------------------------------- signing in

def flow(v: dict, p: dict) -> dict:
    for c in v["cookies"].get(FLOW, [])[:1]:
        r = db().execute("SELECT d FROM flow WHERE h=? AND site=? AND until>?", (h(c), v["site"], int(time.time()))).fetchone()
        if r:
            d = json.loads(r["d"])
            if d["sig"] == p["_sig"]:
                return d
    return {}


def keep(v: dict, p: dict, d: dict | None) -> None:
    k = h(v["flow"])
    if d is None:
        db().execute("DELETE FROM flow WHERE h=?", (k,))
    else:
        db().execute("INSERT OR REPLACE INTO flow VALUES(?,?,?,?)", (k, v["site"], int(time.time()) + FLOW_TIME, json.dumps({**d, "sig": p["_sig"]})))


def who_of(p: dict, dn: str) -> str:
    return f"{p['dir']}:{dn.lower()}"


points: dict = {}                                                # addresses of lists that certificates of visitors mention


def owner(v: dict, p: dict) -> dict | None:
    """The account that the certificate of a visitor belongs to."""
    if not p["cert"] or not v["cert_ok"] or not v["cert"]:
        return None
    with contextlib.suppress(revoked.CrlError, sqlite3.Error):   # nginx has verified it, so it knows where its authority keeps the list of revoked ones
        i, urls = revoked.said(v["cert"])
        if urls and points.get(i) != urls:
            points[i] = urls
            db().execute("INSERT OR REPLACE INTO crl VALUES(?,?,?)", (i, json.dumps(urls), int(time.time())))
    x = people.cert(v["cert"])
    d = conf["dirs"][p["dir"]]
    with people.connect(d) as c:
        e = people.of_cert(c, d, x, p["map"]) if x else None
        if not e:
            return None
        o = people.person(e, d)
        if d["kind"] == "ad" and (x["sids"] and x["sids"] != [o["sid"]] or p["strong"] and not x["sids"]):
            return None                                          # the certificate was made for another account
        o["bad"] = people.state(e, d) or ("" if people.allowed(c, d, e, p["groups"]) else "groups")
        return o


def finish(v: dict, p: dict, o: dict, how: str, fp: str = "") -> str:
    """Makes a session and returns the cookie."""
    if p["cert"] == "same":
        me = v["owner"]
        if not me:
            raise No("cert", "cert", 403)
        if me["dn"].lower() != (v["by"] if v.get("by") else o)["dn"].lower():     # with another account for the password it belongs to the one of the code
            raise No("cert_other", "cert_other", 403)
        fp = v["fp"]
    now, c = int(time.time()), secrets.token_urlsafe(32)
    s = {"h": h(c), "id": secrets.token_hex(8), "site": v["site"], "sig": p["_sig"], "user": o["sam"] or o["upn"], "name": o.get("name", ""), "mail": o.get("mail", ""), "grp": json.dumps(o.get("groups", []), ensure_ascii=False), "dir": p["dir"], "dn": o["dn"], "ip": v["ip"],
         "ua": v["ua"][:300], "fp": fp, "how": how, "made": now, "seen": now, "checked": now}
    db().execute(f"INSERT INTO session({','.join(s)}) VALUES({','.join('?' * len(s))})", tuple(s.values()))
    memory[s["h"]] = s
    for old in v["cookies"].get(COOKIE, []):
        if memory.get(h(old), {}).get("site") == v["site"]:
            forget(h(old))
    keep(v, p, None)
    v["how"] = how
    note("in", v, user=s["user"], who=who_of(p, o["dn"]) if o["dn"] else "otp:" + s["user"].lower(), p=p, more=by_code(v))
    return c


STATE = {"disabled": "disabled", "expired": "disabled", "locked": "disabled", "pw_expired": "pw_expired", "pw_change": "pw_expired", "groups": "groups"}


def lookup(p: dict, typed: str) -> dict | None:
    d = conf["dirs"][p["dir"]]
    with people.connect(d) as c:
        e = people.find(c, d, typed)
        return people.person(e, d) if e else None


def password(v: dict, p: dict, o: dict, pw: str) -> dict:
    """The directory says whether the password is right; then the account and its groups are looked at."""
    d = conf["dirs"][p["dir"]]
    people.connect(d, o["dn"], pw).close()
    return rights(p, o)


def rights(p: dict, o: dict) -> dict:
    d = conf["dirs"][p["dir"]]
    with people.connect(d) as c:
        e = people.again(c, d, o["dn"])
        bad = "disabled" if not e else people.state(e, d) or ("" if people.allowed(c, d, e, p["groups"]) else "groups")
        if bad:
            raise No(STATE[bad], bad, 403)
        o = people.person(e, d)
        if "groups" in p["pass"]:
            o["groups"] = [g for g in dict.fromkeys(d["groups"] + p["groups"]) if people.member(c, d, e, g)]
        return o


def code_name(x: dict, o: dict | None, typed: str) -> str:
    """The name that the server of codes knows."""
    if x["send"] == "typed" or not o:
        return typed if x["send"] != "suffix" else re.split(r"@", typed.split("\\")[-1])[0] + "@" + x["suffix"]
    return o["upn"] if x["send"] == "upn" else o["sam"] + ("@" + x["suffix"] if x["send"] == "suffix" else "")


def given(v: dict, p: dict, st: dict) -> dict | None:
    """Who the visitor is without typing it: from the step before, or from the certificate unless the site lets people type it."""
    return st.get("who") or (v["owner"] if p["cert"] in ("same", "password") and not p["typed"] else None)


def may_switch(p: dict, st: dict) -> bool:
    """Another account for the password than the one for the code."""
    return p["switch"] and p["steps"] == "otp_dir" and st.get("step") == "password"


def by_code(v: dict) -> str:
    """Whose code it was, when the password is of somebody else."""
    return v["by"]["sam"] or v["by"]["upn"] if v.get("by") else ""


def post(v: dict, p: dict, f: dict) -> tuple[str, dict]:
    """One step. Returns ("in", cookie) or ("step", flow); everything else is an exception."""
    st, typed = flow(v, p), f.get("user", "").strip()
    mine = v["owner"] if p["cert"] in ("same", "password") else None
    if f.get("step") in ("password", "challenge") and st.get("step") != f["step"]:
        if p["steps"] != "dir" or f["step"] == "challenge":
            raise No("late", "late")
    o = given(v, p, st)
    if o:
        typed = o.get("typed") or o["sam"] or o["upn"]           # the name is given by the step before, never by the form
        other = f.get("user", "").strip()
        if may_switch(p, st) and other and other.lower() != typed.lower():      # unless the site allows another account for the password
            v["by"], o, typed = o, None, other
    if not typed or len(typed) > 256 or re.search(r"[\x00-\x1f\x7f]", typed):
        raise No("bad_password" if p["steps"] == "dir" else "bad_code", "name")
    step = st.get("step") or ("password" if p["steps"] == "dir" else "code")
    say = "bad_password" if step == "password" else "bad_code"
    v["how"] = {"password": "password", "code": "code", "challenge": "code"}[step]
    found = o
    if p["dir"] and not o:
        found = lookup(p, typed)
        if not found:
            with attempt(v, ""):
                note("fail", v, "unknown", user=typed, p=p, more=by_code(v))
                raise No(say, "")
    if v.get("by") and v["by"]["dn"].lower() == found["dn"].lower():
        del v["by"]                                              # the same person, only written in another way
    who = who_of(p, found["dn"]) if found and found["dn"] else "otp:" + typed.lower()
    with attempt(v, who):
        try:
            if step == "password":
                me = password(v, p, found, f.get("password", ""))
                return "in", finish(v, p, me, "code+password" if p["steps"] == "otp_dir" else "password")
            if mine and found and mine["dn"].lower() != found["dn"].lower():
                raise No("cert_other", "cert_other", 403)        # a typed name has to be the one of the certificate
            x = conf["otps"][p["otp"]]
            code = re.sub(r"\s", "", f.get("code", ""))
            if not code:
                raise No(say, "empty")
            r = radius.ask(x, st.get("as") or code_name(x, found, typed), code, bytes.fromhex(st.get("state", "")), v["ip"])
            v["more"] = f"{r['server']}, {r['ms']} ms"
            if r["answer"] == "reject":
                keep(v, p, None) if st.get("step") == "challenge" else None
                raise No(say, "code")
            me = {**(found or {"dn": "", "sam": typed, "upn": "", "name": typed, "mail": ""}), "typed": typed}
            if r["answer"] == "challenge":
                if not r["state"]:
                    raise No("away", "radius")
                d = {"step": "challenge", "who": me, "state": r["state"].hex(), "say": r["message"], "as": st.get("as") or code_name(x, found, typed), "byname": not o or st.get("byname", False)}
                keep(v, p, d)
                return "step", d
            if p["steps"] == "otp" or v["owner"] and p["cert"] == "password" and v["owner"]["dn"] == me["dn"]:
                by = v["owner"] and p["cert"] == "password"
                return "in", finish(v, p, rights(p, me) if p["dir"] else me, "certificate+code" if by else "code", v["fp"] if by else "")
            d = {"step": "password", "who": me, "byname": True}
            keep(v, p, d)
            note("code", v, user=me["sam"] or typed, p=p, more=v["more"])
            return "step", d
        except No as e:
            note("fail" if e.why not in ("radius",) else "error", v, e.why, who, typed, p, v.get("more", "") or by_code(v))
            raise
        except LdapError as e:
            if isinstance(e, Unreachable) or e.code not in ("password", "pw_expired", "pw_change", "disabled", "expired", "locked"):
                note("error", v, e.code, "", typed, p, e.say)
                raise No("away", e.code, 503) from None
            note("fail", v, e.code, who, typed, p, by_code(v))
            raise No(STATE.get(e.code, "bad_password") if e.code != "locked" else "bad_password", e.code) from None
        except radius.RadiusError as e:
            note("error", v, "radius_" + e.code, "", typed, p, e.say)
            raise No("away", e.code, 503) from None


# --------------------------------------------------------------------- pages

def target(s: str) -> str:
    """Where to go after signing in: only a place of this website."""
    s = (s or "/")[:4000]
    return s if re.fullmatch(r"/(?![/\\])[!-~]*", s) and "\\" not in s and not s.startswith(login.AT) else "/"


def page(v: dict, p: dict | None, body: str, title: str = "") -> str:
    t = v["t"]
    head = html.escape((p or {}).get("title") or title or t["title"])
    return f"""<!doctype html><html lang="{v['lang']}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><meta name="referrer" content="same-origin"><title>{head}</title><style>{STYLE}</style></head><body>{WAYS}<main>{langs(v)}<h1>{head}</h1><p class="host"><b>{html.escape(v['host'])}</b></p>{body}{f'<p class="n">{html.escape(p["note"])}</p>' if p and p["note"] else ''}</main></body></html>"""


def langs(v: dict) -> str:
    """The choice of a language. It goes to the same step, what was done so far is remembered."""
    to = quote(v.get("to", "/"), safe="/")
    return '<nav class="lg" aria-label="Language">' + "".join(f'<a lang="{k}" hreflang="{k}" href="{login.AT}/?to={html.escape(to)}&amp;lang={k}"{" aria-current=true" if k == v["lang"] else ""}>{n}</a>' for k, n in LANGS.items()) + "</nav>"


def card(label: str, name: str, user: str) -> str:
    """Who it is: the real name when it is known, and the name of the account."""
    e = html.escape
    both = name and name.lower() != user.lower()
    return f'<div class="who"><i aria-hidden="true">{e((name or user)[:1].upper())}</i><div><small>{e(label)}</small>' + (f"<b>{e(name)}</b><small>{e(user)}</small>" if both else e(user)) + "</div></div>"


def form(v: dict, p: dict, st: dict, to: str, error: str = "", typed: str = "") -> str:
    t, e = v["t"], html.escape
    o = given(v, p, st)
    step = st.get("step") or ("password" if p["steps"] == "dir" else "code")
    b = ""
    if p["steps"] == "otp_dir" and not (v["owner"] and p["cert"] == "password"):
        b += f'<ol><li class="{"ok" if step == "password" else "on"}"{"" if step == "password" else " aria-current=step"}>{t["s_code"]}</li><li class="{"on" if step == "password" else ""}"{" aria-current=step" if step == "password" else ""}>{t["s_password"]}</li></ol>'
    if error:
        b += f'<p class="e" role="alert">{e(error)}</p>'
    b += f'<form method="post" action="{login.AT}/" autocomplete="on"><input type="hidden" name="csrf" value="{csrf(v)}"><input type="hidden" name="to" value="{e(to)}"><input type="hidden" name="step" value="{step}">'
    if o:
        n = o.get("typed") or o["sam"] or o["upn"]
        sure = step == "password" or v["owner"] and v["owner"]["dn"] == o["dn"]            # the name from the directory only after the first step has passed
        b += card(t["passed"] if may_switch(p, st) else t["user"], o["name"] if sure else "", n)
        if may_switch(p, st):
            b += f'<label>{t["account"]}<input name="user" value="{e(typed or n)}" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="256" required></label>'
        else:
            b += f'<input type="text" name="name" value="{e(n)}" autocomplete="username" hidden readonly>'
    else:
        b += f'<label>{t["user"]}<input name="user" value="{e(typed)}" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="256" required{"" if typed else " autofocus"}></label>'
    if step == "password":
        b += f'<label>{t["password"]}<input type="password" name="password" autocomplete="current-password" maxlength="256" required{" autofocus" if o or typed else ""}></label>'
    else:
        b += f'<label>{t["code"]}<input class="code" name="code" inputmode="{"numeric" if step == "code" else "text"}" autocomplete="one-time-code" maxlength="128" required{" autofocus" if o or typed else ""}><small>{e(st.get("say") or t["code_hint"])}</small></label>'
    b += f'<button>{t["go"] if step == "password" or p["steps"] == "otp" else t["next"]}</button></form>'
    if st.get("byname"):
        b += f'<form method="post" action="{login.AT}/again"><input type="hidden" name="csrf" value="{csrf(v)}"><input type="hidden" name="to" value="{e(to)}"><button class="q">{t["again"]}</button></form>'
    return page(v, p, b)


def csrf(v: dict) -> str:
    return hmac.new(key("form").encode(), v["flow"].encode(), "sha256").hexdigest()[:40]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version, timeout = "login", "", 75
    wbufsize = 1 << 16                                           # an answer leaves in one piece

    def setup(self):
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def log_message(self, *a):
        pass

    def out(self, code: int, body: str | bytes = b"", head=(), kind="text/html; charset=utf-8"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, x in [("Content-Type", kind), ("Content-Length", str(len(b))), ("Cache-Control", "no-store"), *head]:
            self.send_header(k, x)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)
        self.wfile.flush()

    def visitor(self) -> dict:
        g = lambda k: self.headers.get(k) or ""
        p, q = policy(g("X-Login-Site")), parse_qs(urlsplit(self.path).query).get("lang", [""])[0]
        lang = (p or {}).get("lang", "en")
        if lang == "auto":
            lang = next((x for x in re.findall(r"[a-z]{2}", re.sub(r"-[a-z]+", "", g("Accept-Language")[:200].lower())) if x in T), "en")
        jar: dict = {}
        for c in g("Cookie").split(";"):
            k, _, x = c.strip().partition("=")
            if k == LANG and x in LANGS:
                lang = x
            if k in (COOKIE, FLOW) and re.fullmatch(r"[\w-]{43}", x):
                jar.setdefault(k, []).append(x)
        lang = q if q in LANGS else lang
        return {"site": g("X-Login-Site"), "ip": g("X-Real-IP"), "uri": g("X-Login-Uri"), "host": g("Host").split(":")[0], "ua": g("User-Agent"), "lang": lang, "t": T[lang], "cookies": {k: x[:4] for k, x in jar.items()}, "owner": None,
                "cert_ok": g("X-Login-Cert-Ok") == "SUCCESS:1", "fp": g("X-Login-Fp"), "cert": unquote(g("X-Login-Cert"))[:20000], "flow": (jar.get(FLOW) or [""])[0]}

    def do_GET(self):
        self.handle_one()

    do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_PROPFIND = do_PROPPATCH = do_MKCOL = do_COPY = do_MOVE = do_LOCK = do_UNLOCK = do_REPORT = do_SEARCH = do_GET

    def handle_one(self):
        g = lambda k: self.headers.get(k) or ""
        try:
            n = g("Content-Length") or "0"                       # the connection is shared by visitors, so nothing may be left in it
            if g("Transfer-Encoding") or not n.isdigit() or int(n) > 1 << 20:
                return self.end(413)
            self.raw = self.rfile.read(int(n))
            if g("X-Login-Admin"):
                if not hmac.compare_digest(g("X-Login-Admin").encode(), key("admin").encode()):
                    return self.end(403)
                return self.admin()
            if not hmac.compare_digest(g("X-Login-Key").encode(), key("nginx").encode()):
                return self.end(403)                             # somebody else than nginx
            part = g("X-Login-Part")
            if part == "check":
                return self.check()
            if part == "entry":
                return self.entry()
            if part == "page":
                return self.pages()
            self.end(403)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception as e:                                   # a fault means no
            print(f"{type(e).__name__}: {e}", flush=True)
            with contextlib.suppress(Exception):
                self.close_connection = True
                self.out(500)

    def end(self, code):
        self.close_connection = True
        self.out(code)

    def check(self):
        v = self.visitor()
        p = policy(v["site"])
        if not p:
            return self.out(401)
        if free(v, p):
            return self.out(200)
        s = current(v, p)
        if not s:
            return self.out(401)
        clean = lambda x: re.sub(r"[\x00-\x1f\x7f]+", " ", x).strip().encode().decode("latin-1")[:2000]
        self.out(200, b"", [(f"X-Login-{k}", clean(x)) for k, x in (("User", s["user"]), ("Name", s["name"]), ("Mail", s["mail"]), ("Groups", ", ".join(json.loads(s["grp"])))) if x and k.lower() in p["pass"]])

    def entry(self):
        """A request of somebody who is not signed in: a browser gets the page, a program only learns that it has to sign in."""
        v, g = self.visitor(), lambda k: self.headers.get(k) or ""
        if self.command in ("GET", "HEAD") and "text/html" in g("Accept") and g("Sec-Fetch-Dest") in ("", "document", "iframe", "frame"):
            return self.out(302, b"", [("Location", f"{login.AT}/?to={quote(target(v['uri']), safe='/')}")])
        self.out(401, v["t"]["need"] + "\n", kind="text/plain; charset=utf-8")

    def pages(self):
        v, u = self.visitor(), urlsplit(self.path)
        p, t, sub, begun = policy(v["site"]), v["t"], u.path[len(login.AT):], time.monotonic()
        new = []
        if not v["flow"]:
            v["flow"] = secrets.token_urlsafe(32)
            new = [("Set-Cookie", f"{FLOW}={v['flow']}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600")]
        q = parse_qs(u.query)
        if self.command != "POST" and q.get("lang", [""])[0] in LANGS:
            new = [*new, ("Set-Cookie", f"{LANG}={v['lang']}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000")]
        more = [("Content-Security-Policy", CSP), ("X-Robots-Tag", "noindex"), *new]
        v["to"] = target((q.get("to") or ["/"])[0])
        show = lambda code, b: self.out(code, b, more)
        if not p or p["dir"] and p["dir"] not in conf["dirs"] or p["otp"] and p["otp"] not in conf["otps"]:
            return show(503, page(v, None, f'<p class="e" role="alert">{t["setup"]}</p>'))
        if sub not in ("/", "/out", "/again"):
            return show(404, page(v, p, f'<a class="btn" href="/">{t["back"]}</a>'))
        link = lambda to, x="back": f'<a class="btn" href="{html.escape(to)}">{t[x]}</a>'
        if self.command != "POST":
            to = v["to"]
            s = current(v, p)
            if s:
                return show(200, page(v, p, f'{card(t["as"], s["name"], s["user"])}{link(to)}<form method="post" action="{login.AT}/out"><input type="hidden" name="csrf" value="{csrf(v)}"><button class="q">{t["out"]}</button></form>', t["in"]))
            if sub == "/out":
                return show(200, page(v, p, link("/"), t["gone"]))
            st, error, code = flow(v, p), "", 200
            try:
                self.certificate(v, p)
                o = v["owner"]
                if p["cert"] == "same" and not o:
                    raise No("cert", "cert", 403)
                if o and o["bad"] and p["cert"]:
                    raise No(STATE[o["bad"]], o["bad"], 403)
                if o and (p["cert"] == "all" or p["cert"] == "password" and p["steps"] == "dir"):
                    c = finish(v, p, rights(p, o), "certificate", v["fp"])
                    return self.out(303, b"", [("Location", to), self.cookie(c)])
                if p["cert"] in ("all", "password") and v["cert_ok"] and not o:
                    error = t["cert_none"]
            except No as e:
                return show(e.code, page(v, p, f'<p class="e" role="alert">{t[e.say]}</p>{link(to)}'))
            except LdapError as e:
                note("error", v, e.code, p=p, more=e.say)
                return show(503, page(v, p, f'<p class="e" role="alert">{t["away"]}</p>{link(to)}'))
            return show(code, form(v, p, st, to, error))
        try:
            f = {k: x[0] for k, x in parse_qs(self.raw[:16384].decode("utf-8", "replace"), keep_blank_values=True, max_num_fields=12).items()}
        except ValueError:
            f = {}
        fresh = not v["cookies"].get(FLOW)
        to, org = target(f.get("to", "/")), self.headers.get("Origin") or ""
        foreign = self.headers.get("Sec-Fetch-Site") not in (None, "same-origin") or org not in ("", "null") and urlsplit(org).netloc.lower() != (self.headers.get("Host") or "").lower()
        v["to"] = to
        if fresh or foreign or not hmac.compare_digest(f.get("csrf", "").encode(), csrf(v).encode()):
            return show(403, form(v, p, {}, to, t["late"]) if p["cert"] != "same" else page(v, p, f'<p class="e" role="alert">{t["late"]}</p>{link(to)}'))
        if sub == "/out":
            for c in v["cookies"].get(COOKIE, []):
                s = memory.get(h(c))
                if s and s["site"] == v["site"]:
                    forget(h(c))
                    ended({**s, "ip": v["ip"]}, "out", "", p)
            return self.out(303, b"", [("Location", login.AT + "/out"), ("Set-Cookie", f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")])
        if sub == "/again":
            keep(v, p, None)
            return self.out(303, b"", [("Location", f"{login.AT}/?to={quote(to, safe='/')}")])
        try:
            self.certificate(v, p)
            kind, x = post(v, p, f)
            if kind == "in":
                return self.out(303, b"", [("Location", to), self.cookie(x)])
            return show(200, form(v, p, x, to))
        except No as e:
            if e.say not in ("many",):
                time.sleep(max(0, PAUSE - (time.monotonic() - begun)))      # an unknown name must not be faster than a wrong password
            show(e.code, form(v, p, flow(v, p), to, t[e.say].format(**e.args_), f.get("user", "")[:256]))
        except LdapError as e:
            note("error", v, e.code, p=p, user=f.get("user", ""), more=e.say)
            show(503, form(v, p, flow(v, p), to, t["away"], f.get("user", "")[:256]))

    def certificate(self, v: dict, p: dict) -> None:
        v["owner"] = owner(v, p)

    @staticmethod
    def cookie(c: str) -> tuple[str, str]:
        return "Set-Cookie", f"{COOKIE}={c}; Path=/; Secure; HttpOnly; SameSite=Lax"

    def admin(self):
        """Questions of the helper: who is signed in, the log, signing out."""
        u, a = urlsplit(self.path), json.loads(self.raw or b"{}")
        if u.path == "/admin/sessions":
            r = [{k: s[k] for k in ("id", "site", "user", "name", "mail", "dir", "ip", "ua", "how", "made", "seen")} for s in sorted(list(memory.values()), key=lambda s: -s["seen"]) if (p := policy(s["site"])) and not over(s, p, int(time.time()))]
        elif u.path == "/admin/end":
            r = {"n": 0}
            for k, s in list(memory.items()):
                if s["id"] in a.get("ids", []) or a.get("site") and s["site"] == a["site"]:
                    forget(k)
                    ended(s, "end", "admin")
                    r["n"] += 1
        elif u.path == "/admin/crl":
            r = {x["issuer"]: json.loads(x["urls"]) for x in db().execute("SELECT issuer, urls FROM crl")}
        elif u.path == "/admin/log":
            after, top = int(a.get("after") or 0), db().execute("SELECT COALESCE(MAX(id),0) FROM log").fetchone()[0]
            r = [dict(x) for x in db().execute("SELECT id,t,site,act,why,user,ip,how,dir,otp,ua,more,lasted FROM log WHERE id>? AND t>=? ORDER BY id LIMIT 5000", (after if after <= top else 0, int(a.get("since") or 0) if after > top else 0))]
        else:
            return self.end(404)
        self.out(200, json.dumps(r), kind="application/json")


class Server(ThreadingHTTPServer):
    daemon_threads, request_queue_size = True, 256


def main():
    load()
    setup()
    threading.Thread(target=tidy, daemon=True).start()
    Server(("127.0.0.1", int(os.environ.get("SPA_LOGIN_PORT", login.PORT))), Handler).serve_forever()


if __name__ == "__main__":
    main()
