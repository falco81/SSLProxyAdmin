"""Export and import of the configuration: a locked package with everything, and a choice of what to take from one.

The package is a whole backup (remote.py) with its own password and, when wanted, with logs. tools/package.py opens it, lets somebody
change it and locks it again. An import shows what differs, tries it in nginx and replaces only what was chosen."""
from __future__ import annotations

import base64
import json
import os
import re
import time

from . import agent, balance, delivery, model, ngx, remote, shield, store, targets
from .release import number
from .remote import RemoteError
from .store import connect, one, rows

OWN = ("rbackup_state", "update.at", "update.new", "update.error", "install.at")      # the state of one server, never imported
APP = ("users", "settings", "plans", "ban", "mikrotik", "login", "places", "history", "stats")
CONFIG_KEYS = {"waf": ("apps",), "plans": ("plans",), "ban": ("ban",), "mikrotik": ("mikrotik",), "login": ("login",), "settings": ("keep_days",), "certs": ("cert_added",)}


def check_password(pw: str) -> str:
    if not 10 <= len(pw) <= 200 or re.search(r"[\x00-\x1f\x7f]", pw):
        raise RemoteError("the password of the package needs 10 to 200 characters on one line")
    return pw


def export(step, pw: str, logs: int | None, safe: bool) -> dict:
    """Prepares a package for the browser. Its password is not stored anywhere."""
    pw = check_password(pw)
    d, sid = remote.workdir(), os.urandom(8).hex()
    remote.forget_staged()
    remote.STAGED[sid] = {"dir": d, "at": time.time()}
    try:
        b = remote.build(d, {"password": targets.seal(pw), "log": True}, step, logs=logs, safe=safe, name="export-")
    except BaseException:
        remote.drop(sid)
        raise
    remote.STAGED[sid]["file"] = f"{d}/{b['name']}"
    return {"id": sid, "name": b["name"], "size": b["size"], "skipped": b["manifest"]["skipped"] if safe else []}


# ------------------------------------------------------------------- contents

def opened(sid: str) -> tuple[dict, str]:
    st = remote.STAGED.get(sid)
    if not st or "man" not in st:
        raise RemoteError("the file is not here any more, choose it again")
    st["at"] = time.time()
    return st["man"], st["dir"] + "/x"


def text(x: str, p: str) -> str:
    with open(f"{x}/files{p}", encoding="utf-8", errors="replace") as f:
        return f.read()


def editable(man: dict, x: str) -> dict:
    return {f["path"]: text(x, f["path"]) for f in man["files"] if agent.EDITABLE.fullmatch(f["path"]) and f["path"] not in (model.ADMIN, shield.ET)}


def group_of(p: str, sites: dict, files: dict) -> str:
    """The item of the wizard that a file of nginx belongs to. Every file is in exactly one."""
    if p in sites:
        return "site:" + sites[p]
    m = re.fullmatch(re.escape(model.WAF) + r"/(?:before|after|site)-(.+)\.conf", p)
    if m and m[1] in sites.values():
        return "site:" + m[1]
    m = re.fullmatch(r"/etc/nginx/(?:snippets/(?:mtls-site|login)|conf\.d/04-cert)-(.+)\.conf", p)
    if m and m[1] in sites.values():
        return "site:" + m[1]
    if p.startswith((balance.STREAM + "/", balance.FAILS)) or p in (balance.POOLS, balance.KEYS):
        return "ports"
    if p == model.GEO:
        return "countries"
    if p in (model.BLOCK, model.LIMITS):
        return "limits"
    if p == shield.SHIELD or p.startswith(shield.LISTS + "/") or p == model.SNIP + "/shield.conf":
        return "robots"
    return "waf" if p.startswith(model.WAF + "/") else "nginx"


def table(x: str, name: str) -> list[dict]:
    return [dict(zip(cols, row)) for tab, cols, row in remote.read_db(x + "/database.jsonl.gz") if tab == name and row is not None]


def plain_config(x: str, man: dict) -> dict:
    return json.loads(text(x, agent.CONFIG)) if any(f["path"] == agent.CONFIG for f in man["files"]) else {}


def items(man: dict, x: str) -> dict:
    """{item: [paths]} for everything in the package that can be imported."""
    ed = editable(man, x)
    sites = {s["file"]: s["id"] for s in model.sites(ed) if not s["admin"]}
    out: dict = {}
    for f in man["files"]:
        kind = agent.backup_kind(f["path"])
        if kind == "nginx":
            out.setdefault(group_of(f["path"], sites, ed), []).append(f["path"])
        elif kind == "certs":
            out.setdefault("certs", []).append(f["path"])
        elif f["path"] == agent.STATS:
            out["stats"] = [f["path"]]
        elif f["path"] == agent.SENT:
            out["mikrotik"] = [f["path"]]
        elif f["path"].startswith(agent.HIST + "/"):
            out.setdefault("history", []).append(f["path"])
    return out


def contents(sid: str) -> dict:
    """What is in the package and how it differs from this server."""
    man, x = opened(sid)
    it, ed, meta = items(man, x), editable(man, x), {f["path"]: f for f in man["files"]}
    state = agent.call("restore_compare", files={p: meta[p]["sha"] for l in it.values() for p in l})["files"]
    here = agent.call("files")["files"]
    names = {"site:" + s["id"]: s for s in model.sites(ed) if not s["admin"]}
    mine = {s["id"]: s for s in model.sites(here)}
    out = []
    for k, paths in it.items():
        if k == "mikrotik":                                      # its addresses belong to its settings below
            continue
        l = [{"path": p, "state": state[p], "edited": "was" in meta[p], "moved": bool(meta[p].get("was")) and state[p] == "changed" and p in here and agent.sha(here[p]) != meta[p]["was"]} for p in paths]
        o = {"id": k, "files": [f for f in l if f["state"] != "same"] if k != "history" else [], "n": len(l), "same": all(f["state"] == "same" for f in l), "edited": any(f["edited"] for f in l), "moved": any(f["moved"] for f in l)}
        if k in names:
            s = names[k]
            o |= {"name": s["names"][0], "enabled": s["enabled"], "targets": [a["target"] for a in s["locations"] if a["kind"] == "proxy"], "new": s["id"] not in mine}
        out.append(o)
    c = plain_config(x, man)
    st = {r["k"]: r["v"] for r in table(x, "settings")}
    with connect() as db:
        have = {r["k"]: r["v"] for r in rows(db, "SELECT * FROM settings")}
    users = [{"name": u["name"], "role": u["role"], "active": bool(u["active"])} for u in table(x, "users")]
    ready = not man.get("safe") and any(u["role"] == "admin" and u["active"] for u in users)
    own = {k: v for k, v in st.items() if not k.startswith("rbackup") and k not in OWN}
    for k, ok, same in (("users", ready, False), ("settings", bool(own) or "keep_days" in c, all(have.get(a) == b for a, b in own.items())), ("plans", bool(c.get("plans")), False), ("ban", bool(c.get("ban")), False),
                        ("mikrotik", bool((c.get("mikrotik") or {}).get("host")), False), ("login", bool((c.get("login") or {}).get("dirs") or (c.get("login") or {}).get("otps")), False), ("places", bool(json.loads(st.get("rbackup_targets") or '{"l":[]}')["l"]) or "rbackup" in st, False)):
        if ok:
            out.append({"id": k, "files": [], "n": len(users) if k == "users" else 1, "same": same, "edited": False, "moved": False, **({"users": users} if k == "users" else {})})
    notes = text_of(x + "/CHANGES.md") if "CHANGES.md" in man.get("extra", {}) else ""
    missing = [s["names"][0] for i, s in mine.items() if not s["admin"] and "site:" + i not in names]
    return {"items": out, "notes": notes, "edited": man.get("edited", ""), "safe": bool(man.get("safe")), "left": man.get("skipped", []), "missing": missing, "logs": sum(f["kind"] == "log" for f in man["files"]),
            "system": sum(f["kind"] == "system" for f in man["files"])}


def text_of(p: str) -> str:
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read(200000)


# ------------------------------------------------------------- what to replace

def needs(chosen: set, ed: dict, here: dict, paths: set) -> set:
    """Files that the chosen ones mention and this server does not have, for example a group of servers or a snippet."""
    more: set = set()
    groups = {n.args[0]: p for p, t in ed.items() if "upstream" in t for n in _nodes(t) if n.name == "upstream" and n.args}
    while True:
        add = set()
        for p in chosen | more:
            t = ed.get(p, "")
            for m in re.findall(r"(?:include|Include|modsecurity_rules_file|ssl_certificate|ssl_certificate_key|ssl_client_certificate|ssl_crl|ssl_dhparam)\s+([^\s;]+)", t):
                add.add(m if m.startswith("/") else f"{model.ETC}/{m}")
            for m in re.findall(r"proxy_pass\s+\w+://([\w.-]+)", t):
                if m in groups and not any(re.search(rf"\bupstream\s+{re.escape(m)}\b", h) for h in here.values()):
                    add.add(groups[m])
            if "$to_" in t and p.startswith(model.CONF + "/"):
                add.add(delivery.routes_file(model.slug_of(p)))
            if re.search(r"^\s*proxy_cache\s+spa;", t, re.M):
                add.add(delivery.CACHE)
            if delivery.routes_slug(p):
                add |= {groups[m] for m in re.findall(r'"(?:to|group)": "([\w.-]+)"', t) if m in groups and not any(re.search(rf"\bupstream\s+{re.escape(m)}\b", h) for h in here.values())}
        add = {p for p in add if p in paths and p not in here and p not in chosen and p not in more}
        if not add:
            return more
        more |= add


def _nodes(t: str) -> list:
    try:
        return ngx.parse(t).block
    except ngx.NgxError:
        return []


def fit(here: dict, ed: dict, take: set, gone: list, changed: dict) -> set:
    """Files made from groups have to match the groups that will be here after the import. Returns those that are not wanted."""
    after = {**{p: t for p, t in here.items() if p not in gone}, **{p: ed[p] for p in take if p in ed}, **{p: t for p, t in changed.items() if p in ed or p in here}}
    try:
        alone = balance.adopt({p: t for p, t in after.items() if p in take or p in changed}, after, ed)
        after.update(alone)                                      # services that come without their virtual addresses use the main one
        changed.update(alone)
        new = balance.follow_sites(after)
    except ngx.NgxError:                                         # nginx will say what is wrong
        return set()
    drop = {p for p, t in new.items() if t is None}
    gone += [p for p in sorted(drop) if p in here]
    changed.update({p: t for p, t in new.items() if t is not None})
    return drop


def choose(sid: str, want: list[str], exact: bool) -> dict:
    """The files for the helper, prepared in the folder of the package."""
    man, x = opened(sid)
    if number(man["version"]) > number(agent.__version__):
        raise RemoteError("the package was made by a newer version, update this application first")
    it, ed, here = items(man, x), editable(man, x), agent.call("files")["files"]
    want = [w for w in dict.fromkeys(map(str, want)) if w in it or w in APP]
    if not want:
        raise RemoteError("choose what to put back")
    paths = {p for w in want for p in it.get(w, [])}
    ng = {p for p in paths if agent.backup_kind(p) == "nginx"}
    all_ng = {p for w, l in it.items() if w not in ("certs", "stats", "history", "mikrotik") for p in l}
    exact = exact and ng == all_ng                               # only a whole configuration may remove what is not in it
    state = agent.call("restore_compare", files={f["path"]: f["sha"] for f in man["files"] if agent.backup_kind(f["path"]) in agent.RESTORED})["files"]
    have = {**here, **{p: "" for p, s in state.items() if s != "new"}}
    more = needs(ng, ed, have, set(state))
    gone, changed = [], {}
    mine = {s["id"]: s["file"] for s in model.sites(here) if not s["admin"]}
    for s in model.sites(ed):                                    # a site that is switched off here has another name of its file
        if s["file"] in ng and mine.get(s["id"], s["file"]) != s["file"]:
            gone.append(mine[s["id"]])
    if model.GEO not in ng:                                      # the exception of a site for countries is in a common file
        theirs, g = model.geo_read(ed), model.geo_read(here)
        old = json.dumps(g["sites"], sort_keys=True)
        for s in model.sites(ed):
            if s["file"] in ng:
                for n in s["names"]:
                    g["sites"].pop(n, None)
                    if n in theirs["sites"]:
                        g["sites"][n] = theirs["sites"][n]
        if json.dumps(g["sites"], sort_keys=True) != old:
            changed[model.GEO] = model.geo_write(g)
    conf = {k: v for w in want for k in CONFIG_KEYS.get(w, ()) if (v := plain_config(x, man).get(k)) is not None}
    if "robots" in want and (sec := plain_config(x, man).get("secret")):
        conf["secret"] = sec
    if conf:
        changed[agent.CONFIG] = json.dumps(conf)
    if shield.SHIELD in ng and man.get("safe"):                  # the secret in the file is this server's own again
        s = shield.read({shield.SHIELD: ed[shield.SHIELD]})["secret"]
        mine_s = shield.read(here)["secret"]
        for p in (shield.SHIELD, model.SNIP + "/shield.conf"):
            if s and mine_s and p in ng and s in ed.get(p, ""):
                changed[p] = ed[p].replace(s, mine_s)
    drop = fit(here, ed, ng | more, gone, changed)
    meta, out = {f["path"]: f for f in man["files"]}, []
    for p in sorted((paths | more) - set(changed) - drop):
        out.append({"path": p, "sha": meta[p]["sha"], "mode": meta[p]["mode"], "from": f"{x}/files{p}"})
    os.makedirs(x + "/new", mode=0o700, exist_ok=True)
    for i, (p, t) in enumerate(changed.items()):
        q = f"{x}/new/{i}"
        with open(q, "w", encoding="utf-8") as f:
            f.write(t)
        out.append({"path": p, "sha": remote.sha_file(q), "mode": 0o600 if p == agent.CONFIG else 0o644, "from": q})
    return {"want": want, "files": out, "more": sorted(more), "gone": gone, "exact": exact, "here": here, "x": x, "man": man}


def stage(files: list[dict]) -> list[dict]:
    first = True
    for f in files:
        with open(f["from"], "rb") as o:
            sent = False
            while (chunk := o.read(4 << 20)) or not sent:
                agent.call("restore_put", path=f["path"], data=base64.b64encode(chunk).decode(), first=first)
                first, sent = False, True
    return [{k: f[k] for k in ("path", "sha", "mode")} for f in files]


def networks(c: dict, ip: str) -> None:
    f = next((f for f in c["files"] if f["path"] == model.GEO), None)
    if f and ip:
        import ipaddress
        a = ipaddress.ip_address(ip)
        if not any(a in ipaddress.ip_network(model.network(n["net"]), strict=False) for n in model.geo_read({model.GEO: text_of_all(f["from"])})["admin"]):
            raise RemoteError(f"your own address {ip} is not in the networks of the administration in this package, you would lose access. Leave out countries and networks.")


def text_of_all(p: str) -> str:
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def preview(sid: str, want: list[str], exact: bool, ip: str) -> dict:
    """nginx tries the chosen files on a copy; nothing is changed."""
    c = choose(sid, want, exact)
    networks(c, ip)
    web = [f for f in c["files"] if agent.backup_kind(f["path"]) in ("nginx", "certs")]
    ch = agent.call("restore_apply", files=stage(web), dry=True, partial=not c["exact"], gone=c["gone"])["changed"] if web or c["gone"] else []
    src, out = {f["path"]: f["from"] for f in web}, []
    for p in ch:
        now, new = c["here"].get(p), text_of_all(src[p]) if p in src and agent.EDITABLE.fullmatch(p) else None
        state = "deleted" if p not in src else "changed" if p in c["here"] or not agent.EDITABLE.fullmatch(p) else "new"
        d = agent.diff(now, new, p) if agent.EDITABLE.fullmatch(p) else ""
        out.append({"path": p, "state": state, "diff": d[:60000]})
    return {"changed": out, "more": c["more"], "exact": c["exact"], "app": [w for w in c["want"] if w in APP]}


# --------------------------------------------------------------------- import

def reseal(v: str, key: bytes) -> str:
    """Stored passwords of the package, sealed again with the key of this server."""
    def one_(m):
        try:
            return targets.seal(targets.unseal(m[0], key))
        except targets.TargetError:
            return ""
    return re.sub(r"spa1\.[A-Za-z0-9_=-]+", one_, v)


def load(db, c: dict, by: str) -> None:
    """The chosen parts of the database, inside the current transaction."""
    x, want = c["x"], c["want"]
    if "users" in want:
        have = [r["name"] for r in rows(db, "PRAGMA table_info(users)")]
        mine = rows(db, "SELECT s.* FROM sessions s JOIN users u ON u.id=s.user WHERE u.name=?", by)
        l = table(x, "users")
        if c["man"].get("safe") or not any(u["role"] == "admin" and u["active"] and u["password"] for u in l):
            raise RemoteError("no active administrator is in the backup")
        db.execute("DELETE FROM sessions")
        db.execute("DELETE FROM users")
        for u in l:
            k = [a for a in u if a in have]
            db.execute(f"INSERT INTO users({','.join(k)}) VALUES({','.join('?' * len(k))})", [u[a] for a in k])
        me = one(db, "SELECT id FROM users WHERE name=? AND active AND role='admin'", by)
        for s in mine if me else []:
            db.execute("INSERT INTO sessions(token,user,ip,agent,at,seen,sudo) VALUES(?,?,?,?,?,?,0)", (s["token"], me["id"], s["ip"], s["agent"], s["at"], s["seen"]))
    if "settings" in want or "places" in want:
        with open(x + "/secret.key", "rb") as f:
            key = f.read()
        for r in table(x, "settings"):
            place = r["k"].startswith("rbackup")
            if r["k"] not in OWN and ("places" if place else "settings") in want:
                db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (r["k"], reseal(r["v"], key) if place else r["v"]))
    if "history" in want:
        db.execute("DELETE FROM audit")
        for r in table(x, "audit"):
            db.execute("INSERT INTO audit(at,user,ip,action,detail) VALUES(?,?,?,?,?)", tuple(r[k] for k in ("at", "user", "ip", "action", "detail")))


def bring(step, sid: str, want: list[str], exact: bool, by: str, ip: str) -> dict:
    c = choose(sid, want, exact)
    networks(c, ip)
    step("before")
    before = remote.save_before(store.get("rbackup", remote.DEFAULT))
    step("restore")
    files, changed = stage(c["files"]), []
    with connect() as db:
        try:
            db.execute("BEGIN IMMEDIATE")
            load(db, c, by)
            if files or c["gone"]:
                step("load")
                changed = agent.call("restore_apply", files=files, user=by, partial=not c["exact"], gone=c["gone"])["changed"]
            db.commit()
        except BaseException:
            db.rollback()
            raise
    remote.audit(by, ip, "transfer.import", f"{remote.STAGED[sid].get('name', '')} {','.join(c['want'])}")
    remote.drop(sid)
    return {"changed": changed, "before": before, "want": c["want"]}
