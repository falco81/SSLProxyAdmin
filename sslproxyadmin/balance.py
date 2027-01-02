"""Groups of servers, published TCP and UDP ports, Diffie-Hellman parameters, settings of the whole nginx and the check of security of sites."""
from __future__ import annotations

import ipaddress
import json
import re

from . import delivery, login, model, monitor, revoked, vip
from .model import CONF, DEFAULT, ETC, GEO, NAME, ModelError, _find, _num, need, network, note
from .ngx import Node, dump, parse

POOLS = CONF + "/05-pools.conf"
MAIN = ETC + "/nginx.conf"
STREAM = ETC + "/stream.d"
SCOMMON = STREAM + "/00-common.conf"
GROUPS = STREAM + "/10-groups.conf"                              # groups that published ports use, made from POOLS
DH = ETC + "/dh"
ID = re.compile(r"[a-z][a-z0-9_-]{0,39}")
SERVER = re.compile(r"(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]{1,253}):(\d{1,5})")
REFUSE = 8079                                                    # a local listener that closes refused connections of published ports


def server_addr(s) -> str:
    s = str(s or "").strip()
    m = SERVER.fullmatch(s)
    need(m and 0 < int(m.group(2)) < 65536, f"{s or 'The server'} is not an address with a port like 192.168.1.10:8443")
    if m.group(1)[0] == "[":
        try:
            ipaddress.IPv6Address(m.group(1)[1:-1])
        except ValueError:
            raise ModelError(f"{s} is not an address with a port like 192.168.1.10:8443") from None
    return s


def with_port(s, port="") -> str:
    """A server as people write it: an IPv6 address gets its brackets and a missing port is added."""
    s = str(s or "").strip()
    try:
        s = f"[{ipaddress.IPv6Address(s)}]"
    except ValueError:
        pass
    return f"{s}:{port}" if s and port and not re.search(r":\d+$", s if s[0] != "[" else s.partition("]")[2]) else s


# -------------------------------------------------------------------- groups

MONITOR = re.compile(r"^[ \t]*#@ monitor (\{.*\})[ \t]*$", re.M)
EXTRA = re.compile(r"^[ \t]*#@ group (\{.*\})[ \t]*$", re.M)
NOTES = {"out": "# out of use, the monitor will return it", "wait": "# waiting, the monitor will start it when it is needed"}

METHODS = {"": (), "least_conn": ("least_conn",), "ip_hash": ("ip_hash",), "hash": ("hash", "$remote_addr", "consistent"), "uri": ("hash", "$request_uri", "consistent"), "path": ("hash", "$uri", "consistent"),
           "host": ("hash", "$host", "consistent"), "random": ("random", "two", "least_conn"), "chance": ("random",)}
KEYED = {"header": "http", "cookie": "cookie", "arg": "arg"}      # a value of the request that chooses a server
MASKS = {"v4": (32, 24, 16, 8), "v6": (128, 64, 56, 48)}
KEEPS = ("", "cookie", "addr", "app", "header", "arg", "cert")
TABLES = ("1m", "10m", "50m")
AGAIN = ("error", "timeout", "invalid_header", "http_500", "http_502", "http_503", "http_504", "http_429", "http_403", "http_404")
KEYS, FAILS = CONF + "/04-lb-keys.conf", model.SNIP + "/lb-"


def _member(n: Node) -> dict:
    o = {"addr": n.args[0], "weight": 1, "backup": False, "down": False, "drain": False, "max_fails": 1, "fail_timeout": "10s", "max_conns": 0, "order": 1}
    for a in n.args[1:]:
        k, _, v = a.partition("=")
        if k in ("backup", "down", "drain"):
            o[k] = True
        elif k in ("weight", "max_fails", "max_conns"):
            o[k] = int(v)
        elif k == "fail_timeout":
            o[k] = v
    for k, t in NOTES.items():
        o[k] = t in n.pre and o["down"]
    o["down"] = o["down"] and not o["out"] and not o["wait"]
    return o


def plan(servers: list, bad, least=0) -> dict:
    """{address: "out" or "wait"} for servers that a monitor takes out of use. When nobody would stay, nobody is.

    With `least` the servers work in order: those of the next order start only when fewer than `least` of the previous ones work.
    """
    use = [s for s in servers if not s["down"] and not s.get("drain")]
    good = [s for s in use if s["addr"] not in bad]
    if not good:
        return {}
    r, n = {s["addr"]: "out" for s in use if s["addr"] in bad}, 0
    for o in sorted({s.get("order") or 1 for s in good}) if least else ():
        l = [s for s in good if (s.get("order") or 1) == o]
        if n >= least:
            r.update({s["addr"]: "wait" for s in l})
        else:
            n += len(l)
    return r


def _mark(n: Node, why: str) -> None:
    """Takes a server out of use ("out", "wait") or back (""), with a note for people who read the file."""
    for t in NOTES.values():
        n.pre = re.sub(re.escape(t) + r"[ \t]*\n[ \t]*", "", n.pre)
    a = [x for x in n.args if x != "down"]
    if why:
        n.pre += NOTES[why] + re.search(r"\n?[ \t]*$", n.pre).group()
    n.set(*a, *(["down"] if why else []))


def mark(files: dict, want: dict) -> dict:
    """{group: {server: why it is out of use}}; groups that are not there have no monitor that acts, all their servers come back."""
    ch = {}
    for p in {x["file"] for x in pools(files) if want.get(x["name"]) or any(s["out"] or s["wait"] for s in x["servers"])}:
        root = parse(files[p])
        for g in root.all("upstream"):
            for n in g.all("server"):
                o = _member(n)
                why = want.get(g.args[0], {}).get(o["addr"], "")
                if not o["down"] and not o["drain"] and why != ("out" if o["out"] else "wait" if o["wait"] else ""):
                    _mark(n, why)
        if dump(root) != files[p]:
            ch[p] = dump(root)
    return ch


def _extra(n: Node) -> dict:
    """What nginx has no directive for: the order of servers and what happens after an error."""
    for x in n.block:
        m = EXTRA.search(x.pre)
        if m:
            try:
                d = json.loads(m.group(1))
                return d if isinstance(d, dict) else {}
            except ValueError:
                return {}
    return {}


def _monitor(n: Node):
    for x in n.block:
        m = MONITOR.search(x.pre)
        if m:
            try:
                return monitor.clean(json.loads(m.group(1)))
            except (ValueError, ModelError):
                return None
    return None



def _steady(method: str) -> bool:
    """A server is calculated from something, backup servers do not work then."""
    return method == "key" or METHODS.get(method, ())[:1] in (("ip_hash",), ("hash",), ("random",))


def _members(n: Node, l: list, method="", why=None) -> None:
    need(l, "a group needs at least one server")
    need(len({str(x.get("addr")).strip() for x in l}) == len(l), "a server is in the group twice")
    need(any(not x.get("down") and not x.get("backup") and not x.get("drain") for x in l), "at least one server must be in use and not only a backup")
    need(not any(x.get("backup") for x in l) or not _steady(method), "backup servers do not work with this way of choosing a server")
    for x in l:
        t = str(x.get("fail_timeout") or "10s")
        need(model.TIME.fullmatch(t), "the time is a number with s, m or h, for example 120s")
        a = [server_addr(x.get("addr"))]
        if _num(x.get("weight") or 1, 1, 1000, "the weight") != 1:
            a.append(f"weight={int(x['weight'])}")
        mf = _num(x.get("max_fails") if x.get("max_fails") not in (None, "") else 1, 0, 1000, "the number of failures")
        if (mf, t) != (1, "10s"):
            a += [f"max_fails={mf}", f"fail_timeout={t}"]
        if _num(x.get("max_conns") or 0, 0, 1000000, "the number of connections"):
            a.append(f"max_conns={int(x['max_conns'])}")
        role = next((k for k in ("down", "drain", "backup") if x.get(k)), "")
        q = n.add("server", *a, *([role] if role else []))
        if (why or {}).get(a[0]) and role not in ("down", "drain"):
            _mark(q, why[a[0]])


def _method(n: Node) -> str:
    for k, v in METHODS.items():
        if v and n.get(v[0]) is not None and [v[0], *n.get(v[0])][:2] == list(v)[:2]:
            return k
    return ("key" if _key(n) else "other") if n.get("hash") else ""


def _key(n: Node) -> dict | None:
    m = re.fullmatch(r"\$(http|cookie|arg)_(\w+)", (n.get("hash") or [""])[0])
    return {"by": next(k for k, v in KEYED.items() if v == m[1]), "name": m[2].replace("_", "-") if m[1] == "http" else m[2]} if m else None


def key_var(by: str, name: str) -> str:
    """The variable of nginx with a value of the request."""
    need(by in KEYED, "choose a header, a cookie or a parameter")
    need(re.fullmatch(r"[A-Za-z0-9-]{1,60}" if by == "header" else r"\w{1,60}", name, re.A), "the name of a header, a cookie or a parameter has letters, digits and dashes")
    return f"${KEYED[by]}_" + (name.lower().replace("-", "_") if by == "header" else name)


# ---- persistence: how a visitor stays on one server

def net_var(v4, v6) -> str:
    return "$binary_remote_addr" if (v4, v6) == (32, 128) else f"$lb_net_{v4}_{v6}"


def net_maps(text: str) -> str:
    """Parts of addresses that the text uses. They are made from whole bytes of an address."""
    t = ""
    for a, b in sorted({(int(x), int(y)) for x, y in re.findall(r"\$lb_net_(\d+)_(\d+)", text)}):
        t += f"map $binary_remote_addr $lb_net_{a}_{b} {{\n    default $binary_remote_addr;\n"
        t += (f'    "~(?s)^(?<lb_part>.{{{a // 8}}}).{{{4 - a // 8}}}\\z" $lb_part;\n' if a < 32 else "") + (f'    "~(?s)^(?<lb_part>.{{{b // 8}}}).{{{16 - b // 8}}}\\z" $lb_part;\n' if b < 128 else "") + "}\n"
    return t


def _keep(n: Node) -> dict:
    a = n.get("sticky")
    if not a:
        return {"type": ""}
    o = {k: v for k, e, v in (x.partition("=") for x in a[1:]) if e}
    if a[0] == "cookie" and len(a) > 1:
        return {"type": "cookie", "name": a[1], "time": o.get("expires", ""), "domain": o.get("domain", ""), "path": o.get("path", "/"), "secure": "secure" in a, "httponly": "httponly" in a, "samesite": o.get("samesite", "")}
    if a[0] == "learn":
        z, _, size = o.get("zone", "").partition(":")
        k = {"time": o.get("timeout", "10m"), "table": size, "gen": int((re.search(r"\.(\d+)$", z) or [0, 0])[1])}
        c, l = o.get("create", ""), o.get("lookup", "")
        m = re.fullmatch(r"\$lb_net_(\d+)_(\d+)", c)
        if c == l and (m or c == "$binary_remote_addr"):
            return {"type": "addr", "v4": int(m[1]) if m else 32, "v6": int(m[2]) if m else 128, **k}
        if c == l == "$ssl_client_fingerprint":
            return {"type": "cert", **k}
        m = re.fullmatch(r"\$(http|arg)_(\w+)", c)
        if m and c == l:
            return {"type": "header" if m[1] == "http" else "arg", "name": m[2].replace("_", "-") if m[1] == "http" else m[2], **k}
        if c.startswith("$upstream_cookie_") and l == "$cookie_" + c[17:]:
            return {"type": "app", "name": c[17:], **k}
    return {"type": "other"}


def _keep_args(name: str, k: dict) -> list:
    """Arguments of the directive sticky from the settings of persistence."""
    t = str(k.get("type") or "")
    need(t in KEEPS, "unknown kind of persistence")
    time_, label = str(k.get("time") or ""), str(k.get("name") or "").strip()
    need(not time_ or time_ == "max" and t == "cookie" or model.TIME.fullmatch(time_) and int(re.match(r"\d+", time_)[0]), "the time is a number with s, m or h, for example 120s")
    if t == "cookie":
        need(re.fullmatch(r"[A-Za-z0-9_-]{1,40}", label), "the name of a cookie has letters, digits and dashes")
        d, p, ss = str(k.get("domain") or "").strip().lower(), str(k.get("path") or "/").strip(), str(k.get("samesite", "lax") or "")
        need(not d or model.NAME.fullmatch(d.lstrip(".")) and "*" not in d, f"{d} is not a host name")
        need(re.fullmatch(r"/[\w./~-]{0,200}", p), f"wrong path {p}")
        need(ss in ("", "lax", "strict", "none") and (ss != "none" or k.get("secure", True)), "a cookie for other sites must be only for encrypted connections")
        return ["cookie", label, *([f"expires={time_}"] if time_ else []), *([f"domain={d}"] if d else []), f"path={p}", *(x for x in ("secure", "httponly") if k.get(x, True)), *([f"samesite={ss}"] if ss else [])]
    if t == "addr":
        v4, v6 = _num(k.get("v4") or 32, 8, 32, "the size of a network"), _num(k.get("v6") or 128, 48, 128, "the size of a network")
        need(v4 in MASKS["v4"] and v6 in MASKS["v6"], "unknown size of a network")
        c = l = net_var(v4, v6)
    elif t == "cert":
        c = l = "$ssl_client_fingerprint"
    elif t == "app":
        need(re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", label), "enter the name of the cookie that the application uses")
        c, l = "$upstream_cookie_" + label, "$cookie_" + label
    else:
        c = l = key_var(t, label)
    size, gen = str(k.get("table") or "1m"), _num(k.get("gen") or 0, 0, 10 ** 6, "the number")
    need(re.fullmatch(r"\d{1,4}[km]", size), "unknown size of the memory")
    return ["learn", f"create={c}", f"lookup={l}", f"zone=keep_{name.replace('-', '_')}{f'.{gen}' if gen else ''}:{size}", f"timeout={time_ or '30m'}"]


# ---- what happens when a server does not answer

def again(d) -> dict:
    """Checked settings of repeating a request on another server. Empty: nginx does what it does by default."""
    if not d:
        return {}
    need(isinstance(d, dict), "wrong request")
    on = [x for x in AGAIN if x in (d.get("on") or [])]
    o = {"on": on, "tries": _num(d.get("tries") or 0, 0, 20, "the number of servers"), "unsafe": bool(d.get("unsafe")) and bool(on)}
    for k in ("time", "connect", "read"):
        o[k] = str(d.get(k) or "")
        need(not o[k] or model.TIME.fullmatch(o[k]), "the time is a number with s, m or h, for example 120s")
    return {} if o == {"on": ["error", "timeout"], "tries": 0, "unsafe": False, "time": "", "connect": "", "read": ""} else o


AGAIN_NAMES = ("proxy_next_upstream", "proxy_next_upstream_tries", "proxy_next_upstream_timeout", "proxy_connect_timeout", "proxy_read_timeout")


def again_text(name: str, o: dict) -> str:
    t = f"# GROUP {name}: what to do when its server fails - written by SSLProxyAdmin, set in Load balancing\n"
    t += "proxy_next_upstream " + (" ".join([*o["on"], *(["non_idempotent"] if o["unsafe"] else [])]) or "off") + ";\n"
    return t + "".join(f"{n} {v};\n" for n, v in (("proxy_next_upstream_tries", o["tries"]), ("proxy_next_upstream_timeout", o["time"]), ("proxy_connect_timeout", o["connect"]), ("proxy_read_timeout", o["read"])) if v)


def follow_sites(f: dict, was: dict | None = None) -> dict:
    """Files that belong to groups: parts of addresses for persistence, and what paths of sites do when a server of their group fails. `was`: virtual addresses before the change."""
    out = vip.follow(f, was or vip.read(f))
    f = {**f, **out}
    out.update(delivery.follow(f))
    if any("proxy_cache " in t and re.search(r"^\s*proxy_cache\s+spa;", t, re.M) for p, t in f.items() if p.startswith(CONF + "/")) and delivery.CACHE not in f:
        out[delivery.CACHE] = delivery.cache_text()
    if DEFAULT in f:
        out.update(delivery.quic(f, DEFAULT))
    gs = pools(f)
    t = net_maps("".join(v for p, v in f.items() if p.startswith(CONF + "/") and p != KEYS and "$lb_net_" in v))
    t = "# PARTS OF ADDRESSES for persistence of groups - made by SSLProxyAdmin, changes made here are lost\n" + t if t else None
    if t != f.get(KEYS):
        out[KEYS] = t
    texts = {f"{FAILS}{g['name']}.conf": again_text(g["name"], g["fail"]) for g in gs if g["fail"]}
    for p in {*texts, *(x for x in f if x.startswith(FAILS))}:
        if texts.get(p) != f.get(p):
            out[p] = texts.get(p)
    short = lambda p: p.split("/etc/nginx/", 1)[1]
    for p, v in f.items():
        if not p.startswith(CONF + "/") or "proxy_pass" not in v or not texts and "snippets/lb-" not in v:
            continue
        root = parse(v)
        for srv in root.all("server"):
            for n in srv.all("location"):
                m = re.match(r"https?://([^/:;$]+)", delivery.base(f, model.slug_of(p), (n.get("proxy_pass") or [""])[0]))
                q = f"{FAILS}{m[1]}.conf" if m else ""
                own = any(n.all(k) for k in AGAIN_NAMES) or any(x.args == ["snippets/proxy.conf"] for x in n.all("include"))
                want = short(q) if q in texts and not own else None
                have = [x for x in n.all("include") if x.args and x.args[0].startswith("snippets/lb-")]
                if [x.args[0] for x in have] != ([want] if want else []):
                    for x in have:
                        n.drop(x)
                    if want:
                        n.add("include", want, before=["proxy_pass"])
        if dump(root) != v:
            out[p] = dump(root)
    return out


def _elsewhere(more) -> set:
    """Groups that get a part of visitors or copies of requests."""
    return {r["group"] for r in (more or {}).get("rules") or []} | {(more or {}).get("mirror")} - {"", None}


def pools(files: dict) -> list[dict]:
    out, ps = [], ports(files)
    for p in sorted(files):
        if not p.startswith(CONF + "/") or not p.endswith(".conf") or "upstream" not in files[p] or delivery.routes_slug(p) or p == login.UPSTREAM:
            continue
        for n in parse(files[p]).block:
            if n.name == "upstream":
                x, keep = _extra(n), _keep(n)
                one = lambda k, n=n: (n.get(k) or [""])[0]
                sv, order = [_member(s) for s in n.all("server")], x.get("order") if isinstance(x.get("order"), dict) else {}
                for q in sv:
                    q["order"] = order.get(q["addr"], 1)
                try:
                    fail = again(x.get("fail"))
                except ModelError:
                    fail = {}
                out.append({"name": n.args[0], "file": p, "method": _method(n), "key": _key(n), "servers": sv, "least": int(x.get("least") or 0), "keep": keep, "fail": fail,
                            "keepalive": int(one("keepalive") or 0), "ka_idle": one("keepalive_timeout"), "ka_time": one("keepalive_time"), "ka_requests": int(one("keepalive_requests") or 0),
                            "monitor": _monitor(n), "src": x["src"] if isinstance(x.get("src"), str) else "", "ports": [x["id"] for x in ps if n.args[0] in port_groups(x)], "used": [s["names"][0] for s in model.sites(files) if any(re.match(r"https?://" + re.escape(n.args[0]) + r"(/|$)", l["target"]) or n.args[0] in _elsewhere(l.get("more")) for l in s["locations"])]})
    return out


def pool_save(files: dict, old: str | None, d: dict) -> dict:
    name = str(d.get("name") or "").strip().lower()
    need(ID.fullmatch(name), "the name of a group starts with a letter and has letters, digits and dashes")
    need("." not in name and name != "localhost", "the name of a group starts with a letter and has letters, digits and dashes")
    cur = {x["name"]: x for x in pools(files)}
    need(name == old or name not in cur, f"the group {name} already exists")
    p = cur[old]["file"] if old in cur else POOLS
    need(not old or old in cur, "this group does not exist any more")
    root = parse(files.get(p, ""))
    n = Node("upstream", [name], [], "\n" if root.block else "# GROUPS OF SERVERS - written by SSLProxyAdmin\n" if p not in files else "")
    n.tail = "\n"
    m = str(d.get("method") or "")
    was = next((x for x in root.block if x.name == "upstream" and x.args == [old]), None)
    n.add("zone", "pool_" + name.replace("-", "_"), "128k")
    if m == "other" and was:
        n.add("hash", *was.get("hash"))
    elif m == "key":
        k = d.get("key") or {}
        n.add("hash", key_var(str(k.get("by") or ""), str(k.get("name") or "").strip()), "consistent")
    else:
        need(m in METHODS, "unknown way of choosing a server")
        if METHODS[m]:
            n.add(*METHODS[m])
    keep = d.get("keep")
    if keep is None:                                             # short form
        keep = {"type": "cookie", "name": d["sticky"], "time": d.get("sticky_for")} if d.get("sticky") else {}
    need(isinstance(keep, dict), "wrong request")
    if keep.get("type") == "other" and was and was.get("sticky"):
        n.add("sticky", *was.get("sticky"))
    elif keep.get("type"):
        need(not METHODS.get(m, ()) or METHODS[m][0] not in ("ip_hash", "hash") and m != "key", "persistence works with in turn, least busy or random choice; the other ways calculate the server from every request")
        n.add("sticky", *_keep_args(name, keep))
    mon = monitor.clean(d["monitor"]) if d.get("monitor") else None
    l = [{**x, "addr": str(x.get("addr") or "").strip(), "down": bool(x.get("down")), "order": _num(x.get("order") or 1, 1, 9, "the order")} for x in d.get("servers") or []]
    least = _num(d.get("least") or 0, 0, 100, "the number of servers")
    if least:
        need(mon and mon["act"], "servers that work in order need checks that take broken servers out of use")
        need(not any(x.get("backup") for x in l), "use either backup servers or the order of servers, not both")
    bad = {x["addr"] for x in cur[old]["servers"] if x["out"]} if old in cur else set()
    _members(n, l, m, plan(l, bad, least) if mon and mon["act"] else {})
    src = str(d.get("src") or "")
    need(src in ("", "system") or src in vip.table(vip.read(files)), "choose a virtual address from the list")
    x = {"src": src, "fail": again(d.get("fail")), "least": least, "order": {s["addr"]: s["order"] for s in l if s["order"] != 1} if least else {}}
    x = {k: v for k, v in x.items() if v}
    if x:
        n.block[0].pre = "\n    #@ group " + json.dumps(x, ensure_ascii=True, sort_keys=True) + n.block[0].pre
    if mon:
        n.block[0].pre = f"\n    {monitor.kept(mon)}" + n.block[0].pre
    k = _num(d.get("keepalive") or 0, 0, 10000, "the number of connections")
    if k:
        n.add("keepalive", k)
        for a, b in (("ka_idle", "keepalive_timeout"), ("ka_time", "keepalive_time")):
            need(not d.get(a) or model.TIME.fullmatch(str(d[a])), "the time is a number with s, m or h, for example 120s")
            if d.get(a):
                n.add(b, d[a])
        if _num(d.get("ka_requests") or 0, 0, 10 ** 7, "the number of requests"):
            n.add("keepalive_requests", int(d["ka_requests"]))
    if was:
        n.pre = was.pre
        root.block[root.block.index(was)] = n
    else:
        root.block.append(n)
        root.tail = root.tail or "\n"
    out = {p: dump(root)}
    if old and old != name:                                      # sites that use it follow the new name
        for f, t in files.items():
            if f.startswith(CONF) and f != p:
                x = re.sub(r"(https?://)" + re.escape(old) + r"(?=[/;\s$])", r"\1" + name, t)
                if x != t:
                    out[f] = x
            elif f.startswith(STREAM + "/20-"):
                x = re.sub(r"\blb_" + re.escape(old) + r"(?![\w-])", "lb_" + name, t.replace(f'"group": "{old}"', f'"group": "{name}"'))
                if x != t:
                    out[f] = x
        out.update(delivery.routes_rename({**files, **out}, old, name))
    return {f: t for f, t in out.items() if files.get(f) != t}


def pool_delete(files: dict, name: str) -> dict:
    x = next((x for x in pools(files) if x["name"] == name), None)
    need(x, "this group does not exist any more")
    need(not x["used"] and not x["ports"], "the group is used by " + ", ".join(x["used"] + x["ports"]))
    root = parse(files[x["file"]])
    root.drop(next(n for n in root.block if n.name == "upstream" and n.args == [name]))
    return {x["file"]: dump(root)}


# ------------------------------------------------------------ published ports

LOG = "log_format  l4  '$remote_addr [$l4_cc] [$time_local] $server_port $protocol $status $bytes_sent $bytes_received $session_time up=$upstream_addr';"


def stream_common(files: dict, geo_module: bool, split=False) -> str:
    """Shared part of published ports: own networks, countries and blocked addresses are the same as for sites."""
    g = model.geo_read(files)
    geo = files.get(GEO, "")
    nets = re.search(r"^geo\s+\$trusted_net\s*\{.*?^\}", geo, re.S | re.M)
    cc = re.search(r"^map\s+\$geoip2_cc\s+\$geo_cc_ok\s*\{(.*?)^\}", geo, re.S | re.M)
    t = "# PUBLISHED PORTS, shared part - written by SSLProxyAdmin from the settings of countries\n"
    if geo_module:
        t += f"geoip2 {g['db']} {{\n    auto_reload 60m;\n    $l4_cc default=-- source=$remote_addr country iso_code;\n}}\n"
    else:
        t += "map $remote_addr $l4_cc { default --; }\n"
    t += (nets.group(0) if nets else "geo $trusted_net { default 0; }") + "\n"
    t += "map $l4_cc $l4_cc_ok {" + (cc.group(1) if cc and geo_module else " default 0; ") + "}\n"
    t += f"include {model.BLOCK};\n" if model.BLOCK in files else "geo $blocked_ip { default 0; }\nmap $trusted_net $pass_net { default $trusted_net; }\n"
    return t + f"""{"map $remote_addr $l4_v { ~: .v6; default .v4; }" + chr(10) if split else ""}limit_conn_zone $binary_remote_addr zone=l4_conn:10m;
{LOG}
access_log  /var/log/nginx/stream.log  l4;
upstream l4_refuse {{ server 127.0.0.1:{REFUSE}; }}
{"".join(f"upstream l4_refuse.v{v} {{ server 127.0.0.1:{REFUSE}; }}" + chr(10) for v in (4, 6)) if split else ""}server {{ listen 127.0.0.1:{REFUSE}; return ""; access_log off; }}
server {{ listen 127.0.0.1:{REFUSE} udp; return ""; access_log off; }}
"""


def ports(files: dict) -> list[dict]:
    """Everything is kept in the first line of the file, the rest is made from it."""
    out, c = [], around(files)
    for p in sorted(files):
        m = re.fullmatch(re.escape(STREAM) + r"/20-([\w-]+)\.conf(\.off)?", p)
        j = re.match(r"#@ (\{.*\})\n", files[p]) if m else None
        if j:
            d = json.loads(j.group(1))
            d.update(id=m.group(1), file=p, enabled=not m.group(2), edited=revoked.plain(_port_text(d, c)) != revoked.plain(files[p]))
            out.append(d)
    return out


PORT_KEYS = ("name", "note", "listen", "proto", "family", "kind", "group", "servers", "method", "routes", "access", "countries", "nets", "proxy_protocol", "tls_backend", "out", "timeout", "connect", "conn", "responses", "cert",
             "tls", "accept", "up", "down", "alive", "half", "tries", "tries_time", "requests", "verify", "verify_name", "nolog", "buffer", "rules", "vips", "src", "same", "hosts", "monitor")
ACCESS = ("own", "same", "allow", "block", "any", "nets")


def around(files: dict) -> dict:
    """What text of ports depends on besides their own settings."""
    gs = vip.of_groups(files)
    return {"v6": "listen [::]" in files.get(DEFAULT, ""), "vips": vip.read(files), "gsrc": gs, "ups": vip.upstreams(files) if gs or any(k in t[:t.find("\n")] for p, t in files.items() if p.startswith(STREAM + "/") for k in ('"src"', '"vips"')) else {}}


def port_groups(d: dict) -> set:
    """Names of groups from Load balancing that a port leads to."""
    return {x["group"] for x in [d, *d.get("routes", []), *(d.get("rules") or [])] if x.get("group")}


def port_servers(d: dict, groups: dict) -> list[dict]:
    """All servers behind a port, its own and those of its groups."""
    return [s for x in [d, *d.get("routes", []), *(d.get("rules") or [])] for s in (groups.get(x["group"], {}).get("servers", []) if x.get("group") else x.get("servers") or [])]


def stream_groups(files: dict) -> str | None:
    """Ports cannot see groups of sites, so nginx gets a copy of those that ports use."""
    ps = ports(files)
    use, both, t = set().union(*[port_groups(x) for x in ps]), set().union(*[port_groups(x) for x in ps if x.get("same")]), ""
    for g in pools(files) if use else []:
        if g["name"] in use:
            n = Node("upstream", ["lb_" + g["name"]], [], "\n")
            n.tail = "\n"
            n.add("zone", "lb_" + g["name"], "64k")
            how = {"": (), **{k: METHODS[k] for k in ("least_conn", "random", "chance")}}.get(g["method"], METHODS["hash"])
            m = g["method"]
            if g["keep"]["type"] == "addr" and not any(s["backup"] for s in g["servers"]):
                how, m = ("hash", net_var(g["keep"]["v4"], g["keep"]["v6"]), "consistent"), "hash"
            if how:
                n.add(*how)
            _members(n, [{**s, "down": s["down"] or s["drain"], "drain": False} for s in g["servers"]], m, {s["addr"]: k for s in g["servers"] for k in NOTES if s[k]})
            t += n.text() + "\n"
            if g["name"] in both:
                t += "".join(x.text() + "\n" for x in halves(n))
    return "# GROUPS OF SERVERS FOR PUBLISHED PORTS - made by SSLProxyAdmin from conf.d, changes made here are lost\n" + net_maps(t) + t if t else None


def halves(n: Node) -> list[Node]:
    """The same group twice: only its IPv4 servers and only its IPv6 ones. A version without servers gets all of them."""
    out = []
    for v in ("4", "6"):
        x = parse(n.text()).block[0]
        x.pre, x.tail, name = "\n", "\n", f"{n.args[0]}.v{v}"
        x.set(name)
        if x.get("zone"):
            x.all("zone")[0].set(name, *x.get("zone")[1:])
        sv = x.all("server")
        mine = [s for s in sv if vip.family(s.args[0], {}) == v]
        for s in sv if mine else []:
            if s not in mine:
                x.drop(s)
        if mine and all("backup" in s.args for s in mine):       # nobody is left to stand in for
            for s in mine:
                s.set(*(a for a in s.args if a != "backup"))
        out.append(x)
    return out


def _port_text(d: dict, c: dict) -> str:
    v6 = c["v6"]
    i = "l4_" + re.sub(r"[^a-z0-9]", "_", d["name"])
    sl = lambda l: "".join(x.text() for x in l)
    groups: dict = {}

    def group(name, servers):
        n = Node("upstream", [name], [], "\n")
        n.tail = "\n"
        m = d.get("method") or ""
        n.add("zone", name, "64k")
        if METHODS[m]:
            n.add(*METHODS[m])
        _members(n, servers, m)
        groups[name] = n
    if d.get("servers") and not d.get("group"):
        group(i, d["servers"])
    t = "#@ " + json.dumps({k: d[k] for k in PORT_KEYS if k in d}, ensure_ascii=False, sort_keys=True) + f"\n# {d['name']}: written by SSLProxyAdmin, changes made here are lost when the port is saved again"
    target = "lb_" + d["group"] if d.get("group") else i if d.get("servers") else "l4_refuse"
    maps = ""
    if d["kind"] == "sni":
        maps += f"\nmap $ssl_preread_server_name ${i}_to {{\n    hostnames;\n    default  {target};\n"
        for k, r in enumerate(d["routes"]):
            if not r.get("group"):
                group(f"{i}_{k + 1}", r["servers"])
            maps += "".join(f"    {n:<30} {'lb_' + r['group'] if r.get('group') else f'{i}_{k + 1}'};\n" for n in r["names"])
        maps += "}"
        target = f"${i}_to"
    if d.get("rules"):
        maps += "\n" + delivery.rules_text(f"{i}_who", d["rules"], target, True).rstrip("\n")
        target = f"${i}_who"
    a = d["access"]
    if a in ("allow", "block"):
        ok = a == "allow"
        maps += f"\nmap $l4_cc ${i}_cc {{\n    default  {0 if ok else 1};\n" + "".join(f"    {c}       {1 if ok else 0};\n" for c in d["countries"]) + "}"
    if a == "nets":
        maps += f"\ngeo ${i}_net {{\n    default                      0;\n" + "".join(f"    {n:<28} 1;\n" for n in d["nets"]) + "}"
    var = {"own": "$trusted_net", "same": "$pass_net$l4_cc_ok", "allow": f"$pass_net${i}_cc", "block": f"$pass_net${i}_cc", "nets": f"${i}_net", "any": "1"}[a]
    target += "$l4_v" if d.get("same") else ""
    maps += f"\nmap \"$blocked_ip:{var}\" ${i}_go {{\n    default     l4_refuse;\n    \"~^.:.*1\"  {target};\n}}"
    leave, mine = {}, lambda g: vip.source(c["vips"], d.get("vips"), vip.prefer(d.get("src") or "", [g], c.get("gsrc") or {}))
    for n, l in [*((k, [x.args[0] for x in v.all("server")]) for k, v in groups.items()), *(("lb_" + g, c["ups"].get(g, [])) for g in sorted(port_groups(d)))]:
        own = mine(n[3:] if n.startswith("lb_") else "")
        if not own:
            continue
        fs = {x: vip.family(x, d.get("hosts") or {}) for x in l}
        for end, part in ((".v4", [x for x in l if fs[x] == "4"] or l), (".v6", [x for x in l if fs[x] == "6"] or l)) if d.get("same") else (("", l),):
            one = {fs[x] for x in part}                          # nginx has one address for the whole group
            if len(one) == 1 and one <= {"4", "6"} and own["v" + next(iter(one))]:
                leave[n + end] = own["v" + one.pop()]
    if leave:
        maps += f"\nmap ${i}_go ${i}_from {{\n    default  \"\";\n" + "".join(f"    {k}  {a};\n" for k, a in leave.items()) + "}"
    u = d["proto"] == "udp"
    s = Node("server", [], [], "\n")
    s.tail = "\n"
    tab, fam = vip.table(c["vips"]), d.get("family") or ""
    at = [a for i in d.get("vips") or [vip.MAIN] if i == vip.MAIN or i in tab for a in vip.hosts(i, tab.get(i), v6, fam)]
    for addr in dict.fromkeys(at or vip.hosts(vip.MAIN, None, v6, fam)):
        s.add("listen", addr + d["listen"], *(["udp"] if u else []), *(["ssl"] if d["kind"] == "tls" else []), *(["reuseport"] if u else []), *(["proxy_protocol"] if d.get("accept") else []), *(["so_keepalive=on"] if d.get("alive") and not u else []))
    for n in d.get("accept") or []:
        s.add("set_real_ip_from", n)
    if d["kind"] == "tls":
        s.add("ssl_certificate", d["cert"][0])
        s.add("ssl_certificate_key", d["cert"][1])
        o = d.get("tls") or {}
        s.add("ssl_protocols", *(o.get("protocols") or "TLSv1.2 TLSv1.3").split())
        if o.get("ciphers"):
            s.add("ssl_ciphers", o["ciphers"])
            s.add("ssl_prefer_server_ciphers", "on")
        if o.get("alpn"):
            s.add("ssl_alpn", *o["alpn"].split())
        if o.get("ca"):
            s.add("ssl_client_certificate", o["ca"])
            s.add("ssl_verify_client", "on")
            s.add("ssl_verify_depth", 3)
        s.add("ssl_session_cache", f"shared:{'tls' + i if d.get('servers') and not d.get('group') else i}:1m" if (d.get("tls") or {}).get("ca") else "shared:L4TLS:5m")
    if d["kind"] == "sni":
        s.add("ssl_preread", "on")
    if d.get("conn"):
        s.add("limit_conn", "l4_conn", d["conn"])
    s.add("proxy_connect_timeout", d.get("connect") or "5s")
    s.add("proxy_timeout", d.get("timeout") or ("30s" if u else "1h"))
    if d.get("tls_backend"):
        s.add("proxy_ssl", "on")
        for k, v in (d.get("out") or {}).items():
            if v:
                s.add(model.OUT_TLS[k], *v.split())
        if d.get("verify"):
            s.add("proxy_ssl_verify", "on")
            s.add("proxy_ssl_verify_depth", 3)
            s.add("proxy_ssl_trusted_certificate", model.CA_BUNDLE)
        if d.get("verify_name"):
            s.add("proxy_ssl_name", d["verify_name"])
            s.add("proxy_ssl_server_name", "on")
    if d.get("proxy_protocol"):
        s.add("proxy_protocol", "on")
    for k, n in (("up", "proxy_upload_rate"), ("down", "proxy_download_rate"), ("tries_time", "proxy_next_upstream_timeout"), ("buffer", "proxy_buffer_size"), ("requests", "proxy_requests")):
        if d.get(k):
            s.add(n, d[k])
    if d.get("tries"):
        s.add("proxy_next_upstream", "off") if d["tries"] == 1 else s.add("proxy_next_upstream_tries", d["tries"])
    for k, n in (("alive", "proxy_socket_keepalive"), ("half", "proxy_half_close")):
        if d.get(k):
            s.add(n, "on")
    if d.get("nolog"):
        s.add("access_log", "off")
    if u and d.get("responses") not in (None, ""):
        s.add("proxy_responses", d["responses"])
    if leave:
        s.add("proxy_bind", f"${i}_from")
    s.add("proxy_pass", f"${i}_go")
    if d.get("same"):
        groups.update({n.args[0]: n for g in list(groups.values()) for n in halves(g)})
    return t + sl(groups.values()) + maps + s.text() + "\n"


def port_list(s: str) -> range:
    a, _, b = s.partition("-")
    return range(int(a), int(b or a) + 1)


TAKEN = {22: "SSH", 80: "http", 443: "https", 8446: "acme-agent", 8447: "SSLProxyAdmin", 8448: "SSLProxyAdmin", 8080: "nginx", REFUSE: "nginx"}


def port_save(files: dict, old: str | None, d: dict, geo_module: bool) -> dict:
    name = str(d.get("name") or "").strip().lower()
    need(ID.fullmatch(name), "the name starts with a letter and has letters, digits and dashes")
    have = {x["id"]: x for x in ports(files)}
    need(not old or old in have, "this port does not exist any more")
    need(name == old or name not in have, f"the name {name} is already used")
    l = str(d.get("listen") or "").replace(" ", "")
    m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", l)
    need(m and 0 < int(m.group(1)) <= int(m.group(2) or m.group(1)) < 65536 and int(m.group(2) or m.group(1)) - int(m.group(1)) < 1000, "enter a port or a range, for example 993 or 5000-5010")
    proto, kind = d.get("proto"), d.get("kind") or "plain"
    need(proto in ("tcp", "udp"), "choose TCP or UDP for a port")
    need(kind in ("plain", "tls", "sni") and (proto == "tcp" or kind == "plain"), "TLS works only with TCP")
    need(proto == "tcp" or 443 not in port_list(l) or not any(s["deliver"]["http3"] for s in model.sites(files)), "port 443 is used by HTTP/3 of websites")
    for p, who in TAKEN.items():
        need(proto == "udp" or p not in port_list(l), f"port {p} is used by {who}")
    fam = str(d.get("family") or "")
    need(fam in ("", "4", "6"), "choose IPv4, IPv6 or both")
    vips = vip.chosen(files, d.get("vips"))
    tab, src = vip.table(vip.read(files)), str(d.get("src") or "")
    need(src in ("", "system") or src in tab, "choose a virtual address from the list")
    places = lambda q: {(i, h[:1] == "[") for i in q.get("vips") or [vip.MAIN] for h in vip.hosts(i, tab.get(i), True, q.get("family") or "")}
    need(places({"vips": vips, "family": fam}), f"none of the chosen addresses has IPv{fam}")
    half = None                                                  # a port for both that leaves one version to the new one
    for x in have.values():
        if x["id"] == old or x["proto"] != proto or not set(port_list(x["listen"])) & set(port_list(l)):
            continue
        if not places(x) & places({"vips": vips, "family": fam}):
            need(proto == "udp" or not (d.get("alive") or x.get("alive")) or vip.MAIN not in [*vips, *(x.get("vips") or [vip.MAIN])] or fam and x.get("family") and fam != x["family"], f"checks of idle connections do not work when {x['name']} has the same port on another address")
            continue
        need(fam and not x.get("family") and x["listen"] == l and d.get("split") and (x.get("vips") or [vip.MAIN]) == vips, f"the port is already published as {x['name']}")
        need(not x["edited"], f"the file of the port {x['name']} was changed by hand, save that port first")
        half = {**x, "family": "4" if fam == "6" else "6"}
    a = d.get("access") or "own"
    need(a in ACCESS, "choose who may connect")
    need(geo_module or a not in ("same", "allow", "block"), "countries of ports need a module that is added by the update of nginx and the WAF")
    cs = sorted({str(c).upper() for c in d.get("countries") or []})
    need(all(re.fullmatch("[A-Z]{2}", c) for c in cs) and (cs or a not in ("allow", "block")), "choose at least one country")
    nets = [network(x) for x in d.get("nets") or [] if str(x).strip()]
    need(nets or a != "nets", "enter at least one network")
    need(a != "nets" or not fam or any((":" in n) == (fam == "6") for n in nets), f"enter at least one network of IPv{fam}")
    sv = lambda q: [{**s, "addr": with_port(s["addr"], l if l.isdigit() else "")} for s in q or [] if str(s.get("addr") or "").strip()]
    names, out = {x["name"] for x in pools(files)}, {}

    def lead(q, what):
        """Where a port leads: a group of Load balancing, one server, or one server over IPv4 and one over IPv6. More servers become a new group."""
        g, l = str(q.get("group") or ""), sv(q.get("servers"))
        if not g and len(l) > 1 and not (q is d and kind != "sni" and d.get("same") and not fam and pair(l)):
            g = next(x for x in [what[:36], *(f"{what[:36]}-{k}" for k in range(2, 99))] if x not in names)
            names.add(g)
            m = str(d.get("method") or "")
            out.update(pool_save({**files, **out}, None, {"name": g, "servers": l, "method": m if m in METHODS else "", "monitor": d.get("monitor")}))
        need(not g or g in names, "this group does not exist any more")
        return {"group": g, "servers": []} if g else {"servers": l}
    for k in ("timeout", "connect"):
        need(not d.get(k) or model.TIME.fullmatch(str(d[k])), "the time is a number with s, m or h, for example 120s")
    routes = []
    if kind == "sni":
        seen: set = set()
        for r in d.get("routes") or []:
            ns = model._names(r.get("names"))
            need(not seen & set(ns), "a name is there twice")
            seen |= set(ns)
            routes.append({"names": ns, **lead(r, name)})
            need(routes[-1].get("group") or routes[-1]["servers"], "choose a server or a group")
        need(routes, "add at least one name")
    o = {"name": name, "note": note(d.get("note")), "listen": l, "proto": proto, "kind": kind, **lead(d, name), "method": "", "routes": routes, "access": a, "countries": cs, "nets": nets,
         "proxy_protocol": bool(d.get("proxy_protocol")), "tls_backend": bool(d.get("tls_backend")) and proto == "tcp" and kind != "sni", "timeout": str(d.get("timeout") or ""), "connect": str(d.get("connect") or ""),
         "conn": _num(d.get("conn") or 0, 0, 100000, "the number of connections"), "responses": _num(d["responses"], 0, 100000, "the number of answers") if proto == "udp" and d.get("responses") not in (None, "") else ""}
    o.update(_more(d, o, names))
    if d.get("monitor") and port_servers(o, {}):                 # a group has its own in Load balancing
        o["monitor"] = monitor.watch(d["monitor"])
    if fam:
        o["family"] = fam
    if vips != [vip.MAIN]:
        o["vips"] = vips
    if src:
        o["src"] = src
    if d.get("same") and not fam and (kind == "sni" or o.get("group") or o.get("rules") or len(o["servers"]) > 1):
        o["same"] = True
    _hosts(o, {**files, **out}, routes)
    need(o.get("group") or o["servers"] or kind == "sni", "choose a server or a group")
    if o["tls_backend"] and any((d.get("out") or {}).values()):
        x = Node("server", [], [])
        model.out_tls_write(x, d["out"], "")
        o["out"] = {k: v for k, v in model.out_tls(x).items() if v}
    if kind == "tls":
        t, own = model.tls_read(files), d.get("tls") if isinstance(d.get("tls"), dict) else {}
        x = {k: str(own.get(k) or "").strip() for k in ("cert", "key", "protocols", "ciphers", "alpn", "ca")}
        need(all(not x[k] or model.CERT_FILE.fullmatch(x[k]) for k in ("cert", "key")) and bool(x["cert"]) == bool(x["key"]), "choose a certificate from the list")
        need(x["protocols"] in model.PROTOCOLS, "unknown versions of TLS")
        need(not x["ciphers"] or re.fullmatch(r"[A-Za-z0-9:+!@_-]{5,2000}", x["ciphers"]), "wrong list of ciphers")
        need(re.fullmatch(r"([a-z0-9./-]{1,30}( [a-z0-9./-]{1,30}){0,9})?", x["alpn"]), "names of protocols are divided by spaces, for example h2 http/1.1")
        need(not x["ca"] or model.CA_FILE.fullmatch(x["ca"]), "choose an authority from the list")
        o["cert"] = [x["cert"] or t["cert"], x["key"] or t["key"]]
        if any(x.values()):
            o["tls"] = {k: v for k, v in x.items() if v}
    out.update(stream_base(files, geo_module))
    if o.get("same") and "$l4_v" not in out[SCOMMON]:
        out[SCOMMON] = stream_common(files, geo_module, True)
    c = {**around({**files, **out}), "ups": vip.upstreams({**files, **out})}
    if half:
        out[half["file"]] = _port_text(half, c)
    if old and have[old]["file"]:
        out[have[old]["file"]] = None
    out[f"{STREAM}/20-{name}.conf" + ("" if d.get("enabled", True) else ".off")] = _port_text(o, c)
    return {p: t for p, t in out.items() if files.get(p) != t}


def _hosts(o: dict, files: dict, routes: list, known: dict | None = None) -> None:
    """nginx asks DNS only when it starts, so versions of IP of servers with a name are kept for choosing the source address."""
    t, gs, x = vip.read(files), vip.of_groups(files), {**o, "routes": routes}
    o.pop("hosts", None)
    if not any(vip.source(t, o.get("vips"), vip.prefer(o.get("src") or "", [g], gs)) for g in ["", *port_groups(x)]):
        return
    ups = vip.upstreams(files)
    l = {re.sub(r":\d+$", "", s) for s in [*(s["addr"] for s in port_servers(x, {})), *(s for g in port_groups(x) for s in ups.get(g, []))] if s[0] != "[" and not re.fullmatch(r"[\d.]+:\d+", s)}
    if l:
        o["hosts"] = {h: (known or {}).get(h) or vip.resolve(h) for h in sorted(l)}


def _more(d: dict, o: dict, have: set) -> dict:
    """Settings that most ports do not need. Only those that are used are kept."""
    tcp = o["proto"] == "tcp"
    x = {k: delivery._size(d.get(k)) for k in ("up", "down", "buffer")}
    x["accept"] = [network(a) for a in d.get("accept") or [] if str(a).strip()] if tcp else []
    x.update({k: bool(d.get(k)) for k in ("alive", "nolog")}, half=bool(d.get("half")) and tcp, tries=_num(d.get("tries") or 0, 0, 100, "the number of servers"), tries_time=delivery._time(d.get("tries_time")))
    x["requests"] = 0 if tcp else _num(d.get("requests") or 0, 0, 100000, "the number of packets")
    if o["tls_backend"]:
        x["verify"], x["verify_name"] = bool(d.get("verify")), str(d.get("verify_name") or "").strip().lower()
        need(not x["verify_name"] or NAME.fullmatch(x["verify_name"]) and "*" not in x["verify_name"], f"{x['verify_name']} is not a host name")
        need(not x["verify"] or x["verify_name"], "enter the name that is in the certificate of the server")
    x["rules"] = delivery.rules_clean(d.get("rules"), have, True)
    need(not x["rules"] or o["kind"] != "sni", "rules cannot be used together with choosing by name")
    return {k: v for k, v in x.items() if v}


def stream_base(files: dict, geo_module: bool) -> dict:
    """The block stream in nginx.conf and the shared part."""
    out = {SCOMMON: stream_common(files, geo_module, "$l4_v" in files.get(SCOMMON, ""))}
    root = parse(files[MAIN])
    s = _find(root, "stream")
    if not s:
        s = Node("stream", [], [], "\n\n")
        s.tail = "\n"
        root.block.append(s)
    if [STREAM + "/*.conf"] not in [n.args for n in s.all("include")]:
        s.add("include", STREAM + "/*.conf")
    mod = "modules/ngx_stream_geoip2_module.so"
    if geo_module and [mod] not in [n.args for n in root.all("load_module")]:
        n = Node("load_module", [mod], None, "\n")
        at = [k for k, x in enumerate(root.block) if x.name == "load_module"]
        root.block.insert(at[-1] + 1 if at else 0, n)
    out[MAIN] = dump(root)
    return out


def follow(files: dict, ch: dict) -> dict:
    """Published ports use the same networks, countries and certificate as sites: they change together."""
    f = {k: v for k, v in {**files, **ch}.items() if v is not None}
    out = {**ch, **follow_sites(f, vip.read(files))}
    if SCOMMON not in f:
        return out
    c = around(f)
    for x in ports(files):                                       # addresses and servers of groups are in texts of ports
        if not x["edited"] and x["file"] not in ch and x["file"] in f and (x.get("vips") or x.get("src") or port_groups(x) & ({*c["gsrc"]} | {*vip.of_groups(files)})):
            if port_groups(x) & {*c["gsrc"]}:
                _hosts(x, f, x.get("routes") or [], x.get("hosts"))
            t = _port_text(x, c)
            if t != f[x["file"]]:
                f[x["file"]] = out[x["file"]] = t
    new = stream_common(f, "geoip2 " in f[SCOMMON], "$l4_v" in f[SCOMMON])
    if new != f[SCOMMON]:
        out[SCOMMON] = new
    new = stream_groups(f)
    if new != f.get(GROUPS):
        out[GROUPS] = new
    return out


def pair(l: list[dict]) -> bool:
    """One server over IPv4 and one over IPv6: a dual service, nothing is balanced."""
    return len(l) == 2 and {vip.family(s["addr"], {}) for s in l} == {"4", "6"} and not any(s.get("down") or s.get("backup") or s.get("drain") for s in l)


def dual(files: dict) -> dict[str, str]:
    """{port: group}: groups that only hold the two addresses of one dual service."""
    gs, out = {g["name"]: g for g in pools(files)}, {}
    for x in ports(files):
        g = gs.get(x.get("group"))
        if g and x.get("same") and not x.get("family") and x["kind"] != "sni" and not x["edited"] and not g["used"] and g["ports"] == [x["name"]] and not g["monitor"] and pair(g["servers"]) and not any(r.get("group") == g["name"] for r in x.get("rules") or []):
            out[x["id"]] = g["name"]
    return out


def port_direct(files: dict, i: str, geo_module: bool) -> dict:
    """The two addresses move from the group to the port and the group is removed."""
    g = dual(files).get(i)
    need(g, "this port does not have a group only for its two addresses")
    x = next(x for x in ports(files) if x["id"] == i)
    sv = next(p for p in pools(files) if p["name"] == g)["servers"]
    out = port_save(files, i, {**x, "group": "", "servers": [{k: s.get(k) for k in ("addr", "weight", "max_fails", "fail_timeout", "max_conns", "down", "backup")} for s in sv]}, geo_module)
    return {**out, **pool_delete({k: v for k, v in {**files, **out}.items() if v is not None}, g)}


def port_join(files: dict, a: str, b: str, geo_module: bool) -> tuple[dict, str]:
    """One port from two that have the same number and protocol, one for IPv4 and one for IPv6."""
    have = {x["id"]: x for x in ports(files)}
    need(a in have and b in have, "this port does not exist any more")
    x, y = sorted((have[a], have[b]), key=lambda p: p.get("family") or "")
    need((x.get("family"), y.get("family")) == ("4", "6") and x["listen"] == y["listen"] and x["proto"] == y["proto"] and x["enabled"] and y["enabled"] and not x["edited"] and not y["edited"], "only two ports with the same number can be joined, one for IPv4 and one for IPv6")
    same = lambda p: {k: v for k, v in p.items() if k in PORT_KEYS and k not in ("name", "note", "family", "servers", "group", "nets", "access", "hosts", "same") and v not in (None, "", [], {}, False)}
    need(same(x) == same(y) and x["access"] == y["access"] and not x["routes"], "the two ports have different settings, make them the same first")
    name = re.sub(r"-?(ip)?v?4$", "", x["name"]) or x["name"]
    if name in have and name not in (a, b):
        name = x["name"]
    out, groups = {}, {g["name"]: g for g in pools(files)}
    mine = lambda p: groups[p["group"]]["servers"] if p.get("group") in groups else p["servers"]
    need(all(not p.get("group") or p["group"] in groups for p in (x, y)), "this group does not exist any more")
    o = {**{k: v for k, v in x.items() if k in PORT_KEYS}, "name": name, "note": x["note"] or y["note"], "family": "", "same": True, "enabled": True, "nets": [*x["nets"], *(n for n in y["nets"] if n not in x["nets"])]}
    if x.get("group") != y.get("group") or not x.get("group"):   # servers of both, each version of IP uses its own
        l = [{k: s.get(k) for k in ("addr", "weight", "max_fails", "fail_timeout", "max_conns", "down", "backup")} for s in [*mine(x), *(s for s in mine(y) if s["addr"] not in {q["addr"] for q in mine(x)})]]
        need(all(vip.family(s["addr"], {}) == v for v, p in (("4", x), ("6", y)) for s in mine(p)), "every port must lead to servers of its own version of IP")
        g = groups.get(x.get("group")) or groups.get(y.get("group"))
        if pair(l) and not (g and g["monitor"]):
            o.update(group="", servers=l)
            l = []
    else:
        l = []
    if l:
        free = next(n for n in [name[:36], *(f"{name[:36]}-{k}" for k in range(2, 99))] if n not in groups)
        out.update(pool_save(files, None, {"name": free, "servers": l, "method": g["method"] if g and g["method"] in METHODS else "", "monitor": g and g["monitor"]}))
        o.update(group=free, servers=[])
    rest = {p: t for p, t in files.items() if p not in (x["file"], y["file"])}
    out.update(port_save({**rest, **out}, None, o, geo_module))
    out.update({p: None for p in (x["file"], y["file"]) if p not in out})
    return out, name


def adopt(new: dict, files: dict, theirs: dict) -> dict:
    """Services from another server without the virtual addresses that they used there."""
    t = vip.read(theirs)
    if not t["l"] or vip.FILE in new:
        return {}
    out, have, c = vip.adopt({**new, vip.FILE: files.get(vip.FILE, ""), DEFAULT: files.get(DEFAULT, "")}, t), vip.table(vip.read(files)), around(files)
    for x in ports(new):
        if {*x.get("vips", []), x.get("src") or "system"} - {vip.MAIN, "system", *have}:
            x["vips"] = [i for i in x.get("vips", []) if i in have or i == vip.MAIN] or [vip.MAIN]
            x["src"] = x.get("src") if x.get("src") in have else ""
            out[x["file"]] = _port_text({k: v for k, v in x.items() if k in PORT_KEYS and v is not None and not (k == "vips" and v == [vip.MAIN] or k == "src" and not v)}, c)
    return out


def port_delete(files: dict, i: str) -> dict:
    x = next((x for x in ports(files) if x["id"] == i), None)
    need(x, "this port does not exist any more")
    return {x["file"]: None}


# ------------------------------------------------------------ Diffie-Hellman

DHE = model.DHE


def dh_set(files: dict, name: str, site: str | None = None) -> dict:
    """Uses parameters for all sites or one. Empty name: they are not used. Ciphers of the same family are switched with them."""
    need(not name or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", name), "wrong name of parameters")
    v = f"{DH}/{name}.pem"
    if site:
        s = next((s for s in model.sites(files) if s["id"] == site), None)
        need(s, "the site does not exist any more")
        root = parse(files[s["file"]])
        n = [n for n in root.block if n.name == "server"][s["index"]]
        model.site_tls_write(files, n, {"dh": v if name else ""})
        return {p: t for p, t in {s["file"]: dump(root)}.items() if files.get(p) != t}
    else:
        root = parse(files[model.TLS])
        root.put("ssl_dhparam", v, after=["ssl_ciphers"]) if name else root.remove("ssl_dhparam")
        out = {model.TLS: dump(root)}
    f = {**files, **out}
    used = bool(name) or any("ssl_dhparam" in t and "ssl_ciphers" not in t for p, t in f.items() if p.startswith(CONF) and p != model.TLS)
    root = parse(f[model.TLS])
    c = [x for x in (root.get("ssl_ciphers") or [model.CIPHERS])[0].split(":") if not x.startswith("DHE-")]
    root.put("ssl_ciphers", ":".join(c + (DHE.split(":") if used else [])))
    f[model.TLS] = out[model.TLS] = dump(root)
    return {p: t for p, t in out.items() if files.get(p) != t}


def dh_sites(files: dict, name: str, sites) -> dict:
    """Exactly these sites have parameters `name` of their own; those that had them before go back to the common ones."""
    need(name and isinstance(sites, list), "wrong name of parameters")
    f, out = dict(files), {}
    all_ = {s["id"]: s for s in model.sites(files) if not s["admin"]}
    need(set(sites) <= set(all_), "the site does not exist any more")
    for i, s in all_.items():
        has = s["tls"]["dh"] == f"{DH}/{name}.pem"
        if (i in sites) != has:
            ch = dh_set(f, name if i in sites else "", i)
            f.update(ch)
            out.update(ch)
    return out


def dh_used(files: dict) -> dict:
    o: dict = {}
    for p, t in files.items():
        for m in re.finditer(r"(?m)^\s*ssl_dhparam\s+" + re.escape(DH) + r"/([\w-]+)\.pem;", t) if p.startswith(CONF) else ():
            o.setdefault(m.group(1), []).append("*" if p == model.TLS else model.slug_of(p))
    return o


# ------------------------------------------------- settings of the whole nginx

# key: (block, directive, kind, lowest, highest or choices)
OPTIONS = {
    "worker_processes": ("", "auto"), "worker_rlimit_nofile": ("", "int", 1024, 10000000), "worker_shutdown_timeout": ("", "time"), "worker_connections": ("events", "int", 64, 1000000), "multi_accept": ("events", "flag"),
    "keepalive_timeout": ("http", "time"), "keepalive_requests": ("http", "int", 1, 1000000), "client_header_timeout": ("http", "time"), "client_body_timeout": ("http", "time"), "send_timeout": ("http", "time"), "reset_timedout_connection": ("http", "flag"),
    "client_max_body_size": ("http", "size"), "client_body_buffer_size": ("http", "size"), "client_header_buffer_size": ("http", "size"), "large_client_header_buffers": ("http", "text"),
    "http2_max_concurrent_streams": ("http", "int", 1, 10000), "server_tokens": ("http", "flag"), "server_names_hash_bucket_size": ("http", "int", 32, 1024), "types_hash_max_size": ("http", "int", 512, 65536),
    "sendfile": ("http", "flag"), "tcp_nopush": ("http", "flag"), "tcp_nodelay": ("http", "flag"), "aio": ("http", "choice", ("off", "on", "threads")), "open_file_cache": ("http", "text"),
    "gzip": ("http", "flag"), "gzip_comp_level": ("http", "int", 1, 9), "gzip_min_length": ("http", "int", 0, 10000000), "gzip_types": ("http", "text"), "gzip_proxied": ("http", "text"), "gzip_vary": ("http", "flag"),
    "proxy_connect_timeout": ("http", "time"), "proxy_send_timeout": ("http", "time"), "proxy_read_timeout": ("http", "time"), "proxy_next_upstream": ("http", "text"), "proxy_next_upstream_tries": ("http", "int", 0, 100), "proxy_next_upstream_timeout": ("http", "time"),
    "proxy_buffer_size": ("http", "size"), "proxy_buffers": ("http", "text"), "proxy_max_temp_file_size": ("http", "size"), "proxy_socket_keepalive": ("http", "flag"),
    "resolver": ("http", "text"), "resolver_timeout": ("http", "time"), "error_log_level": ("", "choice", ("debug", "info", "notice", "warn", "error", "crit")),
}


def options_read(files: dict) -> dict:
    root = parse(files[MAIN])
    b = {"": root, "events": _find(root, "events"), "http": _find(root, "http")}
    o = {k: " ".join(b[v[0]].get(k) or []) if k != "error_log_level" and b[v[0]] else "" for k, v in OPTIONS.items()}
    o["error_log_level"] = (root.get("error_log") or ["", "error"])[1:][0] if len(root.get("error_log") or []) > 1 else "error"
    return {"values": o, "kinds": {k: [v[0], v[1], *([list(v[2])] if v[1] == "choice" else v[2:])] for k, v in OPTIONS.items()}}


def options_write(files: dict, d: dict) -> dict:
    root = parse(files[MAIN])
    b = {"": root, "events": _find(root, "events"), "http": _find(root, "http")}
    for k, v in d.items():
        need(k in OPTIONS, "unknown setting")
        o, v = OPTIONS[k], str(v).strip()
        n = b[o[0]]
        need(n is not None, f"the block {o[0]} was not found in {MAIN}")
        if k == "error_log_level":
            need(v in o[2], f"wrong value of {k}")
            e = root.get("error_log") or ["/var/log/nginx/error.log"]
            root.put("error_log", e[0], v)
            continue
        if not v:
            n.remove(k)
            continue
        kind = o[1]
        ok = {"int": lambda: v.isdigit() and o[2] <= int(v) <= o[3], "time": lambda: model.TIME.fullmatch(v), "size": lambda: model.SIZE.fullmatch(v) or v == "0", "flag": lambda: v in ("on", "off"),
              "choice": lambda: v in o[2], "auto": lambda: v == "auto" or v.isdigit() and 0 < int(v) < 1025, "text": lambda: len(v) < 1000 and not re.search(r"[;{}\"'\\\x00-\x1f]", v)}[kind]()
        need(ok, f"wrong value of {k}")
        n.put(k, *v.split())
    t = dump(root)
    return {MAIN: t} if t != files[MAIN] else {}


# -------------------------------------------------------------- tree of a file

def tree(text: str) -> list:
    def one(n):
        o = {"n": n.name, "a": " ".join(n.raw)}
        c = "\n".join(x.strip()[1:].strip() for x in n.pre.split("\n")[1 if "\n" in n.pre else 0:] if x.strip().startswith("#"))
        if c:
            o["c"] = c
        if n.block is not None:
            o["b"] = [one(x) for x in n.block]
        return o
    return [one(n) for n in parse(text).block]


def tree_edit(text: str, op: dict) -> str:
    """op: {do: set|add|del|move|off, at: [indexes], name, args, block, to}."""
    root = parse(text)
    at = [int(x) for x in op["at"]]
    up = root
    for i in at[:-1]:
        need(up.block is not None and 0 <= i < len(up.block), "the file was changed in the meantime, load the page again")
        up = up.block[i]
    i, do = at[-1], op["do"]
    need(up.block is not None and 0 <= i <= len(up.block) and (i < len(up.block) or do == "add"), "the file was changed in the meantime, load the page again")
    if do in ("set", "add"):
        name, args = str(op.get("name") or "").strip(), str(op.get("args") or "").strip()
        need(re.fullmatch(r"[A-Za-z0-9_.*$/~+-]{1,200}|\"[^\"]*\"|'[^']*'", name), "wrong name of a directive")
        blk = bool(op.get("block"))
        x = parse(f"{name} {args}" + (" {}" if blk else ";")).block
        need(len(x) == 1 and (x[0].block is not None) == blk, "write only values, without a semicolon or braces")
        if do == "set":
            n = up.block[i]
            n.name, n.raw = x[0].name, x[0].raw
            n._head()
        else:
            ind = "" if up is root else up.indent()
            n = Node(x[0].name, x[0].raw, [] if blk else None, "\n" + ind if up is not root or i else "")
            if blk:
                n.tail = "\n" + ind
            if i < len(up.block) and not up.block[i].pre.startswith("\n"):
                up.block[i].pre = "\n" + up.block[i].pre
            up.block.insert(i, n)
            if up is root and not root.tail.endswith("\n"):
                root.tail += "\n"
    elif do == "del":
        up.drop(up.block[i])
    elif do == "move":
        j = int(op["to"])
        need(0 <= j < len(up.block), "it cannot be moved there")
        up.block.insert(j, up.block.pop(i))
        for k, n in enumerate(up.block):
            if k and "\n" not in n.pre:
                n.pre = "\n" + n.pre
    else:
        raise ModelError("unknown action")
    return dump(root)


# -------------------------------------------------------- protection of a site

CSP = {"strict": "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self' wss:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'",
       "compatible": "default-src 'self' https: data: blob: 'unsafe-inline' 'unsafe-eval'; connect-src 'self' https: wss:; frame-ancestors 'self'; base-uri 'self'; object-src 'none'", "frame": "frame-ancestors 'self'; base-uri 'self'; object-src 'none'"}
HEADERS = {"frame": ("X-Frame-Options", ("SAMEORIGIN", "DENY")), "permissions": ("Permissions-Policy", None), "coop": ("Cross-Origin-Opener-Policy", ("same-origin", "same-origin-allow-popups")), "corp": ("Cross-Origin-Resource-Policy", ("same-origin", "same-site", "cross-origin"))}
PERMISSIONS = "accelerometer=(), browsing-topics=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
HIDDEN = r"/\.(?:git|svn|hg|bzr|env|aws|ssh|ht|DS_Store|vscode|idea)|/(?:\.?composer|package-lock|docker-compose|phpinfo)[^/]*$|\.(?:bak|old|orig|swp|sql|log)$"


def _server(files, sid):
    s = next((s for s in model.sites(files) if s["id"] == sid and not s["admin"]), None)
    need(s, "the site does not exist any more")
    root = parse(files[s["file"]])
    return s, root, [n for n in root.block if n.name == "server"][s["index"]]


def guard_read(files: dict, sid: str) -> dict:
    """What is set for a site beyond the basic form."""
    s, _, n = _server(files, sid)
    h = {x.args[0].lower(): x for x in n.all("add_header") if len(x.args) > 1}
    csp = h.get("content-security-policy") or h.get("content-security-policy-report-only")
    return {"csp": csp.args[1] if csp else "", "csp_report": "content-security-policy-report-only" in h, **{k: h[v[0].lower()].args[1] if v[0].lower() in h else "" for k, v in HEADERS.items()},
            "cookies": n.get("proxy_cookie_flags") is not None, "hidden": any(x.raw and "git|svn" in x.raw[-1] for x in n.all("location")), "methods": ((_lim := next((x for x in n.all("if") if "$request_method" in " ".join(x.args)), None)) and re.sub(r"^.*\^\(|\)\$.*$", "", " ".join(_lim.args)).split("|")) or [],
            "nets": [x.args[0] for x in n.all("allow")], "dh": next((m.group(1) for m in [re.search(r"/([\w-]+)\.pem$", (n.get("ssl_dhparam") or [""])[0])] if m), ""), "http3": any("quic" in x.args for x in n.all("listen"))}


def guard_write(files: dict, sid: str, d: dict) -> dict:
    s, root, n = _server(files, sid)

    def header(name, v):
        l = [x for x in n.all("add_header") if x.args[:1] and x.args[0].lower() == name.lower()]
        if not v:
            for x in l:
                n.drop(x)
        elif l:
            l[0].set(name, v, "always")
        else:
            n.add("add_header", name, v, "always", after=["add_header", "include"])
        have = [x for x in n.all("proxy_hide_header") if x.args[0].lower() == name.lower()]
        if v and not have:                                       # the same header of the application would be there twice
            n.add("proxy_hide_header", name, after=["add_header"])
        elif not v:
            for x in have:
                n.drop(x)
    if "csp" in d:
        v = re.sub(r"\s+", " ", str(d["csp"] or "")).strip()
        need(len(v) < 4000 and "\\" not in v and '"' not in v and "$" not in v, "the policy of content has no quotes or backslashes")
        header("Content-Security-Policy", v if not d.get("csp_report") else "")
        header("Content-Security-Policy-Report-Only", v if d.get("csp_report") else "")
    for k, (name, ch) in HEADERS.items():
        if k in d:
            need(not d[k] or (d[k] in ch if ch else re.fullmatch(r"[a-z0-9=(),\s*\-]{1,1000}", d[k])), f"wrong value of {name}")
            header(name, d[k])
    if "cookies" in d:
        n.put("proxy_cookie_flags", "~", "secure", "httponly", "samesite=lax", after=["include"]) if d["cookies"] else n.remove("proxy_cookie_flags")
    if "hidden" in d:
        for x in [x for x in n.all("location") if x.raw and "git|svn" in x.raw[-1]]:
            n.drop(x)
        if d["hidden"]:
            x = n.add("location", "~*", HIDDEN, block=[], before=["location"])
            x.add("return", "404")
    if "methods" in d:
        for x in [x for x in n.all("if") if "$request_method" in " ".join(x.args)]:
            n.drop(x)
        ms = [str(m).upper() for m in d["methods"] or []]
        need(all(re.fullmatch(r"[A-Z]{3,12}", m) for m in ms), "unknown method")
        if ms:
            x = Node("if", ["($request_method", "!~", f"^({'|'.join(ms)})$)"], [], "\n" + n.indent())
            x.tail = "\n" + n.indent()
            x.add("return", "405")
            at = max([k for k, c in enumerate(n.block) if c.name == "include"] or [0]) + 1
            n.block.insert(at, x)
    if "nets" in d:
        n.remove("allow")
        n.remove("deny")
        l = [network(x) for x in d["nets"] if str(x).strip()]
        for x in l:
            n.add("allow", x, after=["allow", "include"])
        if l:
            n.add("deny", "all", after=["allow"])
    t = dump(root)
    out = {s["file"]: t} if t != files[s["file"]] else {}
    if "dh" in d:
        out.update(dh_set({**files, **out}, d["dh"], sid))
    return out


BASIC = ["GET", "HEAD", "POST", "OPTIONS"]
DAV = ["PUT", "PATCH", "DELETE", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "REPORT", "SEARCH", "LOCK", "UNLOCK"]


def dav_methods(files: dict) -> dict:
    """Repairs sites where the recommended methods left out WebDAV although the site needs it: shared links of ownCloud or a WAF set for WebDAV."""
    out = {}
    for s in model.sites(files):
        if not s["admin"] and guard_read(files, s["id"])["methods"] == BASIC and (model.LINKS in files[s["file"]] or "|PROPFIND|" in files.get(f"{model.WAF}/before-{s['id']}.conf", "")):
            out.update(guard_write({**files, **out}, s["id"], {"methods": BASIC + DAV}))
    return out


PROFILES = ("web", "login", "api", "cloud", "mail", "video", "admin", "static")


def advice(files: dict, sid: str, shield: dict, profile: str) -> list[dict]:
    """Findings for a site: {id, level, ok, value}. Texts are in the page; the fix of each is a part of guard, site, shield or tls."""
    need(profile in PROFILES, "unknown kind of an application")
    s = next((s for s in model.sites(files) if s["id"] == sid and not s["admin"]), None)
    need(s, "the site does not exist any more")
    g, t, w, l = guard_read(files, sid), model.tls_read(files), model.waf_global(files), model.limits_read(files)
    rw = profile in ("cloud", "video")
    out = []

    def add(i, level, ok, fix=None, on=True):
        out.append({"id": i, "level": level, "ok": bool(ok), "fix": fix, "on": on and not ok})
    add("waf", 3, s["waf"] == "on", {"site": {"waf": "on"}})
    want = 2 if profile in ("login", "admin", "api") else 1
    add("level", 1, (s["pl"] or w["pl"]) >= want, {"site": {"pl": want}}, on=False)
    add("geo", 2, s["geo"]["mode"] != "off", {"site": {"geo": {"mode": "inherit", "countries": []}}})
    add("mtls", 2 if profile == "admin" else 0, s["signin"]["on"] or s["mtls"] and s["cert"]["scope"] not in ("ask", "only"), {"site": {"mtls": True}}, on=False)
    add("login", 2, profile in ("static", "api") or any(x["login"] for x in s["locations"]), None)
    add("hsts", 2, t["hsts"] and t["hsts_days"] >= 180, {"tls": {"hsts": True, "hsts_days": 365}})
    add("tls", 2, "TLSv1" not in t["protocols"] and "TLSv1.1" not in t["protocols"], {"tls": {"modern": False}})
    add("csp", 2, g["csp"] and not g["csp_report"], {"guard": {"csp": CSP["strict" if profile == "static" else "frame"], "csp_report": False}}, on=profile not in ("api", "video"))
    add("frame", 1, g["frame"], {"guard": {"frame": "SAMEORIGIN"}}, on=profile != "video")
    add("permissions", 1, g["permissions"], {"guard": {"permissions": PERMISSIONS if profile != "video" else "browsing-topics=(), payment=(), usb=()"}})
    add("coop", 1, g["coop"], {"guard": {"coop": "same-origin-allow-popups"}}, on=profile not in ("api", "video", "cloud"))
    add("cookies", 2, g["cookies"] or profile == "static", {"guard": {"cookies": True}}, on=profile in ("login", "mail", "admin", "web"))
    add("hidden", 2, g["hidden"], {"guard": {"hidden": True}}, on=not rw)
    add("methods", 1, g["methods"], {"guard": {"methods": BASIC + (DAV if profile == "cloud" else DAV[:3] if profile == "api" else []) if profile != "static" else ["GET", "HEAD"]}}, on=not rw and profile != "web")
    add("verify", 1, s["verify"] or not any(x["target"].startswith("https:") for x in s["locations"]), {"site": {"verify": True}}, on=False)
    add("plain", 2, not any(x["kind"] == "proxy" and x["target"].startswith("http:") for x in s["locations"]), None)
    add("bots", 2, shield.get("bots_on"), {"shield": "bots"})
    add("ai", 1, shield.get("ai"), {"shield": "ai"}, on=not rw)
    add("ips", 3, shield.get("ips"), {"shield": "ips"})
    add("rep", 2, shield.get("rep"), {"shield": "rep"})
    add("limits", 1, l["web_rate"] and l["web_rate"] <= 100, {"limits": {"web_rate": 50}})
    add("exceptions", 1, s["exceptions"] < 15, None)
    return out
