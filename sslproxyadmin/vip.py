"""Virtual addresses: more addresses of this server that sites and ports listen on and from which the proxy asks servers.

They are kept in one file of nginx that has only comments, so they are in the history, backups and exports with everything else.
The main address of the server is the default one: it has no record here, its services listen on all addresses as they always did.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import unicodedata

from . import delivery
from .model import ADMIN, CONF, DEFAULT, ModelError, need, slug_of
from .ngx import NgxError, Node, dump, parse

FILE = CONF + "/02-vips.conf"
MAIN = "default"
ID = re.compile(r"[a-z][a-z0-9-]{0,30}")
DEV = re.compile(r"[A-Za-z0-9_.@-]{1,15}")
ANY = ("*", "0.0.0.0", "::")


# -------------------------------------------------------------- the list

def read(files: dict) -> dict:
    """{l: virtual addresses, src: what sites have chosen as their source address}"""
    m = re.match(r"#@ (\{.*\})\n", files.get(FILE) or "")
    try:
        d = json.loads(m[1]) if m else {}
        return {"l": [{"id": x["id"], "name": x["name"], "note": x.get("note", ""), "v4": x.get("v4", ""), "v6": x.get("v6", ""), "dev": x.get("dev", "")} for x in d.get("l", [])], "src": dict(d.get("src", {}))}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ModelError(f"the first line of {FILE} cannot be read, return the file from the history") from None


def text(t: dict) -> str | None:
    if not t["l"]:
        return None
    return ("#@ " + json.dumps({"l": [{k: v for k, v in x.items() if v} for x in t["l"]], "src": t["src"]}, ensure_ascii=True, sort_keys=True) + "\n# VIRTUAL ADDRESSES - written by SSLProxyAdmin, changes made here are lost\n"
            + "".join(f"#   {x['name']}: {' '.join(a for a in (x['v4'], x['v6']) if a)}\n" for x in t["l"]))


def table(t: dict) -> dict:
    return {x["id"]: x for x in t["l"]}


def addresses(t: dict) -> dict:
    """{address: id}"""
    return {x[k]: x["id"] for x in t["l"] for k in ("v4", "v6") if x[k]}


def address(s, v: int) -> str:
    """One checked address without a prefix."""
    s = str(s or "").strip().strip("[]").split("/")[0]
    if not s:
        return ""
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        raise ModelError(f"{s} is not an IP address") from None
    need(a.version == v, f"{s} is not an IPv{v} address")
    need(not (a.is_loopback or a.is_multicast or a.is_unspecified or a.is_link_local or a == ipaddress.ip_address("255.255.255.255") or v == 6 and (a.ipv4_mapped or a.is_site_local)), f"{s} cannot be used as an address of a service")
    return str(a)


def clean(files: dict, old: str | None, d: dict) -> dict:
    """A virtual address as it is kept."""
    t = read(files)
    have = table(t)
    need(not old or old in have, "this virtual address does not exist any more")
    name = re.sub(r"[\x00-\x1f]", " ", str(d.get("name") or "")).strip()
    need(0 < len(name) <= 40, "enter a name, at most 40 letters")
    need(name.lower() not in {x["name"].lower() for x in t["l"] if x["id"] != old}, f"the name {name} is already used")
    x = {"id": old or "", "name": name, "note": re.sub(r"[\x00-\x1f]", " ", str(d.get("note") or "")).strip()[:200], "v4": address(d.get("v4"), 4), "v6": address(d.get("v6"), 6), "dev": str(d.get("dev") or "")}
    need(x["v4"] or x["v6"], "enter an IPv4 or IPv6 address")
    need(not x["dev"] or DEV.fullmatch(x["dev"]), "unknown network card")
    for a, i in addresses(t).items():
        need(i == old or a not in (x["v4"], x["v6"]), f"{a} already belongs to {have[i]['name']}")
    if not old:
        b = re.sub(r"[^a-z0-9]+", "-", unicodedata.normalize("NFKD", name.lower()).encode("ascii", "ignore").decode()).strip("-")[:24]
        b = b if ID.fullmatch(b or "0") and b != MAIN and b != "system" else ("vip-" + b).rstrip("-")
        x["id"] = next(i for i in [b, *(f"{b}-{k}" for k in range(2, 999))] if i not in have)
    return x


def save(files: dict, old: str | None, d: dict, ports: list) -> tuple[dict, str]:
    """Adds or changes an address. Services that use it follow in `follow`."""
    x, t = clean(files, old, d), read(files)
    if old:
        for p in ports:
            one = {**table(t), old: x}
            need(old not in (p.get("vips") or []) or any(hosts(i, one.get(i), True, p.get("family") or "") for i in p["vips"]), f"the port {p['name']} would have no address to listen on")
        t["l"] = [x if y["id"] == old else y for y in t["l"]]
    else:
        t["l"].append(x)
    return {FILE: text(t)}, x["id"]


def delete(files: dict, i: str, ports: list) -> dict:
    t = read(files)
    need(i in table(t), "this virtual address does not exist any more")
    u = users(files, ports).get(i, [])
    need(not u, "the address is used by " + ", ".join(x["name"] for x in u))
    t["l"] = [x for x in t["l"] if x["id"] != i]
    return {FILE: text(t)}


def set_source(files: dict, slug: str, src: str) -> dict:
    """Which address the proxy uses when it asks servers of a site: empty is the one the site listens on, `system` leaves it to the system."""
    t = read(files)
    need(src in ("", "system") or src in table(t), "choose a virtual address from the list")
    if t["src"].get(slug, "") == src:
        return {}
    t["src"].pop(slug, None)
    if src:
        t["src"][slug] = src
    return {FILE: text(t)} if t["l"] else {}


def chosen(files: dict, ids, had=()) -> list[str]:
    """Checked list of addresses of a service. Nothing chosen is the main address."""
    have, l = table(read(files)), list(dict.fromkeys(str(i) for i in ids or []))
    need(all(i == MAIN or i in have or i in had for i in l), "choose a virtual address from the list")
    return l or [MAIN]


# ------------------------------------------------------- where nginx listens

def hosts(i: str, v: dict | None, v6: bool, family="") -> list[str]:
    """Beginnings of `listen` for one address: empty for all IPv4 addresses, [::]: for all IPv6 ones."""
    if i == MAIN:
        return {"4": [""], "6": ["[::]:"]}.get(family, ["", *(["[::]:"] if v6 else [])])
    return [*([v["v4"] + ":"] if v and v["v4"] and family != "6" else []), *([f"[{v['v6']}]:"] if v and v["v6"] and family != "4" else [])]


def split(a: str) -> tuple[str, str]:
    """(address, port) of a listen; the address is * for all."""
    m = re.fullmatch(r"(?:(\[[^\]]+\]|[^:\[\]]+):)?(\d+(?:-\d+)?)", a)
    if not m:
        return a, "80"
    h = (m[1] or "*").strip("[]")
    try:
        return ("::" if h == "::" else str(ipaddress.ip_address(h))), m[2]
    except ValueError:
        return h, m[2]


def of_site(s: Node, t: dict) -> list[str]:
    """Virtual addresses that a server block listens on, in the order of its lines."""
    at = addresses(t)
    return list(dict.fromkeys(MAIN if h in ANY else at[h] for h in (split(n.args[0])[0] for n in s.all("listen")) if h in ANY or h in at))


def put_site(s: Node, ids: list[str], old: dict, new: dict, v6: bool) -> None:
    """Lines `listen` of a site for these addresses. Other ones, written by hand, stay."""
    known = {*ANY, *addresses(old), *addresses(new)}
    mine = [n for n in s.all("listen") if split(n.args[0])[0] in known]
    have, tab = {(n.args[0], tuple(n.args[1:])) for n in mine}, table(new)
    kinds = list(dict.fromkeys((split(n.args[0])[1], tuple(n.args[1:])) for n in mine)) or [("443", ("ssl",))]
    want = [(h + p, a) for p, a in kinds for i in ids for h in hosts(i, tab.get(i), v6)]
    need(want, "a site needs at least one address")
    if set(want) == have and of_site(s, new)[:1] == ids[:1]:
        return
    first = s.block.index(mine[0]) if mine else 0
    pre = mine[0].pre if mine else None
    for n in mine:
        s.drop(n)
    for k, (h, a) in enumerate(want):
        n = s.add("listen", h, *a)
        s.block.remove(n)
        s.block.insert(first + k, n)
        if not k and pre:
            n.pre = pre


def defaults(files: dict, old: dict, new: dict) -> dict:
    """Servers for unknown names and for the way from http to https listen on every virtual address too, so a site answers only where it should."""
    if DEFAULT not in files or not old["l"] and not new["l"]:
        return {}
    root, gone = parse(files[DEFAULT]), {*addresses(old), *addresses(new)}
    for s in root.all("server"):
        ls = [n for n in s.all("listen") if "quic" not in n.args]
        wide = [n for n in ls if split(n.args[0])[0] in ANY]
        if not wide:
            continue
        kinds = list(dict.fromkeys((split(n.args[0])[1], tuple(n.args[1:])) for n in wide))
        want = [(h + p, a) for p, a in kinds for x in new["l"] for h in hosts(x["id"], x, True)]
        mine = [n for n in ls if split(n.args[0])[0] in gone]
        if [(n.args[0], tuple(n.args[1:])) for n in mine] == want:
            continue
        for n in mine:
            s.drop(n)
        for h, a in want:
            s.add("listen", h, *a, after=["listen"])
    t = dump(root)
    return {DEFAULT: t} if t != files[DEFAULT] else {}


def site_files(files: dict):
    """(path, root, [server blocks of sites]) of everything that can use virtual addresses."""
    for p in sorted(files):
        if p in (ADMIN, DEFAULT) or not re.fullmatch(re.escape(CONF) + r"/[\w.-]+\.conf(\.off)?", p) or "server_name" not in (files[p] or ""):
            continue
        try:
            root = parse(files[p])
        except NgxError:
            continue
        l = [s for s in root.all("server") if any("ssl" in n.args for n in s.all("listen"))]
        if l:
            yield p, root, l


# --------------------------------------------------- where requests leave from

def resolve(host: str) -> str:
    """Versions of IP that a name has: 4, 6, 46 or nothing. The same question as nginx asks when it starts."""
    try:
        fams = {x[0] for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM, flags=getattr(socket, "AI_ADDRCONFIG", 0))}
    except (OSError, UnicodeError):
        return ""
    return ("4" if socket.AF_INET in fams else "") + ("6" if socket.AF_INET6 in fams else "")


def family(server: str, names: dict | None = None) -> str:
    """Versions of IP of one server with a port. Names are looked up in `names`, or asked when there is none."""
    h = re.sub(r":\d+$", "", server) if server.count(":") < 2 or "]" in server else server
    try:
        return str(ipaddress.ip_address(h.strip("[]")).version)
    except ValueError:
        return names.get(h, "") if names is not None else resolve(h)


def upstreams(files: dict) -> dict:
    """{group: its servers}"""
    out = {}
    for p, t in files.items():
        if p.startswith(CONF + "/") and p.endswith(".conf") and "upstream" in (t or ""):
            for n in parse(t).all("upstream"):
                out[n.args[0]] = [s.args[0] for s in n.all("server")]
    return out


def source(t: dict, ids, src="") -> dict | None:
    """The virtual address that a service uses for its own requests, None for the one that the system chooses."""
    i = src or (list(ids or []) or [MAIN])[0]
    return table(t).get(i)


def bind(v: dict | None) -> dict:
    return {k: v[f"v{k}"] for k in (4, 6) if v[f"v{k}"]} if v else {}


_GROUP = re.compile(r"#@ group (\{[^\n]*\})")


def of_groups(files: dict) -> dict:
    """{group: the source address chosen for its servers}, only groups that have one."""
    out = {}
    for p, t in files.items():
        if p.startswith(CONF + "/") and p.endswith(".conf") and "#@ group " in (t or ""):
            for n in parse(t).all("upstream"):
                for m in filter(None, (_GROUP.search(x.pre) for x in n.block)):
                    try:
                        s = json.loads(m[1]).get("src")
                    except (ValueError, AttributeError):
                        continue
                    if isinstance(s, str) and s:
                        out[n.args[0]] = s
    return out


def prefer(own: str, groups, gs: dict) -> str:
    """What a service has chosen itself, otherwise what all its groups have, otherwise nothing: its own address."""
    l = {gs.get(g, "") for g in groups} if gs and not own else set()
    return own or (l.pop() if len(l) == 1 else "")


def _heads(files: dict, slug: str, n: Node) -> list[str]:
    """Groups and servers that one path leads to."""
    u = (n.get("proxy_pass") or [""])[0]
    m = re.fullmatch(r"https?://\$to_\w*_(\d+)", u)
    x = delivery.routes_read(files, slug).get(m[1]) if m else None
    return [x["to"], *(r["group"] for r in x["rules"])] if x else [re.sub(r"^https?://([^/$]*).*", r"\1", delivery.base(files, slug, u))]


def _leads(files: dict, slug: str, n: Node, ups: dict) -> list[str]:
    """Servers behind one path."""
    l = []
    for h in _heads(files, slug, n):
        l += ups.get(h) or ups.get(h.split(":")[0]) or [h]
    return l


def _paths(n: Node):
    for x in n.all("location"):
        yield x
        yield from _paths(x)


def sources(files: dict, old: dict, new: dict) -> dict:
    """proxy_bind of all paths of sites. A group with both versions of IP leaves the choice to the system, nginx can have only one address for it."""
    out, ours, ups = {}, {*addresses(old), *addresses(new)}, None
    asked: dict = {}
    gs = of_groups(files) if new["l"] else {}
    for p, root, l in site_files(files):
        slug = slug_of(p)
        for s in l:
            ids, mine = of_site(s, new), new["src"].get(slug, "")
            for n in _paths(s):
                u, cur = n.get("proxy_pass"), (n.get("proxy_bind") or [""])[0]
                if not u or cur and cur not in ours:
                    continue
                want, v = "", source(new, ids, prefer(mine, _heads(files, slug, n), gs) if gs else mine)
                if v:
                    ups = upstreams(files) if ups is None else ups
                    fam = set()
                    for a in _leads(files, slug, n, ups):
                        if a not in asked:
                            asked[a] = family(a)
                        fam.add(asked[a])
                    want = v.get(f"v{fam.pop()}", "") if len(fam) == 1 and fam <= {"4", "6"} else ""
                if want and want != cur:
                    n.put("proxy_bind", want, before=["proxy_pass"])
                elif cur and not want:
                    n.remove("proxy_bind")
        t = dump(root)
        if t != files[p]:
            out[p] = t
    return out


def follow(files: dict, was: dict) -> dict:
    """What has to change in files of sites after any change. `files` is the new state, `was` the list of addresses before it."""
    now = read(files)
    if not now["l"] and not was["l"]:
        return {}
    f, out, v6 = dict(files), {}, "listen [::]" in files.get(DEFAULT, "")

    def use(ch):
        f.update(ch)
        out.update(ch)
    have = {slug_of(p) for p, _, _ in site_files(f)}
    src = {k: v for k, v in now["src"].items() if k in have and (v == "system" or v in table(now))}
    if src != now["src"]:
        now["src"] = src
        use({FILE: text(now)})
    use(defaults(f, was, now))
    moved = {x["id"] for x in was["l"] if table(now).get(x["id"]) != x}
    for p, root, l in site_files(f) if moved else []:
        for s in l:
            ids = of_site(s, {"l": [*now["l"], *(x for x in was["l"] if x["id"] in moved)]})
            if moved & set(ids):
                put_site(s, [i for i in ids if i == MAIN or i in table(now)] or [MAIN], was, now, v6)
        if dump(root) != f[p]:
            use({p: dump(root)})
    use(sources(f, was, now))
    return out


def adopt(files: dict, theirs: dict) -> dict:
    """Sites from another server that listen on addresses this one does not have: they get the main address."""
    now, out = read(files), {}
    have = addresses(now)
    lost = {"l": [{**x, "id": "?" + x["id"]} for x in theirs["l"] if any(x[k] and x[k] not in have for k in ("v4", "v6"))], "src": {}}
    for p, root, l in site_files(files) if lost["l"] else []:
        for s in l:
            ids = of_site(s, {"l": [*now["l"], *lost["l"]]})
            if set(ids) & set(table(lost)):
                put_site(s, [i for i in ids if i == MAIN or i in table(now)] or [MAIN], lost, now, "listen [::]" in files.get(DEFAULT, ""))
                for n in _paths(s):
                    if (n.get("proxy_bind") or [""])[0] in addresses(lost):
                        n.remove("proxy_bind")
        if dump(root) != files[p]:
            out[p] = dump(root)
    return out


# ------------------------------------------------------------ who uses what

def users(files: dict, ports: list) -> dict:
    """{id: services}: what listens on an address or asks servers from it."""
    t, out = read(files), {}

    def add(i, **x):
        if x not in out.setdefault(i, []):
            out[i].append(x)
    for p, _, l in site_files(files):
        for s in l:
            x = {"kind": "site", "id": slug_of(p), "name": (s.get("server_name") or [slug_of(p)])[0], "on": p.endswith(".conf")}
            for i in of_site(s, t):
                add(i, **x)
            i = t["src"].get(slug_of(p), "")
            if i in table(t) and i not in of_site(s, t):
                add(i, **x, out=True)
    for g, i in of_groups(files).items():
        if i in table(t):
            add(i, kind="group", id=g, name=g, on=True, out=True)
    for p in ports:
        x = {"kind": "port", "id": p["id"], "name": f"{p['proto'].upper()} {p['listen']} {p['name']}", "on": p["enabled"]}
        for i in p.get("vips") or [MAIN]:
            add(i, **x)
        if p.get("src") in table(t) and p["src"] not in (p.get("vips") or []):
            add(p["src"], **x, out=True)
    return out


def of_group(files: dict, name: str, ports: list) -> dict | None:
    """The source address for checks of a group: the one that all its services use, otherwise the one of the system."""
    t, l = read(files), []
    if not t["l"]:
        return None
    gs = of_groups(files)
    if name in gs:
        return source(t, None, gs[name])
    for p, _, ss in site_files(files):
        if not p.endswith(".conf"):
            continue
        for s in ss:
            if any(name in _leads(files, slug_of(p), n, {}) for n in _paths(s) if n.get("proxy_pass")):
                l.append(source(t, of_site(s, t), t["src"].get(slug_of(p), "")))
    l += [source(t, p.get("vips"), p.get("src") or "") for p in ports if p["enabled"] and name in p["uses"]]
    return l[0] if l and all(x == l[0] for x in l) else None
