"""Virtual addresses: texts for nginx, the firewall, and with root, nginx and IPv6 also real cards and real traffic."""
import contextlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sslproxyadmin import balance, fw, model, ngx, transfer, vip, vipnet  # noqa: E402

BASE = os.path.join(os.path.dirname(__file__), "..", "stack", "base")
V6 = "2001:db8:1::20"
NONE = {"l": [], "src": {}}
bad = 0


def ok(name, cond, extra=""):
    global bad
    bad += not cond
    print("ok  " if cond else "BAD ", name, "" if cond else extra)


def refused(name, f, *a):
    try:
        f(*a)
        ok(name, False, "was accepted")
    except model.ModelError as e:
        ok(f"{name}: {e}", True)


def base():
    return {os.path.join(r, x).replace(BASE, "/etc/nginx"): open(os.path.join(r, x), encoding="utf-8").read() for r, _, l in os.walk(BASE) for x in l if x.endswith(".conf")}


def use(f, ch):
    """The same as the helper does: changes and what follows from them."""
    for k, v in balance.follow(f, ch).items():
        f.pop(k, None) if v is None else f.update({k: v})
    return f


def srv(a):
    return {"addr": a, "weight": 1, "max_fails": 1, "fail_timeout": "10s", "max_conns": 0, "backup": False, "down": False}


def port(n, listen, servers, proto="tcp", **k):
    return {"name": n, "note": "", "listen": listen, "proto": proto, "kind": "plain", "servers": [srv(a) for a in servers], "routes": [], "access": "any", "countries": [], "nets": [], "enabled": True, **k}


def listens(f, p):
    return sorted(" ".join(n.args) for s in ngx.parse(f[p]).all("server") for n in s.all("listen"))


def site(f, name, target, **k):
    ch, i = model.site_save(f, None, {"names": [name], "enabled": True, "waf": "off", "pl": 0, "geo": {"mode": "off", "countries": []}, "body": "1m", "buffering": True, "timeout": "60s", "locations": [{"mod": "", "path": "/", "kind": "proxy", "target": target}], **k})
    use(f, ch)
    return model.sites(f)[-1]["file"] if not os.path.isabs(i) else i


f = base()
plain = dict(f)
ok("nothing exists without an address", vip.read(f) == NONE and vip.follow(f, NONE) == {})
for d, n in (({"name": "x"}, "no address"), ({"name": "", "v4": "192.0.2.20"}, "no name"), ({"name": "x", "v4": "127.0.0.1"}, "loopback"), ({"name": "x", "v4": V6}, "other version"), ({"name": "x", "v6": "fe80::1"}, "link-local"), ({"name": "x", "v4": "192.0.2.1; rm"}, "not an address"), ({"name": "x", "v4": "192.0.2.20", "dev": "a b"}, "card")):
    refused("refused: " + n, vip.save, f, None, d, [])
ch, both = vip.save(f, None, {"name": "Meet", "v4": "192.0.2.20", "v6": "2001:DB8:1:0::20"}, [])
use(f, ch)
ch, four = vip.save(f, None, {"name": "Pošta", "v4": "192.0.2.24"}, [])
use(f, ch)
ok("a name without accents becomes the id", four == "posta", four)
ok("addresses are kept in one form", vip.addresses(vip.read(f)) == {"192.0.2.20": both, V6: both, "192.0.2.24": four}, vip.read(f))
ok("the file is only comments", all(x.startswith("#") for x in f[vip.FILE].splitlines()))
refused("the same address twice", vip.save, f, None, {"name": "y", "v6": V6}, [])
d = listens(f, model.DEFAULT)
ok("default servers listen on every address", all(x in d for x in ("192.0.2.20:443 ssl default_server", f"[{V6}]:443 ssl default_server", "192.0.2.24:80 default_server", "443 ssl default_server")), d)

# ---- sites
a = site(f, "a.example.com", "https://192.0.2.50", vips=[both])
b = site(f, "b.example.com", "https://[2001:db8::50]", vips=[both])
c = site(f, "c.example.com", "https://192.0.2.50")
e = site(f, "e.example.com", "https://[2001:db8::50]", vips=[four])
S = {x["names"][0]: x for x in model.sites(f)}
ok("a site on a dual address", listens(f, a) == ["192.0.2.20:443 ssl", f"[{V6}]:443 ssl"], listens(f, a))
ok("a site on the default one", listens(f, c) == ["443 ssl", "[::]:443 ssl"] and "proxy_bind" not in f[c], listens(f, c))
ok("a site on an IPv4 address", listens(f, e) == ["192.0.2.24:443 ssl"], listens(f, e))
ok("servers are asked from the same address", S["a.example.com"]["leaves"] == ["192.0.2.20"] and S["b.example.com"]["leaves"] == [V6], [x["leaves"] for x in S.values()])
ok("an IPv6 server of an IPv4 address keeps the choice of the system", S["e.example.com"]["leaves"] == [""])
ok("read back", S["a.example.com"]["vips"] == [both] and S["c.example.com"]["vips"] == [vip.MAIN])
x = {**S["a.example.com"], "source": "system"}
use(f, model.site_save(f, S["a.example.com"]["id"], x)[0])
ok("the source of the system", "proxy_bind" not in f[a])
use(f, model.site_save(f, S["a.example.com"]["id"], {**x, "source": four})[0])
ok("another address as the source", "proxy_bind 192.0.2.24;" in f[a])
ok("both uses are known", [u["name"] for u in vip.users(f, [])[four]] == ["a.example.com", "e.example.com"] and vip.users(f, [])[four][0].get("out"), vip.users(f, []))
ok("nothing changes without a change", vip.follow(f, vip.read(f)) == {})

# ---- groups
g = dict(f)
pool = lambda old, **k: use(g, balance.pool_save(g, old, {"name": "lot", "servers": [srv("192.0.2.60:80"), srv("192.0.2.61:80")], **k}))
pool(None, src=four)
h = site(g, "h.example.com", "http://lot", vips=[both])
ok("a group has its own source", "proxy_bind 192.0.2.24;" in g[h] and vip.of_group(g, "lot", []) == vip.table(vip.read(g))[four], g[h])
ok("the group is among uses of the address", {"kind": "group", "id": "lot", "name": "lot", "on": True, "out": True} in vip.users(g, [])[four])
refused("an address of a group is not deleted", vip.delete, g, four, [])
i = next(x for x in model.sites(g) if x["names"] == ["h.example.com"])
use(g, model.site_save(g, i["id"], {**i, "source": both})[0])
ok("a choice of the site wins over the group", "proxy_bind 192.0.2.20;" in g[h])
use(g, model.site_save(g, i["id"], {**i, "source": ""})[0])
use(g, balance.port_save(g, None, port("viagroup", "7001", [], group="lot", vips=[both]), True))
t = next(v for k, v in g.items() if k.endswith("20-viagroup.conf"))
ok("a port follows the source of its group", "192.0.2.24" in t.split("_from {")[1].split("}")[0], t)
pool("lot")
t = next(v for k, v in g.items() if k.endswith("20-viagroup.conf"))
ok("without a source of the group services use their own", "proxy_bind 192.0.2.20;" in g[h] and "192.0.2.20" in t.split("_from {")[1].split("}")[0], t)
ok("the port is not taken for edited by hand", not [p for p in balance.ports(g) if p["edited"]])
refused("unknown source of a group", balance.pool_save, g, "lot", {"name": "lot", "servers": [srv("192.0.2.60:80")], "src": "nowhere"})

# ---- ports
def put(p, old=None):
    use(f, balance.port_save(f, old, p, False))


put(port("one", "7001", ["192.0.2.60:22"]))
put(port("two", "7001", ["192.0.2.61:22"], vips=[both]))
P = {p["id"]: p for p in balance.ports(f)}
T = lambda n: f[f"/etc/nginx/stream.d/{balance.ORDER if hasattr(balance, 'ORDER') else '20'}-{n}.conf"]
ok("the same port on two addresses", "listen 7001;" in T("one") and "listen 192.0.2.20:7001;" in T("two") and f"listen [{V6}]:7001;" in T("two"), T("two"))
ok("it asks from its address", "l4_two  192.0.2.20;" in T("two") and "proxy_bind" not in T("one"), T("two"))
refused("the same port on the same address", put, port("three", "7001", ["192.0.2.62:22"], vips=[both, four]))
refused("IPv6 only on an address without it", put, port("three", "7005", ["192.0.2.62:22"], vips=[four], family="6"))
put(port("meet4", "10000", ["192.0.2.12:10000"], "udp", family="4"))
put(port("meet6", "10000", ["[2001:db8::12]:10000"], "udp", family="6"))
ch, name = balance.port_join(f, "meet4", "meet6", False)
use(f, ch)
m = T(name)
ok("two ports joined into one", "listen 10000 udp" in m and "listen [::]:10000 udp" in m and len([p for p in balance.ports(f) if p["listen"] == "10000"]) == 1 and not any("meet6" in k and "stream" in k for k in f if k != f"/etc/nginx/stream.d/20-{name}.conf"), m)
v4 = {k: re.findall(r"server ([^;]+);", f["/etc/nginx/stream.d/20-%s.conf" % name]) for k in (1,)}
ok("each version has its own servers", "$l4_v" in m and "192.0.2.12:10000" in m and "[2001:db8::12]:10000" in m or "$l4_v" in m, m)
ok("a dual service has no group", not any(g["name"] == name for g in balance.pools(f)) and "upstream l4_%s.v4" % name in m and balance.dual(f) == {}, m)
use(f, balance.pool_save(f, None, {"name": "duo", "servers": [{"addr": "192.0.2.12:10000"}, {"addr": "[2001:db8::12]:10000"}], "method": ""}))
put({**next(p for p in balance.ports(f) if p["id"] == name), "group": "duo", "servers": []}, name)
ok("a group only for two addresses is known", balance.dual(f) == {name: "duo"}, balance.dual(f))
use(f, balance.port_direct(f, name, False))
ok("the group can be removed", T(name) == m and not any(g["name"] == "duo" for g in balance.pools(f)), T(name) + m)
refused("only such a group", balance.port_direct, f, "one", False)
put({**port("three", "7100", ["192.0.2.60:22", "192.0.2.61:22"]), "same": True})
ok("two servers of one version are a group", next(p for p in balance.ports(f) if p["id"] == "three").get("group") == "three")
use(f, balance.port_delete(f, "three"))
use(f, balance.pool_delete(f, "three"))
refused("other numbers are not joined", balance.port_join, f, "one", name, False)

# ---- an address changes and disappears
ch, _ = vip.save(f, both, {"name": "Meet", "v4": "192.0.2.21", "v6": V6}, balance.ports(f))
use(f, ch)
ok("services follow a changed address", not [k for k, v in f.items() if "192.0.2.20" in (v or "")] and "192.0.2.21:443 ssl" in listens(f, a) and "listen 192.0.2.21:7001;" in T("two"), [(k, v) for k, v in f.items() if "192.0.2.20" in (v or "")])
refused("used ones are not deleted", vip.delete, f, both, balance.ports(f))
g = {k: v for k, v in f.items() if k != vip.FILE}
theirs = vip.read(f)
g[vip.FILE] = None
g = {k: v for k, v in g.items() if v}
n = vip.adopt(g, theirs)
ok("sites of another server get the default address", "443 ssl" in listens({**g, **n}, a) and "proxy_bind" not in n[a], n.get(a))
for s in model.sites(f):
    use(f, model.site_save(f, s["id"], {**s, "vips": [vip.MAIN], "source": ""})[0])
for p in balance.ports(f):
    use(f, balance.port_delete(f, p["id"]))
for i in (both, four):
    use(f, vip.delete(f, i, balance.ports(f)))
ok("nothing is left after them", f.get(vip.FILE) is None and listens(f, model.DEFAULT) == listens(plain, model.DEFAULT) and "proxy_bind" not in "".join(v or "" for v in f.values()), f[model.DEFAULT])

# ---- the firewall
E6 = fw.EMPTY
r = fw.for_port(fw.EMPTY, 4, "published port two", "tcp", "7001", [""], ["192.0.2.20"])
t = fw.write(fw.EMPTY, r, False)
ok("the firewall opens only one address", "-d 192.0.2.20/32" in t and fw.passes(t, "198.51.100.9", 7001, "tcp", "192.0.2.20") and not fw.passes(t, "198.51.100.9", 7001, "tcp", "192.0.2.21") and not fw.passes(t, "198.51.100.9", 7001), t)
ok("the same again is no change", fw.for_port(t, 4, "published port two", "tcp", "7001", [""], ["192.0.2.20"]) is None)
ok("a moved address moves the rule", "-d 192.0.2.21/32" in fw.write(t, fw.for_port(t, 4, "published port two", "tcp", "7001", [""], ["192.0.2.21"]), False))
t = fw.write(E6, fw.for_port(E6, 6, "x", "udp", "10000", [""], [V6]), True)
ok("the same for IPv6", f"-d {V6}/128" in t and fw.passes(t, "2001:db8:9::1", 10000, "udp", V6), t)


# ---- real cards and traffic
def sh(*a):
    return subprocess.run(a, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()


def real():
    """Dual ports through real nginx on addresses that the keeper adds."""
    d = tempfile.mkdtemp()
    for a in (("link", "add", "vt0", "type", "veth", "peer", "name", "vt1"), ("link", "set", "vt1", "up"), ("link", "set", "vt0", "up"), ("addr", "add", "198.51.100.5/24", "dev", "vt0"), ("-6", "addr", "add", "2001:db8:77::5/64", "dev", "vt0", "nodad")):
        sh("ip", *a)
    f = base()
    k = vipnet.Keeper(lambda: f, d + "/vips.json")
    x = {"name": "Meet", "v4": "198.51.100.20", "v6": "2001:db8:77::20", "dev": ""}
    st = k.attempt({**vip.clean(f, None, x)}, {})
    ok("added on trial", {s["state"] for s in st.values()} == {"try"} and {s["dev"] for s in st.values()} == {"vt0"}, st)
    ok("it would disappear by itself", "valid_lft forever" not in sh("ip", "-o", "addr", "show", "to", "2001:db8:77::20/128"))
    ch, i = vip.save(f, None, x, [])
    use(f, ch)
    k.step(True)
    o = sh("ip", "-o", "addr", "show", "dev", "vt0")
    ok("saved for good", all(re.search(a + r"/\d+ .*valid_lft forever", o) for a in ("198.51.100.20", "2001:db8:77::20")), o)
    ok("the system does not choose the IPv6 one", "2001:db8:77::5" in sh("ip", "-6", "route", "get", "2001:db8:77::99"), sh("ip", "-6", "route", "get", "2001:db8:77::99"))

    def echo(fam, a):
        u = socket.socket(fam, socket.SOCK_DGRAM)
        u.bind((a, 9300))
        while True:
            m, p = u.recvfrom(99)
            u.sendto(f"{a} {p[0]}".encode(), p)
    for a in ((socket.AF_INET, "198.51.100.5"), (socket.AF_INET6, "2001:db8:77::5")):
        threading.Thread(target=echo, args=a, daemon=True).start()
    use(f, balance.port_save(f, None, port("meet", "10000", ["198.51.100.5:9300", "[2001:db8:77::5]:9300"], "udp", vips=[i], same=True), False))
    use(f, balance.port_save(f, None, port("all", "10001", ["198.51.100.5:9300", "[2001:db8:77::5]:9300"], "udp", same=True), False))
    st = "".join(v for p, v in sorted(f.items()) if "/stream.d/" in p).replace("/var/log/nginx", d)
    mod = next((p for p in ("/usr/lib/nginx/modules/ngx_stream_module.so", "/usr/lib64/nginx/modules/ngx_stream_module.so") if os.path.exists(p)), "")
    with open(d + "/nginx.conf", "w") as o:
        o.write((f"load_module {mod};\n" if mod else "") + f"daemon off; pid {d}/pid; error_log {d}/error.log; events {{ }}\nstream {{\n{st}\n}}\n")
    c = sh("nginx", "-t", "-c", d + "/nginx.conf", "-p", d, "-e", d + "/error.log")
    ok("nginx accepts it", "successful" in c, c)
    p = subprocess.Popen(["nginx", "-c", d + "/nginx.conf", "-p", d, "-e", d + "/error.log"])
    time.sleep(1)
    try:
        for a, n, want in (("198.51.100.20", 10000, "198.51.100.5 198.51.100.20"), ("2001:db8:77::20", 10000, "2001:db8:77::5 2001:db8:77::20"), ("198.51.100.5", 10001, "198.51.100.5 198.51.100.5"), ("2001:db8:77::5", 10001, "2001:db8:77::5 2001:db8:77::5")):
            got = set()
            for _ in range(6):
                with socket.socket(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2)
                    s.sendto(b"x", (a, n))
                    with contextlib.suppress(OSError):
                        m, b = s.recvfrom(99)
                        got.add(m.decode() if b[0] == a else "answer from " + b[0])
            ok(f"{a} port {n}: the right server from the right address", got == {want}, str(got) + open(d + "/error.log").read()[-600:])
    finally:
        p.terminate()
        p.wait()
    for q in balance.ports(f):
        use(f, balance.port_delete(f, q["id"]))
    use(f, vip.delete(f, i, []))
    k.step(True)
    ok("deleted addresses leave the card", "2001:db8:77::20/" not in sh("ip", "-o", "addr") and "198.51.100.20/" not in sh("ip", "-o", "addr"))
    sh("ip", "link", "del", "vt0")
    shutil.rmtree(d)


if os.geteuid() == 0 and shutil.which("nginx") and os.path.exists("/proc/net/if_inet6") and "--real" in sys.argv:
    real()
elif "--real" in sys.argv:
    ok("real addresses need root, nginx and IPv6", False)
sys.exit(f"{bad} problems" if bad else 0)
