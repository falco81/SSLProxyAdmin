"""Traffic of services: reading the list of connections from the kernel, and to whom a connection belongs."""
import os
import struct
import sys
import tempfile

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
from sslproxyadmin import balance, collect, traffic  # noqa: E402
from test_core import fixture, use  # noqa: E402

P = traffic.pack


def attr(t, v):
    b = struct.pack("=HH", len(v) + 4, t) + v
    return b + b"\0" * (-len(b) % 4)


def message(ident, c, there, back, state=3):
    proto, src, dst, sp, dp = c
    six = len(src) == 16
    ip = attr(3 if six else 1, src) + attr(4 if six else 2, dst)
    tup = attr(0x8001, ip) + attr(0x8002, attr(1, bytes([proto])) + attr(2, struct.pack("!H", sp)) + attr(3, struct.pack("!H", dp)))
    b = b"\0" * 4 + attr(0x8001, tup) + attr(0x8009, attr(1, struct.pack("!Q", 3)) + attr(2, struct.pack("!Q", there))) + attr(0x800A, attr(2, struct.pack("!Q", back))) + attr(0x8004, attr(0x8001, attr(1, bytes([state])))) + attr(12, struct.pack("!I", ident))
    return struct.pack("=IHHII", len(b) + 16, 0x100, 2, 1, 0) + b


def test_parse():
    a, b = (6, P("192.0.2.9"), P("192.0.2.2"), 5000, 443), (17, P("2001:db8::9"), P("2001:db8::2"), 5001, 10000)
    out = {}
    assert not traffic.parse(message(1, a, 100, 2000) + message(2, b, 7, 8), out)
    assert {k[1]: v for k, v in out.items()} == {a: (100, 2000, 3), b: (7, 8, 3)}
    assert traffic.parse(struct.pack("=IHHIIi", 20, 3, 2, 1, 0, 0), out)
    try:
        traffic.parse(struct.pack("=IHHIIi", 20, 2, 0, 1, 0, -1), {})
        raise AssertionError("an error of the kernel was lost")
    except OSError:
        pass


SITE = """server {{
    listen 443 ssl;
    server_name {n};
    location / {{
        proxy_pass {to};
    }}
}}
"""
C = "/etc/nginx/conf.d/"


def files():
    f = fixture()
    for o in ({"name": "meet", "listen": "10000", "proto": "udp", "same": True, "servers": [{"addr": "192.0.2.12:10000"}, {"addr": "[2001:db8::12]:10000"}]}, {"name": "game", "listen": "5000-5010", "proto": "tcp", "family": "4", "servers": [{"addr": "192.0.2.40:7000"}]}):
        f = use(f, balance.port_save(f, None, {"kind": "plain", "access": "any", **o}, False))
    return {**f, C + "20-files.conf": SITE.format(n="files.example.com", to="https://files.internal.example.com"), C + "20-shop.conf": SITE.format(n="shop.example.com", to="http://192.0.2.20:8080"),
            C + "20-blog.conf": SITE.format(n="blog.example.com", to="http://192.0.2.20:8080"), C + "20-old.conf.off": SITE.format(n="old.example.com", to="http://192.0.2.30")}


def test_whose():
    p = traffic.plan(files(), lambda h: [P("192.0.2.10")] if h == "files.internal.example.com" else [P(h)])
    me, six, v = {P("192.0.2.2"), P("2001:db8::2")}, P("2001:db8::9"), P("198.51.100.7")
    w = lambda *c: sorted(traffic.whose(c, p, me))
    mine = p["log"]["files.example.com"]
    assert mine in p["only"] and not {p["log"]["shop.example.com"], p["log"]["blog.example.com"]} & p["only"] and "old.example.com" not in p["log"]
    assert w(6, P("192.0.2.2"), P("192.0.2.10"), 4000, 443) == ["server:files.internal.example.com:443", mine]
    assert w(6, P("192.0.2.2"), P("192.0.2.20"), 4000, 8080) == ["server:192.0.2.20:8080"]              # two websites share it, their logs are used
    assert w(17, v, P("192.0.2.2"), 4000, 10000) == ["port:meet", "vip:default"]
    assert w(17, six, P("2001:db8::2"), 4000, 10000) == ["port:meet", "vip:default"]
    assert w(17, P("2001:db8::2"), P("2001:db8::12"), 4000, 10000) == ["server:[2001:db8::12]:10000"]
    assert w(6, v, P("192.0.2.2"), 4000, 10000) == []                                                     # tcp on a port of udp
    assert w(6, v, P("192.0.2.2"), 4000, 5003) == ["port:game", "vip:default"] and w(6, six, P("2001:db8::2"), 4000, 5003) == []
    assert w(6, v, P("192.0.2.2"), 4000, 443) == ["vip:default"] and w(6, v, P("192.0.2.2"), 4000, 22) == []
    assert w(6, v, P("203.0.113.1"), 4000, 443) == []                                                     # only passes through


def test_meter():
    with tempfile.TemporaryDirectory() as d:
        db = collect.Collector(d + "/s.db")
        m = traffic.Meter(files, db.keep_flow, db.sent)
        m.plan, m.local = traffic.plan(files(), lambda h: []), {P("192.0.2.2")}
        c = (b"1", (17, P("198.51.100.7"), P("192.0.2.2"), 4000, 10000))
        web = (b"3", (6, P("198.51.100.7"), P("192.0.2.2"), 4001, 443))
        steps = [{c: (100, 1000, 0)}, {c: (150, 3000, 0)}, {c: (150, 3000, 0), (b"2", c[1]): (5, 50, 0), web: (9, 9, 3), (b"4", web[1]): (9, 9, 7)}, {web: (9, 9, 3)}]
        traffic.connections, was = lambda: steps.pop(0), traffic.connections
        traffic.ACCT, acct = d + "/acct", traffic.ACCT
        open(traffic.ACCT, "w").write("0")
        try:
            m.look(6000)                                        # what ran before the start is not counted
            m.look(6002)
            db.bytes["shop.example.com"] = [500, 20]
            m.look(6004)
            assert m.open == {"port:meet": 2, "vip:default": 3}, m.open    # a closed connection of TCP is not counted
            m.look(6061)
        finally:
            traffic.connections, traffic.ACCT = was, acct
        l = m.show(0)["l"]
        assert [x["d"].get("port:meet") for x in l] == [None, [2000, 50], [50, 5], None] and l[1]["dt"] == 2
        assert next(v for k, v in l[2]["d"].items() if k.startswith("site:")) == [500, 20]
        assert m.show(6003)["l"] == l[2:]
        r = db.q("SELECT * FROM flow WHERE k='port:meet' ORDER BY tab")
        assert [(x["tab"], x["t"], x["down"], x["up"], x["most"]) for x in r] == [("hour", 3600, 2050, 55, 2), ("minute", 6000, 2050, 55, 2)]
        assert m.show(0)["open"] == {"vip:default": 1} and m.peaks["port:meet"] == (2, 6004) and db.peaks()["port:meet"] == (2, 6000)


if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v()
            print("ok", k)
