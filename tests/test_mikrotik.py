#!/usr/bin/env python3
"""The address list of a router: what may be sent, one connection, synchronization and decisions. Runs against an imitation of RouterOS."""
import os
import subprocess
import sys
import tempfile
import threading
import time

sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."), os.path.dirname(os.path.abspath(__file__))]
from fakeros import Ros  # noqa: E402
from sslproxyadmin import mikrotik as m  # noqa: E402

V4, V6, L = "/ip/firewall/address-list", "/ipv6/firewall/address-list", "SSLProxyAdmin"


def wait(f, sec=8):
    end = time.time() + sec
    while not f():
        assert time.time() < end, "did not happen"
        time.sleep(.05)


def refused(f, *a, text=""):
    try:
        f(*a)
    except m.RouterError as e:
        assert text in str(e), e
        return e
    raise AssertionError("was not refused")


class Lab:
    def __init__(self, ros=None, **o):
        self.ros, self.dir, self.more = ros or Ros(), tempfile.mkdtemp(), []
        self.c = {"host": "127.0.0.1", "port": self.ros.port, "tls": False, "user": "api", "password": "secret", "mode": "on", **o}
        self.r = m.Router(self.dir + "/m.db", lambda: self.c, lambda ip: "CZ", lambda: ["198.51.100.0/24", *self.more])
        threading.Thread(target=self.r.run, daemon=True).start()

    def on(self):
        wait(lambda: self.r.state["state"] == "on" and self.r.synced)
        return self

    def names(self, p=V4, l=L):
        return {x["address"] for x in self.ros.rows(p, l)}


def event(ip, msg="SQL", n=1):
    return [{"ip": ip, "blocked": True, "host": "a.example.com", "rules": [{"msg": msg}]}] * n


def test_guard():
    """Nothing except reading, adding to the own list and removing own entries gets on the wire."""
    ros = Ros()
    foreign = ros.put(V4, list="Management", address="192.0.2.50")
    hand = ros.put(V4, list=L, address="192.0.2.51")
    api = m.Api({**m.BASE, "host": "127.0.0.1", "port": ros.port, "tls": False, "user": "api", "password": "secret"}, "M: ")
    api.add(4, [("203.0.113.1", 100, "x")])
    own, other = api.entries(4)
    assert list(own) == ["203.0.113.1/32"] and list(other) == ["192.0.2.51/32"]
    before = len(ros.log)
    good = ["=list=" + L, "=address=203.0.113.9", "=timeout=5s", "=comment=M: x"]
    for w in (["/system/reboot"], ["/user/print"], ["/ip/firewall/filter/add", "=chain=input"], ["/ip/firewall/filter/remove", "=.id=*1"], [V4 + "/set", "=.id=" + own["203.0.113.1/32"]["id"], "=list=Management"],
              [V4 + "/remove", "=.id=" + foreign], [V4 + "/remove", "=.id=" + hand], [V4 + "/remove", "=.id=" + own["203.0.113.1/32"]["id"] + "," + foreign], [V4 + "/remove"], [V4 + "/remove", "=numbers=0"], [V6 + "/remove", "=.id=" + own["203.0.113.1/32"]["id"]],
              [V4 + "/add", "=list=Management", *good[1:]], [V4 + "/add", *good[:3], "=comment=x"], [V4 + "/add", *good, "=disabled=yes"], [V4 + "/add", good[0], "=list=Management", *good[1:]], [V4 + "/print", "=file=x"], [V4 + "/unset", "=.id=*1"], ["/ip/firewall/address-list/add"]):
        refused(api.talk, [w], text="nothing but its own")
    assert len(ros.log) == before
    api.read_at[4] -= 500                                         # identifiers read long ago are not trusted
    refused(api.talk, [[V4 + "/remove", "=.id=" + own["203.0.113.1/32"]["id"]]])


def test_modules():
    x = Lab().on()
    r = x.r
    r.feed(event("203.0.113.5", n=4), [])
    assert not r.q("SELECT 1 FROM ban")
    r.feed(event("203.0.113.5") + event("203.0.113.6", "IPS: Log4j", 2) + event("10.1.2.3", n=9) + event("198.51.100.7", n=9) + event("2001:db8:1:2::77", n=5), [("203.0.113.7", "trap", "", "a.example.com"), ("203.0.113.8", "missing", "", "")] * 50)
    wait(lambda: len(x.names()) == 3 and x.names(V6))
    assert x.names() == {"203.0.113.5/32", "203.0.113.6/32", "203.0.113.7/32"} and x.names(V6) == {"2001:db8:1:2::/64"}
    assert {b["net"]: b["module"] for b in r.q("SELECT net, module FROM ban")} == {"203.0.113.5/32": "waf", "203.0.113.6/32": "ips", "203.0.113.7/32": "trap", "2001:db8:1:2::/64": "waf"}
    assert all(a["comment"].startswith(r.mark) and a["until"] for a in x.ros.rows(V4, L))
    # a returning attacker stays longer
    r.q("UPDATE ban SET until=5 WHERE module='trap'")
    r.feed([], [("203.0.113.7", "trap", "", "")])
    b = r.q("SELECT * FROM ban WHERE module='trap'")[0]
    assert b["times"] == 2 and abs(b["until"] - time.time() - 2 * 168 * 3600) < 5
    # allowed later: it disappears from the router too
    x.more.append("203.0.113.5")
    r.tidy()
    assert not r.q("SELECT 1 FROM ban WHERE net='203.0.113.5/32'")
    r.do("sync")
    assert "203.0.113.5/32" not in x.names() and x.ros.logins == 1


def test_connection():
    """One connection for everything, a new one only after it is lost, and the whole list comes back after a restart of the router."""
    ros = Ros()
    ros.put(V4, list="Management", address="192.0.2.50")
    x = Lab(ros).on()
    for i in range(1, 251):
        x.r.feed([], [(f"203.0.113.{i}", "trap", "", "")])
    wait(lambda: len(x.names()) == 250)
    ros.put(V4, list=L, address="192.0.2.99")                      # somebody adds an address by hand
    ros.glitch = 2
    assert x.r.do("sync") == {"plus": 0, "minus": 0} and ros.logins == 1
    x.r.drop(["203.0.113.9/32"])
    wait(lambda: len(x.names()) == 250)
    ros.data[V4] = [a for a in ros.data[V4] if not a["until"]]     # a restart forgets entries with a timeout
    ros.cut()
    x.r.poke(dirty=True)
    x.r.feed([], [("203.0.113.9", "trap", "", "")])
    wait(lambda: x.r.state["state"] == "error")
    x.r.retry = 0
    x.r.poke()
    wait(lambda: len(x.names()) == 251)
    assert ros.logins == 2 and x.r.show({})["total"] == 250
    assert x.r.empty()["n"] == 250 and x.names() == {"192.0.2.99"} and x.names(l="Management") == {"192.0.2.50"} and not x.r.q("SELECT 1 FROM ban")
    cmds = {(w[0], next((y for y in w if y.startswith("=list=")), "")) for w in ros.log if not w[0].endswith("/print") and w[0] != "/login"}
    assert cmds == {(V4 + "/add", "=list=" + L), (V4 + "/remove", "")}


def test_dangerous_lists():
    ros = Ros()
    ros.put(V4, list="Management", address="192.0.2.50")
    ros.put("/ip/firewall/filter", chain="input", action="accept", src_address_list="Friends")
    for name, text in (("Management", "belongs to someone else"), ("Friends", "lets in")):
        x = Lab(ros, list4=name)
        x.r.feed([], [("203.0.113.1", "trap", "", "")])
        wait(lambda: x.r.state["state"] == "error")
        assert text in x.r.state["error"] and len(ros.rows(V4)) == 1
    ros.put("/ip/firewall/raw", chain="prerouting", action="drop", src_address_list=L)
    assert Lab(ros).on().r.lists["4"]["blocks"] is True
    x = Lab(ros, password="wrong")
    wait(lambda: x.r.state["state"] == "error")
    assert "name or the password" in x.r.state["error"] and x.r.retry - time.time() > 200


def test_watch():
    ros = Ros()
    x = Lab(ros, mode="watch")
    x.r.feed([], [("203.0.113.1", "trap", "", "")])
    x.r.hand("203.0.113.2", 5, "note", "admin")
    time.sleep(.3)
    assert x.r.show({})["total"] == 2 and not ros.logins
    refused(x.r.hand, "192.168.1.1", 5, "", "admin", text="private")
    refused(x.r.hand, "198.51.100.1", 5, "", "admin", text="never sent")
    refused(x.r.hand, "0.0.0.0/0", 5, "", "admin", text="too large")
    x.c["mode"] = "on"
    x.r.poke(dirty=True)
    wait(lambda: len(x.names()) == 2)
    x.c["mode"] = "off"
    x.r.poke()
    wait(lambda: x.r.state["state"] == "off" and x.r.api is None)
    x.r.feed([], [("203.0.113.3", "trap", "", "")])
    assert x.r.show({})["total"] == 2 and x.r.empty()["n"] == 2 and not x.names() and x.r.api is None


def test_certificate():
    d = tempfile.mkdtemp()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k", "-out", d + "/c", "-days", "2", "-subj", "/CN=router"], check=True, capture_output=True)
    ros = Ros(cert=(d + "/c", d + "/k"))
    x = Lab(ros, tls=True, mode="off")
    c = m.settings(x.c)
    r = x.r.attempt(c)
    assert not r["ok"] and len(r["cert"]) == 64 and not ros.logins    # no password before the certificate is confirmed
    assert x.r.attempt({**c, "pin": r["cert"]})["name"] == "router-1"
    x.c.update(mode="on", pin="0" * 64)
    x.r.poke()
    wait(lambda: x.r.state["state"] == "error")
    assert "another certificate" in x.r.state["error"] and ros.logins == 1


def test_settings():
    old = m.settings({"host": "192.0.2.1", "password": "x", "pin": "a" * 64})
    assert m.check({"host": "192.0.2.2"}, old)["password"] == "" and m.check({"host": "192.0.2.1", "max": 20}, old)["password"] == "x"
    for d in ({"list4": "a b"}, {"list4": "", "list6": ""}, {"mode": "x"}, {"port": 0}, {"modules": {"waf": {"hits": 0}}}, {"skip": [{"net": "x"}]}, {"mode": "on", "host": "192.0.2.9"}):
        refused(m.check, d, old)
    assert m.check({"modules": {"waf": {"hits": 9}, "evil": {}}}, old)["modules"]["waf"]["hits"] == 9


if __name__ == "__main__":
    for k, f in list(globals().items()):
        if k.startswith("test_"):
            f()
            print("ok", k)
