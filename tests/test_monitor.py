"""Active monitors: checks against real small servers, and the decision who is out of use."""
import contextlib
import http.server
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sslproxyadmin import balance, model, monitor  # noqa: E402

state = {"code": 200, "text": "all ok", "slow": 0, "last": None}


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        state["last"] = (self.command, self.path, dict(self.headers), self.rfile.read(n))
        b = state["text"].encode()
        self.send_response(state["code"])
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            slow = state["slow"]
            for c in [b[i:i + 1] for i in range(len(b))] if slow else [b]:
                with contextlib.suppress(OSError):
                    self.wfile.write(c)
                    self.wfile.flush()
                time.sleep(slow)

    do_POST = do_HEAD = do_GET

    def log_message(self, *a):
        pass


def web():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"127.0.0.1:{s.server_port}"


def talk(kind, hello=b"", reply=lambda b: b):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))

    def run():
        while True:
            if kind == socket.SOCK_DGRAM:
                b, a = s.recvfrom(2000)
                r = reply(b)
                r and s.sendto(r, a)
            else:
                c = s.accept()[0]
                with contextlib.suppress(OSError), c:
                    c.sendall(hello)
                    b = c.recv(2000)
                    b and c.sendall(reply(b))
                    c.recv(1)
    if kind == socket.SOCK_STREAM:
        s.listen()
    threading.Thread(target=run, daemon=True).start()
    return f"127.0.0.1:{s.getsockname()[1]}"


def refuses(f, *a):
    try:
        f(*a)
    except model.ModelError:
        return True
    return False


C = lambda **k: monitor.clean({"timeout": 1, **k})


def test_settings():
    for bad in ({"type": "x"}, {"path": "no"}, {"path": "/a b"}, {"codes": "abc"}, {"codes": "300-200"}, {"codes": ""}, {"method": "DELETE"}, {"headers": [["a b", "c"]]}, {"headers": [["a", "b\r\nc: d"]]}, {"headers": [["Host", "x"]]},
                {"host": "a b"}, {"interval": 0}, {"fall": 0}, {"port": 70000}, {"type": "tcp", "send": "\\q"}, {"type": "udp", "send": "\\x1"}, {"has": "x" * 301}):
        assert refuses(monitor.clean, bad), bad
    assert monitor.raw("a\\r\\n\\x00\\\\b\\0") == b"a\r\n\0\\b\0" and monitor.raw("ž") == "ž".encode() and monitor.raw("\\xff") == b"\xff"
    m = C(type="tcp", path="bad", expect="220")
    assert m == monitor.clean(m) and "path" not in m


def test_web():
    s, a = web()
    ok = lambda **k: monitor.check(a, C(**k))
    assert ok()["ok"] and ok()["code"] == 200 and state["last"][2]["Host"] == a
    ok(path="/health?x=1", host="app.example.com", headers=[["X-Check", "yes"], ["User-Agent", "me"]])
    c, p, h, _ = state["last"]
    assert (c, p, h["Host"], h["X-Check"], h["User-Agent"]) == ("GET", "/health?x=1", "app.example.com", "yes", "me")
    assert ok(method="POST", body="a=ž")["ok"] and state["last"][3] == "a=ž".encode()
    assert ok(method="HEAD", has="nothing")["ok"]
    assert ok(has="all ok")["ok"] and ok(has="db")["why"] == "text" and ok(hasnt="ok")["why"] == "forbidden"
    state["code"] = 503
    r = ok()
    assert not r["ok"] and r["why"] == "code" and r["code"] == 503 and ok(codes="200, 500-599")["ok"]
    state.update(code=200, slow=.3)
    t = time.time()
    assert ok(has="x")["why"] == "timeout" and time.time() - t < 2                       # drops of data do not make it longer
    state["slow"] = 0
    assert monitor.check(a, C(type="https"))["why"] == "tls"
    s.shutdown()
    s.server_close()
    assert ok()["why"] == "refused"


def test_services():
    a = talk(socket.SOCK_STREAM, b"220 mail ready\r\n", lambda b: b"+PONG\r\n" if b == b"PING\r\n" else b"?")
    assert monitor.check(a, C(type="tcp"))["ok"]
    r = monitor.check(a, C(type="tcp", expect="220"))
    assert r["ok"] and r["got"] == "220 mail ready"
    assert monitor.check(a, C(type="tcp", send="PING\\r\\n", expect="+PONG"))["ok"] and monitor.check(a, C(type="tcp", expect="SSH-"))["why"] == "text"
    assert monitor.check(talk(socket.SOCK_STREAM), C(type="tcp", expect="x"))["why"] == "silent"
    u = talk(socket.SOCK_DGRAM, reply=lambda b: b"SP" if b == b"\1\0" else b"")
    assert monitor.check(u, C(type="udp", send="\\x01\\0", expect="SP"))["ok"] and monitor.check(u, C(type="udp", send="x"))["why"] == "silent"
    assert monitor.check("127.0.0.1:1", C(type="tcp", port=a.split(":")[1]))["ok"]
    assert monitor.check("127.0.0.1:1", C(type="tcp"))["why"] == "refused" and monitor.check("nobody.invalid:1", C(type="tcp"))["why"] == "dns"


def test_decisions():
    up = {"192.0.2.1:80": True, "192.0.2.2:80": True}
    old, monitor.check = monitor.check, lambda a, m: {"ok": up[a], "ms": 1, **({} if up[a] else {"why": "refused"})}
    try:
        f = {model.DEFAULT: ""}
        f.update(balance.pool_save(f, None, {"name": "web", "servers": [{"addr": a} for a in up], "method": "", "sticky": "", "monitor": {"type": "tcp", "fall": 2, "rise": 2}}))
        puts = []

        def put(ch, base):
            puts.append(ch)
            f.update(ch)
        m = monitor.Monitors(lambda: dict(f), put)
        out = lambda: [s["addr"][8] for s in balance.pools(f)[0]["servers"] if s["out"]]

        def round_():
            for x in m.state.values():
                x["due"] = 0
            m.next = 0
            m.step()
            end = time.time() + 2
            while any(x["busy"] for x in m.state.values()) and time.time() < end:
                time.sleep(.005)
            m.next = 0
            m.apply(f)
        round_()
        assert not puts and all(x["ok"] for x in m.state.values())
        up["192.0.2.2:80"] = False
        round_()
        assert out() == []                                       # one failure is not enough
        round_()
        assert out() == ["2"] and m.events[-1]["why"] == "refused"
        n = len(puts)
        round_()
        assert len(puts) == n                                    # nothing is written again
        up["192.0.2.1:80"] = False
        round_(), round_()
        assert out() == []                                       # all fail: nobody is out
        up["192.0.2.1:80"] = True
        round_(), round_()
        assert out() == ["2"]
        # a restart of the helper remembers it from the file, and does not trust the first success
        m = monitor.Monitors(lambda: dict(f), put)
        up["192.0.2.2:80"] = True
        round_()
        assert out() == ["2"]
        round_()
        assert out() == [] and "down" not in f[balance.POOLS]
        # a failure of writing is shown and tried again later

        def broken(ch, base):
            raise ValueError("no")
        m.put, up["192.0.2.2:80"] = broken, False
        round_(), round_()
        assert m.show()["error"] == "no" and m.next > time.monotonic() + 30
    finally:
        monitor.check = old


if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v()
            print("ok", k)
