"""Active monitors: checks against real small servers, and the decision who is out of use."""
import contextlib
import http.server
import os
import socket
import ssl
import subprocess
import sys
import tempfile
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



def pki(d):
    """An authority, a server and two clients, one of them from elsewhere."""
    sh = lambda *a: subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)
    for ca in ("ca", "other"):
        sh("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca + ".key", "-out", ca + ".pem", "-days", "300", "-subj", f"/CN={ca}")
    for n, ca, days in (("server", "ca", "9"), ("client", "ca", "300"), ("stranger", "other", "300")):
        sh("req", "-newkey", "rsa:2048", "-nodes", "-keyout", n + ".key", "-out", n + ".csr", "-subj", f"/CN={n}.example.com")
        sh("x509", "-req", "-in", n + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key", "-CAcreateserial", "-days", days, "-out", n + ".pem")


def test_tls():
    """Client certificate, versions, ciphers and the end of a certificate against real servers."""
    with tempfile.TemporaryDirectory() as d:
        pki(d)

        def server(ver=None, ciphers="", ask=False):
            s, a = web()
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(d + "/server.pem", d + "/server.key")
            if ver:
                c.minimum_version = c.maximum_version = ver
            if ciphers:
                c.set_ciphers(ciphers)
            if ask:
                c.load_verify_locations(d + "/ca.pem")
                c.verify_mode = ssl.CERT_REQUIRED
            s.handle_error = lambda *a: None
            s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
            return a

        def look(a, who="", **o):
            m = monitor.clean({"type": "https", **o})
            return monitor.check(a, {**m, "cert": f"{d}/{who}.pem", "key": f"{d}/{who}.key"} if who else m)
        v2, v3 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
        old, new = server(v2, "ECDHE-RSA-AES128-GCM-SHA256"), server(v3)
        assert look(old)["ok"] and look(new)["tls"].startswith("TLSv1.3 TLS_")
        assert look(old, protocols="TLSv1.3")["why"] == "tls" and look(new, protocols="TLSv1.3")["ok"] and look(new, protocols="TLSv1.2")["why"] == "tls"
        assert look(old, ciphers="ECDHE-RSA-AES128-GCM-SHA256")["ok"] and look(old, ciphers="ECDHE-RSA-AES256-GCM-SHA384")["why"] == "tls"
        assert look(new, ciphers="TLS_AES_128_GCM_SHA256")["why"] == "cipher" and look(new, ciphers="TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES256-GCM-SHA384")["ok"]
        for ver in (v2, v3):
            a = server(ver, ask=True)
            assert look(a, "client")["ok"]
            assert look(a)["why"] in (("need_cert", "tls") if ver == v2 else ("need_cert",)) and look(a, "stranger")["why"] == "need_cert", (ver, look(a), look(a, "stranger"))
        assert look(old, "nobody")["why"] == "own_cert"
        was, monitor.expiry = monitor.expiry, lambda der: time.time() + 9 * 86400 - 60
        try:
            assert look(new, days=7)["ok"] and look(new, days=14)["why"] == "expires" and look(new, days=14)["days"] == 8
        finally:
            monitor.expiry = was
        assert look(new, verify=True)["why"] == "cert"
        m = monitor.clean({"type": "tcp", "tls": True, "send": "GET / HTTP/1.0\\r\\n\\r\\n", "expect": "all ok"})
        assert monitor.check(new, m)["ok"]


def test_tls_settings():
    bad = lambda **o: _refused(lambda: monitor.clean({"type": "https", **o}))
    bad(cert="/etc/shadow", key="/etc/shadow"), bad(cert="/etc/nginx/cert/../x.pem", key="/etc/nginx/cert/a.key"), bad(cert="/etc/nginx/cert/a.pem"), bad(protocols="SSLv3"), bad(ciphers="A;B"), bad(days=999)
    m = monitor.clean({"type": "https", "cert": "/etc/nginx/cert/a.pem", "key": "/etc/nginx/cert/a.key", "days": "14"})
    assert m["cert"] and m["days"] == 14 and "protocols" not in m
    assert "cert" not in monitor.clean({"type": "http", "cert": "/etc/nginx/cert/a.pem", "key": "/etc/nginx/cert/a.key"})
    from sslproxyadmin.ngx import parse
    n = parse("location / {\n    proxy_pass https://192.0.2.1;\n}\n").block[0]
    model.out_tls_write(n, {"cert": "/etc/nginx/cert/a.pem", "key": "/etc/nginx/cert/a.key", "protocols": "TLSv1.3"})
    assert n.get("proxy_ssl_certificate") == ["/etc/nginx/cert/a.pem"] and n.get("proxy_ssl_protocols") == ["TLSv1.3"]
    _refused(lambda: model.out_tls_write(n, {"cert": "/root/x.pem", "key": "/root/x.key"}))
    _refused(lambda: model.out_tls_write(n, {"ciphers": "HIGH; evil on"}))
    model.out_tls_write(n, {"cert": "", "key": "", "protocols": "", "ciphers": ""})
    assert not any(model.out_tls(n).values())


def test_one_server():
    """Monitors of websites and ports: kept in their files, never decide about visitors."""
    from sslproxyadmin import balance, vip
    BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "stack", "base")
    f = {os.path.join(r, x).replace(BASE, "/etc/nginx"): open(os.path.join(r, x), encoding="utf-8").read() for r, _, l in os.walk(BASE) for x in l if x.endswith(".conf")}
    use = lambda ch: [f.pop(k, None) if v is None else f.update({k: v}) for k, v in balance.follow(f, ch).items()]
    loc = {"mod": "", "path": "/", "kind": "proxy", "target": "https://192.0.2.50"}
    s = {"names": ["a.example.com"], "enabled": True, "waf": "off", "pl": 0, "geo": {"mode": "off", "countries": []}, "body": "1m", "buffering": True, "timeout": "60s", "locations": [loc]}
    use(model.site_save(f, None, s)[0])
    plain = {**f}
    x = model.sites(f)[-1]
    assert x["locations"][0].get("monitor") is None
    x["locations"][0]["monitor"] = {"type": "ping", "interval": 5, "act": True, "manual": True}
    use(model.site_save(f, x["id"], x)[0])
    x = model.sites(f)[-1]
    m = x["locations"][0]["monitor"]
    assert m["type"] == "ping" and m["act"] is False and not m.get("manual")
    srv = {"addr": "192.0.2.60:10000", "weight": 1, "max_fails": 1, "fail_timeout": "10s", "max_conns": 0, "backup": False, "down": False}
    use(balance.port_save(f, None, {"name": "calls", "note": "", "listen": "10000", "proto": "udp", "kind": "plain", "servers": [srv], "routes": [], "access": "any", "countries": [], "nets": [], "enabled": True, "monitor": {"type": "ping"}}, True))
    p = next(p for p in balance.ports(f) if p["name"] == "calls")
    assert p["monitor"]["type"] == "ping" and not p["edited"]
    l = monitor.single(f, [x], [p], vip.read(f))
    assert [(g["name"], g["servers"][0]["addr"], g["servers"][0]["url"]) for g in l] == [(f"web:{x['id']}:/", "192.0.2.50:443", "https://192.0.2.50"), ("port:" + p["id"], "192.0.2.60:10000", "tcp://192.0.2.60:10000")]
    use(vip.save(f, None, {"name": "out", "v4": "192.0.2.77"}, [])[0])
    p["monitor"]["src"] = "out"
    assert monitor.single(f, [], [p], vip.read(f))[0]["monitor"]["bind"] == {4: "192.0.2.77"}
    x["locations"][0]["monitor"] = None
    use(model.site_save(f, x["id"], x)[0])
    assert f[x["file"]] == plain[x["file"]], f[x["file"]]


def test_web_page_of_udp():
    m = monitor.web_ports({"type": "https", "port": "", "more": [{"type": "http"}, {"type": "udp", "port": ""}, {"type": "https", "port": 8443}, {"type": "tcp"}]})
    assert m["port"] == 443 and [x.get("port") for x in m["more"]] == [80, "", 8443, None]


def test_seen():
    a = "192.0.2.1:10000"
    assert monitor.seen(a, {"type": "https", "port": 443}) == "192.0.2.1:443" and monitor.seen(a, {"type": "ping"}) == "192.0.2.1" and monitor.seen(a, {"type": "udp"}) == a
    assert monitor.seen("[2001:db8::1]:10000", {"type": "https", "port": 443}) == "[2001:db8::1]:443" and monitor.seen("[2001:db8::1]:10000", {"type": "https", "port": 443, "more": [{"type": "ping"}]}) == "2001:db8::1"


def test_into():
    """In the test of servers the monitor decides."""
    m, no = {"type": "ping", "act": False}, {"ok": False, "why": "silent", "ms": 9}
    t = lambda a: {"server": a, "level": "ok", "steps": [{"k": "ping", "state": "off", "ms": 0}, {"k": "answer", "state": "ok", "ms": 0, "silent": True}], "problems": [{"code": "udp_unknown", "level": "tip", "fixes": [], "args": {}}]}
    r = monitor.into({"level": "ok", "targets": [t("a"), t("b"), t("c")]}, "server", {"a": (m, no), "b": (m, {"ok": True, "ms": 1})})
    a, b, c = r["targets"]
    assert r["level"] == "warn" and a["level"] == "bad" and [s["state"] for s in a["steps"]] == ["bad", "off"] and a["steps"][0]["must"] and [p["code"] for p in a["problems"]] == ["monitor"]
    assert b["level"] == "ok" and [s["state"] for s in b["steps"]] == ["ok", "ok"] and b["problems"][0]["code"] == "udp_silent"
    assert c == t("c")                                           # without a monitor ping stays only a help
    assert monitor.into({"level": "ok", "targets": [t("a")]}, "server", {"a": (m, no)})["level"] == "bad"
    two = {"ok": True, "ms": 3, "checks": [no, {"ok": True, "ms": 3}]}
    r = monitor.into({"level": "ok", "targets": [t("a")]}, "server", {"a": ({**m, "more": [{"type": "tcp"}], "enough": 1}, two)})
    assert r["level"] == "ok" and [(s["k"], s["state"]) for s in r["targets"][0]["steps"]] == [("ping", "warn"), ("answer", "ok"), ("monitor", "ok")]


def _refused(f):
    try:
        f()
    except model.ModelError:
        return
    raise AssertionError("it had to be refused")

if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v()
            print("ok", k)
