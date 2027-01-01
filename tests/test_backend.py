"""The test of a backend against small servers on this computer."""
import http.server
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sslproxyadmin import agent, backtest, model  # noqa: E402

D = tempfile.mkdtemp()


class H(http.server.BaseHTTPRequestHandler):
    seen = {}

    def do_GET(self):
        H.seen = {"path": self.path, **{k.lower(): v for k, v in self.headers.items()}}
        p = self.path
        if p == "/close":
            return
        if p == "/silent":
            time.sleep(3)
            return
        self.send_response(502 if p == "/own" else 500 if p == "/crash" else 403 if p == "/forbidden" else 405 if p == "/method" else 301 if p in ("/loop", "/away") else 404 if p == "/missing" else 200)
        self.send_header("Content-Length", "31")
        if p == "/big":
            self.send_header("X-Big", "a" * 20000)
        if p == "/twice":
            self.send_header("Content-Length", "31")
        if p == "/date":
            self.send_header("Date", "again")
        if p in ("/loop", "/away"):
            self.send_header("Location", "https://app.example.com/loop" if p == "/loop" else "https://other.example.com/")
        self.end_headers()
        self.wfile.write(b"<title>Mail &amp; more</title>....")

    def log_message(self, *a):
        pass


def serve(cert=None):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.daemon_threads = True
    s.handle_error = lambda *a: None
    if cert:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(f"{D}/{cert}.pem", f"{D}/{cert}.key")
        s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]


def make(name, days="30"):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{D}/{name}.key", "-out", f"{D}/{name}.pem", "-days", days, "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}"], check=True, stderr=subprocess.DEVNULL)


def run(url, path="/", verify=False, name="app.example.com", ca="mail.example.com", group=None, loc="/"):
    return backtest.run(url, {"host": "app.example.com", "name": name, "verify": verify, "ca": f"{D}/{ca}.pem", "path": path, "uri": backtest.uri(url, loc, "", path), "agent": "t", "buffer": 16384,
                              "info": lambda p: agent.cert_info(p)[0]}, group)


def codes(r):
    return [p["code"] for p in r["problems"]] + [p["code"] for x in r["targets"] for p in x["problems"]]


def fixes(r):
    return [f for x in r["targets"] for p in x["problems"] for f in p["fixes"]]


def test_names():
    c = backtest.covers
    assert c("*.example.com", "a.example.com") and not c("*.example.com", "a.b.example.com") and not c("*.example.com", "example.com") and c("A.example.com", "a.example.com")
    assert backtest.better_name(["*.example.com"], "mail.example.com", "x.example.org") == "mail.example.com"
    assert backtest.better_name(["mail.example.com"], "192.0.2.1", "x.example.org") == "mail.example.com"
    assert backtest.uri("https://a/b/", "/mail/", "", "/mail/x") == "/b/x" and backtest.uri("https://a", "/mail/", "", "/mail/x") == "/mail/x"


def test_plain():
    p = serve()
    u = f"http://127.0.0.1:{p}"
    r = run(u)
    page = r["targets"][0]["steps"][-1]
    assert r["level"] == "ok" and page["code"] == 200 and page["title"] == "Mail & more" and not codes(r)
    assert H.seen["host"] == "app.example.com" and H.seen["x-forwarded-proto"] == "https"
    for path, code in {"/big": "big", "/twice": "twice", "/own": "behind", "/crash": "own_5xx", "/loop": "loop", "/close": "closed"}.items():
        r = run(u, path)
        assert codes(r) == [code] and r["level"] == "bad", (path, r)
    assert codes(run(u, "/missing")) == ["missing"] and codes(run(u, "/away")) == ["elsewhere"]
    assert codes(run(u, "/date")) == []
    assert codes(run(u, "/forbidden")) == ["forbidden"] and run(u, "/forbidden")["level"] == "warn"
    assert codes(run(u, "/method")) == ["method"] and run(u, "/method")["level"] == "ok"
    backtest.ANSWER = 1
    assert codes(run(u, "/silent")) == ["silent"]
    backtest.ANSWER = 15
    r = run(f"https://127.0.0.1:{p}")
    assert codes(r) == ["plain"] and fixes(r)[0] == {"do": "scheme", "v": "http"}


def test_certificate():
    make("mail.example.com")
    make("app.example.com")
    p = serve("mail.example.com")
    u = f"https://127.0.0.1:{p}"
    r = run(u, verify=True)
    assert codes(r) == ["cert_name"] and r["level"] == "bad" and fixes(r)[0] == {"do": "ssl_name", "v": "mail.example.com"}, r
    r = run(u, verify=True, name="mail.example.com")
    assert r["level"] == "ok" and not codes(r), r
    assert codes(run(u, verify=True, name="mail.example.com", ca="app.example.com")) == ["cert_self"]
    assert run(u)["level"] == "ok" and not codes(run(u))
    assert codes(run(u, name="mail.example.com")) == ["could_verify"]


def test_addresses():
    p = serve()
    dead = backtest.socket.socket()
    dead.bind(("127.0.0.1", 0))
    q = dead.getsockname()[1]
    assert codes(run(f"http://127.0.0.1:{q}")) == ["refused"]
    r = run("http://pool", group=[f"127.0.0.1:{p}", f"127.0.0.1:{q}"])
    assert codes(r) == ["some_dead"] and r["level"] == "warn" and len(r["targets"]) == 2
    assert run("http://pool", group=[])["level"] == "bad"
    was = backtest.resolve
    backtest.resolve = lambda h, p: ([], 5, "unknown")
    assert codes(run("http://nowhere.example.com")) == ["dns"]
    backtest.resolve = was


def test_name_in_configuration():
    n = model.parse("location /mail/ {\n    proxy_ssl_name mail.example.com; # by hand\n    proxy_pass https://192.0.2.5;\n}\n").block[0]
    l = model._loc(n, 0)
    assert l["ssl_name"] == "mail.example.com"
    for d, want in (({}, "mail.example.com"), ({"ssl_name": "a.example.com"}, "a.example.com"), ({"ssl_name": ""}, ""), ({"ssl_name": "b.example.com"}, "b.example.com")):
        x = {**l, **d}
        if not d:
            x.pop("ssl_name")
        model._apply_loc(None, n, x, [])
        assert model.ssl_name(n) == want, d
    for bad in ("a b.example.com", "x;y.example.com", "*.example.com"):
        try:
            model._apply_loc(None, n, {**l, "ssl_name": bad}, [])
        except model.ModelError:
            continue
        raise AssertionError(bad)


def test_ports():
    import socket, threading
    o = {"proto": "tcp", "tls": False, "pp": False, "name": "", "info": lambda p: agent.cert_info(p)[0]}
    def tcp(say):
        s = socket.create_server(("127.0.0.1", 0))
        def loop():
            while True:
                try: c = s.accept()[0]
                except OSError: return
                if say is None: keep.append(c)
                else: c.sendall(say); c.close()
        threading.Thread(target=loop, daemon=True).start()
        return s.getsockname()[1]
    keep, ask = [], lambda p, **x: backtest.ports([f"127.0.0.1:{p}"], {**o, **x})
    last = lambda r: r["targets"][0]["steps"][-1]
    r = ask(tcp(b"220 mail.example.com ready\r\n"))
    assert r["level"] == "ok" and last(r)["text"] == "220 mail.example.com ready", r
    r = ask(tcp(b""))
    assert r["level"] == "warn" and codes({"problems": [], **r}) == ["port_closes"], r
    wait = backtest.WAIT; backtest.WAIT = .3
    r = ask(tcp(None))
    assert r["level"] == "ok" and last(r)["waits"], r
    r = ask(tcp(b"hello\r\n"), tls=True)
    assert codes({"problems": [], **r}) == ["port_plain"], r
    d = socket.create_server(("127.0.0.1", 0)); dead = d.getsockname()[1]; d.close()
    r = backtest.ports([f"127.0.0.1:{dead}", f"127.0.0.1:{tcp(b'x')}"], o)
    assert r["level"] == "warn" and codes({"problems": [], **r}) == ["refused"], r
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0)); p = u.getsockname()[1]
    assert ask(p, proto="udp")["targets"][0]["problems"][0]["code"] in ("udp_silent", "udp_unknown")
    was, seen = (backtest.ping, backtest.alive), []
    for on in (443, 0):                                          # a server that does not answer to ping
        backtest.ping, backtest.alive = lambda ip: -1, lambda ip: on
        x = ask(p, proto="udp")["targets"][0]
        seen.append((x["level"], x["steps"][0]["state"], x["problems"][0]["code"]))
    backtest.ping, backtest.alive = was
    assert seen == [("ok", "ok", "udp_silent"), ("warn", "off", "udp_unknown")], seen
    threading.Thread(target=lambda: [u.sendto(b"ok", u.recvfrom(99)[1]) for _ in range(8)], daemon=True).start()
    r = ask(p, proto="udp")
    assert last(r)["size"] == 2 and r["level"] == "ok", r
    u.close(); backtest.WAIT = 1.5
    r = ask(dead, proto="udp")
    assert codes({"problems": [], **r}) == ["udp_closed"], r
    was, backtest.resolve = backtest.resolve, lambda h, p: ([], 1, "unknown")
    r = backtest.ports(["no.example.com:5"], o); backtest.resolve = was
    assert r["level"] == "bad" and r["targets"][0]["problems"][0]["code"] == "dns"


if __name__ == "__main__":
    try:
        for k, f in list(globals().items()):
            if k.startswith("test_"):
                f()
                print("ok", k)
    finally:
        shutil.rmtree(D)
