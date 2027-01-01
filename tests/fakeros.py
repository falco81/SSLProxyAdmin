"""A small imitation of the API of RouterOS for tests: address lists, rules, tags, and everything that was sent to it.
python3 fakeros.py PORT [CERT KEY]  runs it alone; user api, password secret."""
import re
import socketserver
import ssl
import sys
import threading
import time


class Ros(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    def __init__(self, port=0, cert=None):
        self.data = {"/ip/firewall/address-list": [], "/ipv6/firewall/address-list": [], "/ip/firewall/filter": [], "/ip/firewall/raw": [], "/ipv6/firewall/filter": [], "/ipv6/firewall/raw": []}
        self.n, self.log, self.logins, self.socks, self.glitch, self.lock, self.tls = 0, [], 0, [], 0, threading.RLock(), None
        if cert:
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(*cert)
        super().__init__(("127.0.0.1", port), Talk)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def put(self, path, **v):
        with self.lock:
            self.n += 1
            x = {".id": f"*{self.n:X}", **{k.replace("_", "-"): str(a) for k, a in v.items()}}
            m = re.fullmatch(r"(\d+)s", x.get("timeout", ""))
            x["until"] = time.time() + int(m[1]) if m else 0
            self.data[path].append(x)
            return x[".id"]

    def rows(self, path, name=None):
        with self.lock:
            self.data[path] = [x for x in self.data[path] if not x["until"] or x["until"] > time.time()]
            return [x for x in self.data[path] if name is None or x.get("list") == name]

    def cut(self):
        for s in self.socks:
            try:
                s.shutdown(2)
            except OSError:
                pass
        self.socks = []


class Talk(socketserver.BaseRequestHandler):
    def word(self):
        b = self.f.read(1)
        if not b:
            raise EOFError
        n = b[0]
        more = 0 if n < 0x80 else 1 if n < 0xC0 else 2 if n < 0xE0 else 3
        n = int.from_bytes(bytes([n & 0xFF >> more + 1]) + self.f.read(more), "big")
        return self.f.read(n).decode()

    def say(self, *w):
        out = b""
        for x in [*w, *([".tag=" + self.tag] if self.tag else [])]:
            b = x.encode()
            n = len(b)
            out += (bytes([n]) if n < 0x80 else (n | 0x8000).to_bytes(2, "big")) + b
        self.request.sendall(out + b"\0")

    def handle(self):
        s = self.server
        if s.tls:
            self.request = s.tls.wrap_socket(self.request, server_side=True)
        s.socks.append(self.request)
        self.f, ok = self.request.makefile("rb"), False
        try:
            while True:
                w = []
                while (x := self.word()):
                    w.append(x)
                if not w:
                    continue
                self.tag = next((x[5:] for x in w if x.startswith(".tag=")), "")
                a = dict(x[1:].split("=", 1) for x in w if x[0] == "=")
                s.log.append([x for x in w if x[:5] != ".tag="])
                if w[0] == "/login":
                    s.logins += 1
                    ok = a == {"name": "api", "password": "secret"}
                    self.say("!done") if ok else (self.say("!trap", "=message=invalid user name or password (6)"), self.say("!done"))
                    continue
                if not ok:
                    self.say("!fatal", "not logged in")
                    return
                path, _, cmd = w[0].rpartition("/")
                if cmd == "print" and path.startswith("/system"):
                    self.say("!re", "=name=router-1") if "identity" in path else self.say("!re", "=version=7.18 (stable)", "=board-name=Test")
                elif cmd == "print":
                    if s.glitch:
                        s.glitch -= 1
                        self.say("!trap", "=message=no such item (4)")
                        self.say("!done")
                        continue
                    q = [x[1:].split("=", 1) for x in w if x[0] == "?" and x[1] != "#"]
                    for x in s.rows(path):
                        if not q or any(x.get(k) == v for k, v in q):
                            left = int(x["until"] - time.time())
                            self.say("!re", *(f"={k}={v}" for k, v in x.items() if k not in ("until", "timeout")), *([f"=timeout={left // 86400}d{left % 86400 // 3600}h{left % 3600 // 60}m{left % 60}s", "=dynamic=true"] if x["until"] else []))
                elif cmd == "add":
                    if any(x["address"] == a["address"] for x in s.rows(path, a["list"])):
                        self.say("!trap", "=message=failure: already have such entry")
                    else:
                        self.say("!done", "=ret=" + s.put(path, **a))
                        continue
                elif cmd == "remove":
                    if not any(x[".id"] == a[".id"] for x in s.rows(path)):
                        self.say("!trap", "=message=no such item")
                    else:
                        s.data[path] = [x for x in s.data[path] if x[".id"] != a[".id"]]
                else:
                    self.say("!trap", "=message=no such command")
                self.say("!done")
        except (EOFError, OSError, ValueError):
            pass


if __name__ == "__main__":
    r = Ros(int(sys.argv[1]), sys.argv[2:4] or None)
    for p, ip in (("/ip/firewall/address-list", "192.0.2.50"), ("/ipv6/firewall/address-list", "2001:db8:50::1/128")):
        r.put(p, list="Management", address=ip)
    r.put("/ip/firewall/raw", chain="prerouting", action="drop", src_address_list="SSLProxyAdmin")
    while True:
        time.sleep(5)
        print({p: len(r.rows(p)) for p in list(r.data)[:2]}, "logins", r.logins, flush=True)
