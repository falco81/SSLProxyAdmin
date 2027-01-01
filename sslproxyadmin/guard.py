"""Checks visitors for sites that ask for it: a browser solves a small task and gets a signed cookie, which nginx then verifies by itself.

A separate service without any rights. It knows only the secret of the cookie. Nothing is stored about visitors."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONF = os.environ.get("SPA_SHIELD", "/etc/nginx/conf.d/04-shield.conf")
PORT = int(os.environ.get("SPA_GUARD_PORT", "8448"))
BITS, VALID, HOURS = 15, 300, 24
_secret: dict = {"at": None, "v": ""}

TEXT = {"cs": ("Ověření prohlížeče", "Kontrolujeme, že stránku otevírá člověk, ne robot. Za okamžik budete pokračovat.", "Ověření se nepodařilo. Načtěte stránku znovu.", "Pro pokračování zapněte JavaScript."),
        "sk": ("Overenie prehliadača", "Kontrolujeme, či stránku otvára človek, nie robot. O chvíľu budete pokračovať.", "Overenie sa nepodarilo. Načítajte stránku znova.", "Na pokračovanie zapnite JavaScript."),
        "en": ("Checking your browser", "We are checking that a person opens this page, not a robot. You will continue in a moment.", "The check failed. Load the page again.", "Turn on JavaScript to continue.")}
PAGE = """<!doctype html><html lang="%(lang)s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>%(title)s</title><style>
:root{color-scheme:light dark;--g:#e7f0ee;--i:#0c2b2e;--d:#4a6c6d;--p:#17b590}@media(prefers-color-scheme:dark){:root{--g:#0e2529;--i:#ecf7f3;--d:#abcac5;--p:#5fe3c0}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--g);color:var(--i);font:17px/1.55 system-ui,sans-serif}main{max-width:26rem;padding:2rem}h1{font-size:1.5rem;margin:0 0 .6rem}p{margin:0;color:var(--d)}
i{display:block;height:5px;border-radius:5px;background:color-mix(in srgb,var(--p) 25%%,transparent);margin:1.6rem 0;overflow:hidden}i::after{content:"";display:block;height:100%%;width:35%%;border-radius:5px;background:var(--p);animation:m 1.2s ease-in-out infinite alternate}@keyframes m{to{transform:translateX(186%%)}}@media(prefers-reduced-motion:reduce){i::after{animation:none}}</style></head>
<body><main><h1>%(title)s</h1><p id="t">%(text)s</p><i></i><noscript><p>%(nojs)s</p></noscript></main><script>(async()=>{const c=%(c)s,t=document.getElementById("t");try{const e=new TextEncoder();let n=0;for(;;){const k=[];for(let j=0;j<256;j++)k.push(crypto.subtle.digest("SHA-256",e.encode(c.c+":"+(n+j))).then(b=>{const v=new DataView(b);return v.getUint32(0)>>>(32-c.b)===0}));const r=(await Promise.all(k)).indexOf(true);if(r>=0){n+=r;break}n+=256}
const r=await fetch("/.spa-guard",{method:"POST",body:JSON.stringify({c:c.c,n,w:!!navigator.webdriver})});if(!r.ok)throw 0;location.reload()}catch(x){t.textContent=%(fail)s;document.querySelector("i").remove()}})()</script></body></html>"""


def secret() -> str:
    try:
        at = os.stat(CONF).st_mtime_ns
        if at != _secret["at"]:
            with open(CONF, encoding="utf-8") as f:
                _secret.update(at=at, v=json.loads(re.match(r"#@ (\{.*\})", f.readline()).group(1)).get("secret", ""))
    except (OSError, ValueError, AttributeError):
        pass
    return _secret["v"]


def sign(ip: str, t: int) -> str:
    return hmac.new(("task " + secret()).encode(), f"{ip} {t}".encode(), "sha256").hexdigest()[:32]


def solved(c: str, n: int) -> bool:
    return int.from_bytes(hashlib.sha256(f"{c}:{n}".encode()).digest()[:4], "big") >> (32 - BITS) == 0


def check(ip: str, d: dict) -> bool:
    try:
        t, s = str(d["c"]).split(".")
        return not d.get("w") and 0 <= time.time() - int(t) <= VALID and hmac.compare_digest(s, sign(ip, int(t))) and solved(d["c"], int(d["n"]))
    except (KeyError, ValueError, TypeError):
        return False


def cookies(ip: str) -> list[str]:
    until = int(time.time()) + HOURS * 3600
    h = base64.urlsafe_b64encode(hashlib.md5(f"{until}{ip} {secret()}".encode()).digest()).decode().rstrip("=")   # noqa: S324  the only form that nginx can verify
    a = f"Path=/; Max-Age={HOURS * 3600}; Secure; HttpOnly; SameSite=Lax"
    return [f"spa_ok={h}; {a}", f"spa_until={until}; {a}"]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version, timeout = "guard", "", 15

    def log_message(self, *a):
        pass

    def out(self, code, body=b"", head=()):
        self.send_response(code)
        for k, v in [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), *head]:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        ip = self.headers.get("X-Real-IP") or ""
        if self.path != "/.spa-guard" or not secret():
            return self.do_GET()
        try:
            d = json.loads(self.rfile.read(n)) if 0 < n <= 2048 else {}
        except ValueError:
            d = {}
        if isinstance(d, dict) and check(ip, d):
            return self.out(204, b"", [("Set-Cookie", c) for c in cookies(ip)])
        self.out(403)

    def do_GET(self):
        ip, t = self.headers.get("X-Real-IP") or "", int(time.time())
        lang = next((x for x in re.findall(r"[a-z]{2}", self.headers.get("Accept-Language", "")[:200].lower()) if x in TEXT), "en")
        a, b, c, e = TEXT[lang]
        self.out(200, (PAGE % {"lang": lang, "title": a, "text": b, "nojs": e, "fail": json.dumps(c), "c": json.dumps({"c": f"{t}.{sign(ip, t)}", "b": BITS})}).encode())

    do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_PROPFIND = do_GET


def main():
    s = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    s.daemon_threads = True
    s.serve_forever()


if __name__ == "__main__":
    main()
