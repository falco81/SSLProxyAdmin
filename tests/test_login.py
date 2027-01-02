"""Sign-in before websites: RADIUS against a small server, LDAP coding, settings of a site in its files, connectors, and the service itself."""
import hashlib
import hmac
import os
import socket
import struct
import sys
import tempfile
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from sslproxyadmin import ldap, login, model, people, radius, signin  # noqa: E402
from test_core import fixture  # noqa: E402

BAD = 0


def ok(name, x):
    global BAD
    BAD += not x
    print("ok  " if x else "BAD ", name)


def refused(f, *a, **k):
    try:
        f(*a, **k)
    except (model.ModelError, radius.RadiusError, ldap.LdapError) as e:
        return getattr(e, "code", "") or str(e)
    return None


# ----------------------------------------------------------------- RADIUS
SECRET = b"a shared secret"
MODE = {"sign": True, "secret": SECRET}
SEEN = []


def reveal(v, auth):
    out, last = b"", auth
    for i in range(0, len(v), 16):
        out += bytes(a ^ b for a, b in zip(v[i:i + 16], hashlib.md5(MODE["secret"] + last).digest()))
        last = v[i:i + 16]
    return out.rstrip(b"\0").decode(errors="replace")


def server(s):
    while True:
        b, who = s.recvfrom(4096)
        a = {k: v for k, v, _ in radius.attrs(b)}
        zero = b.replace(a[80], bytes(16))
        pw = reveal(a[2], b[4:20])
        SEEN.append((a[1].decode(), pw, hmac.compare_digest(hmac.new(SECRET, zero, "md5").digest(), a[80]), a.get(24)))
        code, more = (11, radius.attr(18, b"next code") + radius.attr(24, b"state-1")) if pw == "first" else (2, b"") if pw == "123456" or a.get(24) == b"state-1" and pw == "second" else (3, b"")
        ma = b"\x50\x12" + bytes(16) if MODE["sign"] else b""
        body = ma + more
        h = struct.pack(">BBH", code, b[1], 20 + len(body))
        if ma:
            body = b"\x50\x12" + hmac.new(MODE["secret"], h + b[4:20] + body, "md5").digest() + more
        s.sendto(h + hashlib.md5(h + b[4:20] + body + MODE["secret"]).digest() + body, who)


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
threading.Thread(target=server, args=(s,), daemon=True).start()
o = {**login.OTP, "servers": [f"127.0.0.1:{s.getsockname()[1]}"], "secret": SECRET.decode(), "timeout": 1, "tries": 1}
ok("a right code", radius.ask(o, "novak@example.com", "123456")["answer"] == "accept")
ok("the server got the name and the code, signed", SEEN[-1][:3] == ("novak@example.com", "123456", True))
ok("a wrong code", radius.ask(o, "novak", "000000")["answer"] == "reject")
r = radius.ask(o, "novak", "first")
ok("the server asks for more", r["answer"] == "challenge" and r["state"] == b"state-1")
ok("the second answer carries the state", radius.ask(o, "novak", "second", r["state"])["answer"] == "accept")
MODE["sign"] = False
ok("an unsigned acceptance is not believed", refused(radius.ask, o, "novak", "123456") is not None)
ok("only when it is allowed", radius.ask({**o, "signed": False}, "novak", "123456")["answer"] == "accept")
MODE.update(sign=True, secret=b"another")
ok("an answer made with another secret is not believed", refused(radius.ask, o, "novak", "123456") is not None)
MODE["secret"] = SECRET

# ------------------------------------------------------------------- LDAP
ok("numbers", ldap.num(127) == b"\x02\x01\x7f" and ldap.num(128) == b"\x02\x02\x00\x80")
ok("long values", ldap.ber(4, b"x" * 300)[:4] == b"\x04\x82\x01\x2c")
ok("a name cannot change a question", ldap.eq("uid", "*)(uid=*").endswith(ldap.text("*)(uid=*")))
ok("parts of an answer", ldap.parts(ldap.num(5) + ldap.text("a")) == [(2, b"\x05"), (4, b"a")])
c = ldap.Ldap.__new__(ldap.Ldap)
ok("an empty password is never sent", refused(c.bind, "cn=a", "") is not None)
ok("an identifier of an account", people.sid(bytes.fromhex("010500000000000515000000010000000200000003000000f4010000")) == "S-1-5-21-1-2-3-500")

# ---------------------------------------------------------- files of a site
F = fixture()
k = next(x for x in model.sites(F) if not x.get("admin"))
SIGN = {"on": True, "steps": "otp_dir", "dir": "ad", "otp": "otp", "groups": ["VPN"], "pass": ["user"], "free": ["/api"]}


def save(files, **d):
    now = next(x for x in model.sites(files) if x["id"] == k["id"])
    out = model.site_save(files, k["id"], {**now, **d})[0]
    return {p: t for p, t in {**files, **out}.items() if t is not None}


G = save(F, signin=SIGN)
now = next(x for x in model.sites(G) if x["id"] == k["id"])["signin"]
ok("settings are read back", all(now[a] == b for a, b in SIGN.items()))
t = G[login.path(k["id"])]
ok("everything is asked about first", "auth_request /.spa-login/check;" in t and login.UPSTREAM in G)
ok("headers about a person cannot be sent by a visitor", 'proxy_set_header X-Remote-User $login_user;' in t and 'proxy_set_header X-Remote-Groups "";' in t)
ok("large uploads can be asked about", "client_max_body_size 0;" in t[t.index("/check {"):t.index("location ^~")])
page = t[t.index("location ^~"):t.index("location @spa_login")]
ok("the WAF watches the sign-in page", "modsecurity off" not in page and "ARGS:password" in page and "modsecurity off" in t[t.index("/check {"):t.index("location ^~")])
H = save(G, signin={**SIGN, "on": False})
ok("switched off, settings stay", next(x for x in model.sites(H) if x["id"] == k["id"])["signin"]["groups"] == ["VPN"] and "auth_request" not in H[login.path(k["id"])] and "login-" not in H[next(p for p in H if p.endswith(k["id"] + ".conf") and "/conf.d/" in p)])
ok("without changes nothing is written", not {p for p, x in save(G).items() if G.get(p) != x})
for name, d in {"a certificate needs client certificates": {"cert": "password"}, "a path of everything": {"free": ["/"]}, "everybody as a network": {"nets": ["0.0.0.0/0"]}, "codes without a server": {"otp": ""}, "text in a path": {"free": ["/a; return 200"]}, "a wrong step": {"steps": "none"}}.items():
    ok("refused: " + name, refused(save, G, signin={**SIGN, **d}) is not None)

# ------------------------------------------------------------- connectors
A = {"name": "Company AD", "kind": "ad", "servers": ["dc1.example.com"], "user": "proxy@example.com", "password": "secret-1"}
a = login.connector("dirs", A, None, set())
ok("a new directory is encrypted and verified", a["tls"] == "ldaps" and a["verify"])
ok("an empty password keeps the stored one", login.connector("dirs", {**A, "password": "", "groups": ["VPN"]}, a, {a["id"]})["password"] == "secret-1")
ok("it never goes to another server", refused(login.connector, "dirs", {**A, "password": "", "servers": ["evil.example.net"]}, a, {a["id"]}) is not None)
ok("nor without encryption", refused(login.connector, "dirs", {**A, "password": "", "tls": "plain"}, a, {a["id"]}) is not None)
ok("passwords are not shown", "secret-1" not in str(login.shown({"dirs": [a], "otps": [], "guard": login.GUARD})))

# ------------------------------------------------------------- the service
for x in ("https://evil.example.net/", "//evil.example.net", "/\\evil.example.net", "/a\r\nSet-Cookie: x=1", "javascript:alert(1)", ""):
    ok(f"does not lead away: {x!r}", signin.target(x) == "/")
ok("leads back", signin.target("/mail/?_task=mail") == "/mail/?_task=mail")
ok("addresses of one home count together", signin.place("2001:db8:1:2:3::4") == signin.place("2001:db8:1:2:ffff::1") != signin.place("2001:db8:1:3::1"))
ok("text of a visitor is not a page", "<script>" not in signin.h("<script>\"'"))
V = {"t": signin.T["en"], "lang": "en", "host": "www.example.com", "owner": None, "flow": "x"}
signin.conf["key"] = "0" * 64
ONE, ST = {**login.DEFAULT, "on": True, "steps": "otp_dir", "dir": "a", "otp": "b"}, {"step": "password", "byname": True, "who": {"dn": "cn=x", "sam": "novak", "upn": "", "name": "Jan <b>Novak", "typed": "novak"}}
t = signin.form(V, login.clean(ONE), ST, "/")
ok("after the code there is the real name and no field for another one", "Jan &lt;b&gt;Novak" in t and 'name="user"' not in t and 'name="password"' in t and "<label>User" not in t)
ok("the field for password managers is not seen", "hidden readonly" in t and "[hidden]{display:none!important}" in signin.STYLE)
t = signin.form(V, login.clean({**ONE, "switch": True}), ST, "/")
ok("another account can be allowed", 'name="user" value="novak"' in t and "Jan &lt;b&gt;Novak" in t)
ok("before the code is right the real name is not told", "Jan" not in signin.form(V, login.clean(ONE), {**ST, "step": "challenge"}, "/"))
ok("another account only for the password after a code", not login.clean({**ONE, "steps": "dir", "switch": True})["switch"] and not signin.may_switch({**ONE, "switch": True}, {"step": "challenge"}) and not signin.may_switch(ONE, ST))
ok("settings from before the update keep people signed in", "switch" not in login.needs_again(ONE) and login.needs_again(ONE) != login.needs_again({**ONE, "switch": True}))
ok("settings from before the update mean the same", "typed" not in login.needs_again(ONE) and login.needs_again(ONE) == login.needs_again({**ONE, "lang": "cs"}))
ME = {"dn": "cn=y", "sam": "falco", "upn": "falco@example.com", "name": "Falco Tester"}
W, CRT = {**V, "owner": ME}, {**ONE, "cert": "same"}
t = signin.form(W, login.clean(CRT), {}, "/")
ok("the name comes from the certificate", 'name="user"' not in t and "Falco Tester" in t and "falco</small>" in t and 'name="code"' in t)
ok("it can be typed when the site says so", 'name="user"' in signin.form(W, login.clean({**CRT, "typed": True}), {}, "/") and login.clean({**CRT, "typed": True})["typed"])
ok("typing makes sense only with a certificate and a form", not login.clean({**ONE, "typed": True})["typed"] and not login.clean({**CRT, "steps": "dir", "cert": "password", "typed": True})["typed"])
ok("the person of the code is not replaced by the certificate", signin.given(W, CRT, ST)["sam"] == "novak")
t = signin.langs({"lang": "en", "to": "/a?b=1&c=<x>"})
ok("choice of a language", t.count("<a ") == 2 and "lang=cs" in t and "<x>" not in t and "b%3D1%26c" in t and refused(login.clean, {**ONE, "lang": "de"}) is not None)
ok("every language has every text", all(set(x) == set(signin.T["en"]) for x in signin.T.values()) and set(signin.LANGS) <= set(signin.T))
ok("own rules of the page", len({r[0] for r in login.RULES}) == 9 and all(f"id:{r[0]}," in login.WAFRULE for r in login.RULES) and not any("password" in r[3] or "ARGS:code" in r[3] for r in login.RULES if r[0] != 10195))
from sslproxyadmin import model
SITE, LIM = "/etc/nginx/conf.d/20-x.conf", "/etc/nginx/conf.d/02-limits.conf"
fs = {SITE: "server {\n    server_name x.example.com;\n    include snippets/login-x.conf;\n    location / { proxy_pass http://192.0.2.7; }\n}\n", LIM: "limit_req_zone $limit_key zone=req_login:10m rate=5r/s;\n"}
fs[login.path("x")] = login.snippet(login.clean(ONE), "x", False, False, True)
fs.update(login.companions(fs))
ok("an upgrade keeps the limit of requests for sign-ins", "limit_req zone=req_login" in fs[login.path("x")] and login.path("x") not in {p for p, t in model.again(fs).items() if t != fs.get(p)})
old = {**fs, login.path("x"): fs[login.path("x")].replace(login.LIMIT, "").replace("id:10199", "id:1")}
ok("an upgrade puts back a lost limit and adds new rules", model.again(old)[login.path("x")] == fs[login.path("x")])
print("problems:", BAD)
sys.exit(bool(BAD))
