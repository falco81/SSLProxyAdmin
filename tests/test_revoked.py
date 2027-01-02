"""Lists of revoked client certificates: reading, trust, and where nginx gets them."""
import base64
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sslproxyadmin import model, revoked  # noqa: E402

BAD = 0


def ok(name, x):
    global BAD
    BAD += not x
    print("ok  " if x else "BAD ", name)


def sh(*a, text=None):
    return subprocess.run(["openssl", *a], input=text, check=True, capture_output=True).stdout


def no(fn, part):
    try:
        fn()
    except revoked.CrlError as e:
        return part in str(e)
    return False


CNF = """[ca]
default_ca=d
[d]
dir={d}/{n}
database=$dir/index.txt
serial=$dir/serial
crlnumber=$dir/number
new_certs_dir=$dir
certificate={d}/{n}.pem
private_key={d}/{n}.key
default_md=sha256
default_days=30
default_crl_days=7
policy=p
unique_subject=no
[p]
commonName=supplied
[sub]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
crlDistributionPoints=URI:http://ca.example.com/root.crl
[user]
basicConstraints=CA:FALSE
crlDistributionPoints=@cdp
[cdp]
URI.1=ldap:///CN=Sub%20CA,CN=CDP,DC=example,DC=com?certificateRevocationList?base?objectClass=cRLDistributionPoint
URI.2=http://ca.example.com/sub.crl
URI.3=file:///etc/passwd
[fresh]
freshestCRL=URI:http://ca.example.com/sub+.crl
[delta]
deltaCRL=critical,DER:02:01:05
"""
with tempfile.TemporaryDirectory() as d:
    os.chdir(d)
    for n in ("root", "sub", "other"):
        os.mkdir(n)
        open(f"{n}/index.txt", "w").close()
        for k in ("serial", "number"):
            with open(f"{n}/{k}", "w") as f:
                f.write("10\n")
        with open(n + ".cnf", "w") as f:
            f.write(CNF.format(d=d, n=n).replace("deltaCRL=", "2.5.29.27="))
    new = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    for n in ("root", "other"):                                   # the same name, another key
        sh("req", "-x509", *new, "-keyout", n + ".key", "-out", n + ".pem", "-days", "90", "-subj", "/CN=Root CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    sh("req", *new, "-keyout", "sub.key", "-out", "sub.csr", "-subj", "/CN=Sub CA")
    sh("ca", "-batch", "-config", "root.cnf", "-extensions", "sub", "-in", "sub.csr", "-out", "sub.pem", "-notext")
    for u in ("good", "bad"):
        sh("req", *new, "-keyout", u + ".key", "-out", u + ".csr", "-subj", "/CN=" + u)
        sh("ca", "-batch", "-config", "sub.cnf", "-extensions", "user", "-in", u + ".csr", "-out", u + ".pem", "-notext")
    read = lambda p: open(p, encoding="utf-8").read()
    crl = lambda n, *a: sh("ca", "-config", n + ".cnf", "-gencrl", *a)
    root, other, before = crl("root"), crl("other"), crl("sub")
    sh("ca", "-config", "sub.cnf", "-revoke", "bad.pem")
    after, soon = crl("sub", "-crlexts", "fresh"), crl("sub", "-crlsec", "1")
    delta = crl("sub", "-crlexts", "delta")
    ca = read("sub.pem") + read("root.pem")
    sub_, root_ = revoked.parts(ca)
    der = lambda b: revoked.lists(b)[0]

    o = revoked.parse(der(after))
    ok("number of revoked certificates", o["n"] == 1 and revoked.parse(der(before))["n"] == 0)
    ok("validity", 6 * 86400 < o["to"] - time.time() < 8 * 86400 and abs(o["from"] - time.time()) < 120)
    ok("small lists between", o["fresh"] and not o["delta"] and not revoked.parse(der(before))["fresh"])
    ok("the same people, the same digest", revoked.parse(der(soon))["digest"] == o["digest"] != revoked.parse(der(before))["digest"])
    raw = der(after)
    ok("text, binary and Base64", revoked.lists(raw) == revoked.lists(base64.b64encode(raw)) == revoked.lists(after) == [raw])
    ok("not a list", revoked.lists(b"<html>") == [] and no(lambda: revoked.parse(b"\x30\x03\x02\x01\x01"), "not a list") and no(lambda: revoked.parse(raw[:-9]), "not a list"))
    ok("every cut of a list ends with an explanation", all(no(lambda: revoked.parse(raw[:i]), "not a list") for i in range(len(raw))))

    ok("address of the list of the root is in the sub", root_["suggest"] == ["http://ca.example.com/root.crl"] and sub_["suggest"] == [])
    u = revoked.parts(read("good.pem"))[0]
    ok("addresses in a certificate, no files", [x.split(":")[0] for x in u["urls"]] == ["ldap", "http"])
    ok("place in the directory", revoked.dn(u["urls"][0]) == "CN=Sub CA,CN=CDP,DC=example,DC=com")
    ok("addresses", revoked.address("https://ca.example.com/a.crl") and not any(map(revoked.address, ("file:///etc/passwd", "ftp://a/b", "http://u:p@a/b", "http://a/b c", "http:///x", "ldap://host/", "gopher://a/"))))

    ok("the right list", revoked.choose(after, sub_) == raw and revoked.choose(root + after, sub_) == raw)
    ok("list of another authority", no(lambda: revoked.choose(root, sub_), "another authority"))
    ok("the same name with another key", no(lambda: revoked.choose(other, root_), "another authority"))
    ok("changed list", no(lambda: revoked.choose(raw[:-4] + b"\0\0\0\1", sub_), "another authority"))
    ok("list of changes only", no(lambda: revoked.choose(delta, sub_), "delta"))
    ok("outdated list", no(lambda: revoked.choose(after, sub_, time.time() + 9 * 86400), "outdated"))
    ok("not valid yet", no(lambda: revoked.choose(after, sub_, time.time() - 86400), "not valid yet"))
    t = revoked.parse(raw)["from"]
    revoked_parse = revoked.parse
    revoked.parse = lambda b: {**revoked_parse(b), **({"from": t + 60} if b == raw else {})}
    ok("an older list does not come back", no(lambda: revoked.choose(before, sub_, have=raw), "older"))
    revoked.parse = revoked_parse

    both = "".join(revoked.pem(der(x)) for x in (after, root))
    ok("lists find their certificates", revoked.stored(both, [sub_, root_]) == {sub_["sha"]: raw, root_["sha"]: der(root)})
    ok("good and revoked", revoked.check(read("good.pem"), ca, both) == "good" and revoked.check(read("bad.pem"), ca, both) == "revoked")
    ok("without the list of the root nobody passes", revoked.check(read("good.pem"), ca, revoked.pem(raw)) == "unknown")
    ok("somebody from elsewhere", revoked.check(read("other.pem"), ca, both) == "foreign")

    c = revoked.clean({"on": True, "src": {sub_["sha"]: {"url": " http://ca.example.com/sub.crl "}, "x": {"url": "http://a/"}}}, [sub_, root_], [])
    ok("settings", c == {"on": True, "stale": "refuse", "src": {sub_["sha"]: {"url": "http://ca.example.com/sub.crl"}}})
    ok("wrong settings", no(lambda: revoked.clean({"src": {sub_["sha"]: {"url": "file:///x"}}}, [sub_], []), "starts with") and no(lambda: revoked.clean({"src": {sub_["sha"]: {"url": u["urls"][0], "via": "x"}}}, [sub_], ["ad"]), "directory"))

E, MT = "/etc/nginx/", "ssl_client_certificate /etc/nginx/client-ca/ca.pem;\nssl_verify_client      on;\nssl_verify_depth       1;\nif ($ssl_client_verify != SUCCESS) { return 403; }\n"
F = {E + "snippets/mtls.conf": MT, E + "stream.d/20-a.conf": "server {\n    ssl_client_certificate /etc/nginx/client-ca/ad.pem;\n    ssl_session_cache shared:a-b:1m;\n}\n", E + "conf.d/01-tls.conf": "ssl_session_cache shared:TLS:20m;\n",
     E + "conf.d/20-x.conf": "server { #ssl_client_certificate /etc/nginx/client-ca/ca.pem;\n ssl_client_certificate /etc/nginx/cert/ca.pem; }\n"}
ok("without the check nothing changes", revoked.apply(F) == {})
on = {**revoked.OFF, "on": True}
G = {**F, revoked.conf("ca"): revoked.text("ca", on, True)}
ch = revoked.apply(G)
ok("only where the authority is", list(ch) == [E + "snippets/mtls.conf"] and "ca.pem;\ninclude snippets/crl-ca.conf;\nssl_verify" in ch[E + "snippets/mtls.conf"])
G.update(ch)
ok("nothing more to do", revoked.apply(G) == {})
ok("nginx gets the list", "\nssl_crl /etc/nginx/client-ca/ca.crl;\n" in G[revoked.conf("ca")] and revoked.active(G, "ca") and revoked.settings(G, "ca") == on)
ok("another authority does not take it over", "crl-" not in model.ca_snippet(G, E + "client-ca/ad.pem"))
H = {**G, revoked.conf("ca"): revoked.text("ca", revoked.OFF, True)}
ok("switched off, everything is as before", {**H, **revoked.apply(H)}[E + "snippets/mtls.conf"] == MT and not revoked.active(H, "ca"))
ok("a site that is switched off is ready too", list(revoked.apply({E + "conf.d/20-y.conf.off": MT, revoked.conf("ca"): G[revoked.conf("ca")]})) == [E + "conf.d/20-y.conf.off"])
ok("outdated: refuses, or steps aside when chosen", "\nssl_crl " in revoked.text("ca", on, False) and "\nssl_crl " not in revoked.text("ca", {**on, "stale": "skip"}, False) and "\nssl_crl " in revoked.text("ca", {**on, "stale": "skip"}, True))
one = revoked.forget(F)
two = revoked.forget({**F, **one})
ok("sessions are forgotten", "shared:TLS_r1:20m" in one[E + "conf.d/01-tls.conf"] and "shared:TLS_r2:20m" in two[E + "conf.d/01-tls.conf"] and "shared:a-b_r1:1m" in one[E + "stream.d/20-a.conf"])
P = {**F, revoked.conf("ad"): revoked.text("ad", on, True)}
P.update(revoked.apply(P))
P.update(revoked.forget(P))
ok("a port does not look edited by hand", revoked.plain(P[E + "stream.d/20-a.conf"]) == F[E + "stream.d/20-a.conf"] != P[E + "stream.d/20-a.conf"])

W = [{"name": "Example Root CA", "suggest": ["ldap:///CN=x", "http://pki.example.com/CDP/Example%20Root%20CA(2).crl"], "turn": 0}, {"name": "Example Sub CA", "suggest": [], "turn": 1}]
g = revoked.guesses(W, W[1])
ok("a list is looked for beside the list of another certificate", g[0] == "http://pki.example.com/CDP/Example%20Sub%20CA(1).crl" and g[1] == "http://pki.example.com/CDP/Example%20Sub%20CA.crl")
ok("only on the same server", all(u.startswith("http://pki.example.com/CDP/") for u in g) and revoked.guesses(W, W[0]) == [])
ok("a strange name stays inside the folder", all("/CDP/" in u and u.count("/") == 4 for u in revoked.guesses([W[0], {**W[1], "name": "../a/b?c#d"}], {**W[1], "name": "../a/b?c#d"})))
ok("the place in a directory is an address", revoked.dn(revoked.address(revoked.place("CN=A B,CN=CDP,DC=example,DC=com"))) == "CN=A B,CN=CDP,DC=example,DC=com")
sys.exit(1 if BAD else 0)
