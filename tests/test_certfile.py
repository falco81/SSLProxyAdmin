"""Certificates from files: one or many, text or binary, packages, any order."""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sslproxyadmin import certfile  # noqa: E402

BAD = 0


def ok(name, x):
    global BAD
    BAD += not x
    print("ok  " if x else "BAD ", name)


def sh(*a, text=None):
    return subprocess.run(["openssl", *a], input=text, check=True, capture_output=True).stdout


with tempfile.TemporaryDirectory() as d:
    os.chdir(d)
    with open("ca.ext", "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\n")
    for n, by in (("root", "root"), ("sub", "root"), ("user", "sub")):
        sh("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", n + ".key", "-out", n + ".csr", "-subj", "/CN=" + n)
        sign = ["-signkey", "root.key"] if n == by else ["-CA", by + ".pem", "-CAkey", by + ".key", "-set_serial", "7"]
        sh("x509", "-req", "-in", n + ".csr", *sign, "-days", "9", "-out", n + ".pem", *([] if n == "user" else ["-extfile", "ca.ext"]))
        sh("x509", "-in", n + ".pem", "-outform", "DER", "-out", n + ".der")
    sh("crl2pkcs7", "-nocrl", "-certfile", "sub.pem", "-certfile", "root.pem", "-out", "chain.p7b")
    sh("pkcs7", "-in", "chain.p7b", "-outform", "DER", "-out", "chain.der")
    F = {n: open(n, "rb").read() for n in os.listdir(".")}
    norm = lambda l: [re.sub(r"\s", "", x) for x in l]
    pem = {n: norm([F[n + ".pem"].decode()])[0] for n in ("root", "sub", "user")}
    got = lambda b: norm(certfile.read(b)[0])
    ok("text", got(F["sub.pem"]) == [pem["sub"]])
    ok("text with Windows lines and notes", got(b"Subject: x\r\n" + F["sub.pem"].replace(b"\n", b"\r\n") + F["root.pem"]) == [pem["sub"], pem["root"]])
    ok("binary", got(F["root.der"]) == [pem["root"]])
    ok("Base64 alone", got(b"".join(F["sub.pem"].split(b"-----")[2].split())) == [pem["sub"]])
    ok("a package as text", sorted(got(F["chain.p7b"])) == sorted([pem["sub"], pem["root"]]))
    ok("a binary package", sorted(got(F["chain.der"])) == sorted([pem["sub"], pem["root"]]))
    c, k = certfile.read(F["user.pem"] + F["user.key"])
    ok("a key next to a certificate", len(c) == 1 and len(k) == 1 and "PRIVATE KEY" in k[0])
    ok("anything else is nothing", all(certfile.read(x) == ([], []) for x in (b"", b"hello", b"\x30\x82\x01", os.urandom(500), F["user.csr"])))

L = {n: {"subject": "CN=" + n, "issuer": "CN=" + b} for n, b in (("root", "root"), ("sub", "root"), ("user", "sub"), ("other", "gone"))}
at = lambda *n: [n[i] for i in certfile.order([L[x] for x in n])]
ok("the order goes up to the root", at("root", "user", "sub") == ["user", "sub", "root"] and at("root", "sub") == ["sub", "root"])
ok("nothing is lost", sorted(at("root", "other", "sub")) == ["other", "root", "sub"])
ok("two that signed each other do not stop it", len(certfile.order([{"subject": "a", "issuer": "b"}, {"subject": "b", "issuer": "a"}])) == 2)
ok("the missing one is named", certfile.missing([L["sub"]], []) == ["CN=root"] and not certfile.missing([L["sub"]], [L["root"]]) and not certfile.missing([L["root"]], []))
P = "-----BEGIN CERTIFICATE-----\nx\n"
ok("a name of an authority", certfile.title(certfile.titled(P, " Caf\u00e9 &\nCo. ")) == "Caf\u00e9 & Co." and certfile.titled(certfile.titled(P, "a"), "b") == "#@ name b\n" + P and certfile.titled(certfile.titled(P, "a"), "") == P and certfile.title(P) == "")
print("problems:", BAD)
sys.exit(bool(BAD))
