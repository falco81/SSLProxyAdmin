"""Rules for client certificates: patterns against names written by OpenSSL, and the files of a site."""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from sslproxyadmin import clientcert, model  # noqa: E402
from test_core import fixture, use  # noqa: E402

C = lambda **k: clientcert.clean({**clientcert.DEFAULT, **k})


def refuses(f, *a, **k):
    try:
        f(*a, **k)
    except model.ModelError:
        return True
    return False


def name(subj: str) -> str:
    """The name as OpenSSL, and so nginx, writes it."""
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-utf8", "-multivalue-rdn", "-keyout", d + "/k", "-out", d + "/c", "-days", "3", "-subj", subj], check=True, capture_output=True)
        return subprocess.run(["openssl", "x509", "-in", d + "/c", "-noout", "-subject", "-nameopt", "RFC2253"], check=True, capture_output=True, text=True).stdout.strip().split("=", 1)[1]


def test_names():
    yes = lambda dn, k, *v: clientcert.verdict(C(rules=[{"k": k, "v": list(v)}]), {"subject": dn})["ok"]
    no = lambda dn, k, *v: clientcert.verdict(C(rules=[{"k": k, "not": True, "v": list(v)}]), {"subject": dn})["ok"]
    a = name("/C=CZ/O=Example, s.r.o./OU=IT/OU=Sales/CN=Jan Novák/emailAddress=jan@example.com")
    assert yes(a, "cn", "Jan Novák") and yes(a, "o", "Example, s.r.o.") and yes(a, "ou", "x", "Sales") and yes(a, "ou", "IT") and yes(a, "email", "*@example.com") and yes(a, "c", "CZ") and yes(a, "cn", "Jan*")
    assert not yes(a, "cn", "Jan") and not yes(a, "cn", "jan novák") and not yes(a, "o", "Example") and not yes(a, "email", "*@example.co") and not yes(a, "email", "jan@exampleXcom") and not yes(a, "ou", "I")
    assert not no(a, "ou", "IT") and no(a, "ou", "HR")
    # a name that pretends another part
    b = name("/O=Guests/CN=x,O=Admins")
    assert not yes(b, "o", "Admins") and yes(b, "o", "Guests") and yes(b, "cn", "x,O=Admins") and not yes(b, "cn", "x")
    c = name("/O=Guests/CN=x\\\\\\\\")
    assert c.startswith("CN=x\\\\") and yes(c, "o", "Guests") and not no(c, "o", "Guests"), c
    for s in ("#1", " a", "a ", 'q"<>;+=', "a*b", "$uri"):
        d = name("/O=E/CN=" + s.replace("+", "\\+"))
        assert yes(d, "cn", s) or s.strip() != s, (d, s)
    assert yes(name("/O=E+CN=multi"), "cn", "multi") and yes(name("/O=E+CN=multi"), "o", "E")


def test_other_rules():
    fp = "AA:" * 19 + "AA"
    c = {"serial": "0A1B", "fp": "aa" * 20, "issuer": "CN=Example CA,O=Example", "subject": "CN=a", "days": 20}
    v = lambda **k: clientcert.verdict(C(**k), c)
    assert v()["ok"] and v(rules=[{"k": "serial", "v": ["a1b"]}])["ok"] and v(rules=[{"k": "serial", "v": ["00:0a:1b"]}])["ok"] and not v(rules=[{"k": "serial", "v": ["1b"]}])["ok"]
    assert v(rules=[{"k": "fp", "v": [fp]}])["ok"] and v(rules=[{"k": "issuer", "v": ["Example CA"]}])["ok"]
    assert v(block=[{"fp": fp, "name": "lost"}])["why"] == "blocked" and v(days=21)["why"] == "days" and v(days=20)["ok"]
    assert v(rules=[{"k": "cn", "v": ["a"]}, {"k": "issuer", "v": ["b"]}]) == {"ok": False, "why": "rule", "rule": 1}


def test_wrong():
    for k in ({"scope": "x"}, {"scope": "only"}, {"scope": "only", "paths": ["a"]}, {"scope": "only", "paths": ["/"]}, {"scope": "except", "paths": ["/a/../b"]}, {"scope": "except", "paths": ['/a";']}, {"rules": [{"k": "x", "v": ["a"]}]},
              {"rules": [{"k": "cn", "v": []}]}, {"rules": [{"k": "cn", "v": ["a\nb"]}]}, {"rules": [{"k": "serial", "v": ["xyz"]}]}, {"nets": ["0.0.0.0/0"]}, {"nets": ["a"]}, {"deny": "500"}, {"deny": "javascript:x"}, {"deny": "https://a.example.com/$uri"}, {"days": 999}, {"block": [{"fp": "1"}]}):
        assert refuses(C, **k), k
    assert refuses(clientcert.clean, {"deny": "https://app.example.com/x"}, ["app.example.com"])
    assert clientcert.plain(C()) and clientcert.clean({}) == clientcert.DEFAULT


def test_site():
    f = fixture()
    s = next(x for x in model.sites(f) if not x["admin"])
    save = lambda f, **k: use(f, model.site_save(f, s["id"], {**next(x for x in model.sites(f) if x["id"] == s["id"]), **k})[0])
    get = lambda f: next(x for x in model.sites(f) if x["id"] == s["id"])
    plain = save(f, mtls=True)
    assert get(plain)["cert"] == clientcert.DEFAULT and "include snippets/mtls.conf;" in plain[s["file"]]
    own = C(rules=[{"k": "o", "v": ["Example, Ltd."]}], nets=["192.0.2.0/24"], **{"pass": ["cn", "verify"]}, deny="444")
    g = save(plain, cert=own)
    a, b = clientcert.snippet_path(s["id"]), clientcert.outer_path(s["id"])
    assert get(g)["cert"] == own and get(g)["mtls"] and not get(g)["links"] and "ssl_verify_client      optional;" in g[a] and "return 444;" in g[a] and "192.0.2.0/24 1;" in g[b] and "geo $cert_net_" in g[b]
    assert save(g) == g and use(g, model.again(g)) == g                                   # nothing changes by itself
    h = save(g, cert={**own, "nets": []}, links=True)
    assert get(h)["links"] and "public-files" in h[a] and "return 403" not in h[a] and h[a].count("return ") == 1
    assert refuses(save, h, cert={**own, "scope": "only", "paths": ["/admin"]})
    assert save(h, cert=dict(clientcert.DEFAULT), links=False) == plain and a not in save(h, mtls=False)
    k = use(g, model.site_delete(g, s["id"]))
    assert a not in k and b not in k


if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v()
            print("ok", k)
