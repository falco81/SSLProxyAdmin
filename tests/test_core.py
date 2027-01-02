#!/usr/bin/env python3
"""Checks of the configuration model. They need no nginx and change nothing on the machine."""
import glob
import io
import os
import re
import sys
import tarfile
import tempfile
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True
from sslproxyadmin import delivery, agent, balance, collect, fw, guard, model, ngx, shield  # noqa: E402


def fixture():
    d = os.path.join(ROOT, "tests/nginx")
    out = {}
    for p in glob.glob(d + "/**/*.conf", recursive=True):
        with open(p, encoding="utf-8") as f:
            out["/etc/nginx" + p[len(d):]] = f.read()
    return out


def refuses(fn, *a):
    try:
        fn(*a)
    except (model.ModelError, ngx.NgxError, fw.FwError, ValueError):
        return True
    return False


def use(f, ch):
    return {k: v for k, v in {**f, **ch}.items() if v is not None}


def test_query_without():
    from sslproxyadmin import query
    F = {"site": ("word", "site"), "message": ("text", "rules")}
    w = lambda q: query.without(query.parse(q, F), "site")
    assert w("site:a.example.com") is None and w("site:a.example.com message:IPS") == query.parse("message:IPS", F) and w("-site:a.example.com") == query.parse("-site:a.example.com", F) and w("") is None


def test_memory_need():
    gb = 1 << 30
    assert agent.memory_need(int(1.5 * gb), int(1.1 * gb)) < 3 * gb      # a machine with 7.5 GB and 6 GB free gets no warning
    assert agent.memory_need(5 * gb, 4 * gb) > 9 * gb
    assert agent.memory_need(0, 0) == 2 * gb


def test_parser():
    for p, t in fixture().items():
        if "/waf/" not in p:
            assert ngx.dump(ngx.parse(t)) == t, p
    r = ngx.parse('a b; # note\nc "x y" {\n  d; # end\n}\n')
    r.block[1].add("e", "1 2")
    assert 'e "1 2";' in ngx.dump(r) and "# note" in ngx.dump(r) and "# end" in ngx.dump(r)
    assert refuses(ngx.parse, "a {") and refuses(ngx.parse, "a }")


def test_sites():
    f = fixture()
    for s in model.sites(f):
        ch, _ = model.site_save(f, s["id"], s)
        assert set(ch) <= {model.DEFAULT, model.GEO}, (s["id"], list(ch))   # an unchanged site keeps its files
    new = {"names": ["app.example.com"], "locations": [{"path": "/", "kind": "proxy", "target": "https://192.0.2.5"}], "geo": {"mode": "allow", "countries": ["DE"]}}
    ch, sid = model.site_save(f, None, new)
    g = use(f, ch)
    s = next(s for s in model.sites(g) if s["id"] == sid)
    assert s["geo"] == {"mode": "allow", "countries": ["DE"]} and "app.example.com" in g[model.DEFAULT]
    g = use(g, model.site_delete(g, sid))
    assert "app.example.com" not in g[model.DEFAULT] and not any(s["id"] == sid for s in model.sites(g))
    for bad in ("https://x;}", "file:///etc/passwd", "https://u:p@x", "https://x\n}"):
        assert refuses(model.site_save, f, None, {**new, "locations": [{"path": "/", "kind": "proxy", "target": bad}]}), bad
    for bad in ("/a b", "/a;", "/{", "x"):
        assert refuses(model.site_save, f, None, {**new, "locations": [{"path": bad, "kind": "return", "code": "404"}]}), bad


def test_http_to_https():
    f = fixture()
    f = use(f, model.site_save(f, None, {"names": ["app.example.com", "www.example.com"], "locations": [{"path": "/", "kind": "proxy", "target": "https://192.0.2.5"}]})[0])
    of = lambda g: next(s for s in model.sites(g) if s["id"] == "app")
    path, names = of(f)["file"], lambda g: {n for s in model.parse(g[model.DEFAULT]).all("server") for n in s.get("server_name")}
    assert all(s["http"] for s in model.sites(f)) and {"app.example.com", "www.example.com"} <= names(f)
    g = use(f, model.site_save(f, "app", {**of(f), "http": False})[0])
    assert not of(g)["http"] and "    #@ http off\n    server_name" in g[path] and names(f) - names(g) == {"app.example.com", "www.example.com"}
    s = {k: v for k, v in of(g).items() if k != "http"}
    assert model.site_save(g, "app", s)[0] == {} and model.site_save(g, "app", of(g))[0] == {}          # not named, not changed
    other = next(s for s in model.sites(g) if s["id"] != "app" and not s["admin"])
    assert "app.example.com" not in names(use(g, model.site_save(g, other["id"], {**other, "enabled": False})[0]))      # a change of another site does not turn it on
    b = use(g, model.site_save(g, "app", {**of(g), "http": True})[0])
    assert b[path] == f[path] and names(b) == names(f)


def test_ready_filters():
    f = fixture()
    f = use(f, model.site_save(f, None, {"names": ["app.example.com"], "locations": [{"mod": "~", "path": r"\.php$", "kind": "proxy", "target": "https://192.0.2.5"}, {"path": "/", "kind": "proxy", "target": "https://192.0.2.5"}]})[0])
    s = next(s for s in model.sites(f) if s["id"] == "app")
    x = {"mod": "~*", "path": r"^/(?:setup\.php|(?:conf|app)(?:/|$))", "kind": "return", "code": "404", "first": True}
    g = use(f, model.site_save(f, "app", {**s, "locations": [*s["locations"], x]})[0])
    l = next(s for s in model.sites(g) if s["id"] == "app")["locations"]
    assert [y["path"] for y in l] == [x["path"], r"\.php$", "/"] and l[0]["code"] == "404"         # before the pattern that would take it
    s = next(s for s in model.sites(g) if s["id"] == "app")
    assert model.site_save(g, "app", s)[0] == {}
    assert use(g, model.site_save(g, "app", {**s, "locations": s["locations"][1:]})[0])[s["file"]].split() == f[s["file"]].split()


def test_dh_of_sites():
    f = fixture()
    for n in ("a1", "b1", "c1"):
        f = use(f, model.site_save(f, None, {"names": [n + ".example.com"], "locations": [{"path": "/", "kind": "proxy", "target": "https://192.0.2.5"}]})[0])
    of = lambda g: {s["id"]: s["tls"]["dh"][len(balance.DH) + 1:-4] for s in model.sites(g) if s["id"] in ("a1", "b1", "c1")}
    g = use(f, balance.dh_sites(f, "own-2048", ["a1", "b1"]))
    g = use(g, balance.dh_sites(g, "own-2048-2", ["c1", "b1"]))
    assert of(g) == {"a1": "own-2048", "b1": "own-2048-2", "c1": "own-2048-2"}
    g = use(g, balance.dh_sites(g, "own-2048-2", []))
    assert of(g) == {"a1": "own-2048", "b1": "", "c1": ""} and balance.dh_sites(g, "own-2048", ["a1"]) == {}
    assert refuses(balance.dh_sites, g, "../x", ["a1"]) and refuses(balance.dh_sites, g, "x", ["nobody"]) and refuses(balance.dh_sites, g, "", [])


def test_times_in_log():
    line = '192.0.2.1 [CZ] - - [01/Jan/2027:10:00:00 +0000] "GET /a?b=1 HTTP/2.0" 200 10 "-" "curl/8 ut=9" TLSv1.3 rt=0.500 up=192.0.2.9:80, 192.0.2.8:80 us=502, 200 sh= id=ab12-cd34-ef56'
    r = collect.parse_access(line)
    assert r["ms"] == 500 and r["back"] is None and r["uid"] == "ab12-cd34-ef56"
    r = collect.parse_access(line + " ts=1798797600.123 vh=a.example.com rq=120 rtt=12000 uc=0.001, 0.002 uh=-, 0.100 ut=0.001, 0.300 ci=AES")
    assert (r["conn"], r["head"], r["back"], r["rtt"], r["host"], r["ts"]) == (3, 100, 301, 12.0, "a.example.com", 1798797600.123)
    s = collect.summary([{**r, "site": "a"}])
    assert s["back"]["p50"] == 301 and s["front"]["p50"] == 199 and s["slow"][0]["uri"] == "/a"
    f = {"/etc/nginx/nginx.conf": "log_format main 'x sh=$shield id=$spa_id';\n"}
    n = model.timings(f)
    assert "ci=$ssl_cipher'" in n["/etc/nginx/nginx.conf"] and model.timings(n) == {}


def test_robots_log():
    import tempfile
    import time
    f = shield.classify({"allow": ["GoodBot"], "own": [{"agent": "acme-sync", "action": "block"}]})
    assert [f(x)[0] for x in ("-", "GoodBot/1", "acme-sync 2", "x (compatible; GPTBot/1.2)", "my-crawler/1", "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0")] == ["empty", "friend", "own", "ai", "other", ""]
    with tempfile.TemporaryDirectory() as d:
        c = collect.Collector(d + "/s.db")
        line = '192.0.2.1 [CZ] - - [01/Jan/2027:10:00:00 +0000] "GET %s HTTP/2.0" %s 10 "-" "%s" TLSv1.3 rt=0.5 up=- us=- sh=%s id=ab12-cd34-ef56'
        get = lambda *a: c.robot(r := collect.parse_access(line % a), "a.example.com", collect.kind(r, "a.example.com"))
        assert get("/", 200, "Mozilla/5.0 Chrome/140.0", "") is None
        assert [get(*a)[6] for a in (("/", 403, "GPTBot", "bot"), ("/.env", 404, "Mozilla/5.0", "trap"), ("/", 200, "bingbot/2", ""), ("/", 403, "bingbot/2", ""))] == ["block", "trap", "allow", "else"]
        x = get("/.env", 404, "GPTBot", "trap")
        c.db.execute("INSERT INTO bot(t,site,ip,cc,kind,name,act,path,req) VALUES(?,?,?,?,?,?,?,?,?)", (int(time.time()), *x[1:]))
        r = c.robots(q="result:stop kind:ai")
        from sslproxyadmin import agent
        now = int(time.time())
        agent.COL = c
        for site, t in (("old.example.com", now - 7200), ("bad.example.com", now - 600), ("bad.example.com", now - 7000)):
            c.db.execute("INSERT INTO minute(t, site, total, server) VALUES(?,?,40,20)", (t, site))
        assert [x["site"] for x in agent.failing(now)] == ["bad.example.com"]      # a repaired site is not reported
        assert r["total"] == 1 and r["rows"][0]["name"] == "GPTBot" and r["paths"][0]["k"] == "/.env" and c.robots(q="-result:stop")["total"] == 0 and c.values("bots", "program", "gpt", (0, 0), "")[0]["k"] == "GPTBot"


def test_public_links():
    """Sites with a client certificate: the paths are tried the way nginx does it, in order, on the decoded address and on the one that was written."""
    import base64
    import re
    from urllib.parse import unquote
    snip = model.links_snippet({model.SNIP + "/mtls.conf": "ssl_client_certificate /etc/nginx/client-ca/ca.pem;\nssl_verify_client      on;\nssl_verify_depth       1;\nif ($ssl_client_verify != SUCCESS) { return 403; }\n"})
    assert "ssl_verify_client      optional;" in snip and "!= SUCCESS" not in snip and "ca.pem" in snip
    rules = re.findall(r'if \((\$\S+) (!?~\*?) "(.*)"\) \{ set \$without_cert (1|"");', snip)
    assert len(rules) == 12

    def passes(written, auth=""):
        path = written.partition("?")[0]
        v, ok = {"$uri": unquote(path), "$request_uri": written, "$http_authorization": auth, "$args": written.partition("?")[2]}, ""
        for name, op, rx, value in rules:
            if bool(re.search(rx.replace("\\\\", "\\"), v[name], re.I if "*" in op else 0)) != op.startswith("!"):
                ok = value
        return ok == "1"
    for u in ("/s/AbCdEfGhIjKlMno", "/.spa-guard", "/config.json", "/js/web-app-files-x.mjs", "/dav/public-files/AbCdEfGhIjKlMno/hello%20world..txt", "/remote.php/dav/public-files/AbC/a%25b", "/archiver?public-token=AbC&id=1%241", "/files/link/public/AbC/dir?x=1",
              "/text-editor/public/AbC/a.txt", "/draw-io/public/AbC/a.drawio", "/external-collabora/public/AbC/a.docx", "/some_plugin/public/AbC", "/epub-reader/read/public/AbC/f.epub", "/assets/apps/draw-io/js/draw%20io(1).js", "/ocs/v2.php/cloud/capabilities?format=json", "/data/eyJhb.G-c_i"):
        assert passes(u), u
    for u in ("/", "/login", "/files", "/files/spaces/personal/admin", "/authelia/", "/authelia/api/firstfactor", "/signin/v1/identifier/_/logon", "/graph/v1.0/me", "/graph/public/AbC", "/authelia/public/AbC", "/dav/public/AbC", "/api/public/AbC", "/remote.php/public/AbC", "/draw-io/personal/AbC", "/assets/", "/secret.txt", "/dav/files/admin", "/dav/spaces/x", "/remote.php/webdav/", "/dav/public-filesX/a",
              "/archiver?id=1", "/archiver", "/ocs/v1.php/cloud/users", "/ocs/v2.php/apps/files_sharing/api/v1/shares", "/s/..%2fgraph", "/graph/../s/AbC", "/s/AbC/%2e%2e/%2e%2e/graph", "/s//graph", "/s/AbC%5c..%5cgraph", "/s/", "/config.json/x", "/js/../graph", "/settings", "/.well-known/openid-configuration"):
        assert not passes(u), u
    basic = lambda x: "Basic " + base64.b64encode(x.encode()).decode()
    u = "/archiver?public-token=AbC&id=1"
    assert passes(u) and all(passes(u, basic("public:" + x)) for x in ("", "a", "secret", "~~~")) and passes(u, "undefined")
    assert not any(passes(u, x) for x in (basic("admin:secret"), basic("publicx:a"), basic("public"), "Bearer abc", "basic x")) and not passes(u + "&OC-Credential=admin")

    # the switch goes on and off and mtls.conf stays as it is
    f = fixture()
    f.setdefault(model.SNIP + "/mtls.conf", "ssl_verify_client on;\nif ($ssl_client_verify != SUCCESS) { return 403; }\n")
    site, keep = next(x for x in model.sites(f) if x["locations"]), f[model.SNIP + "/mtls.conf"]
    for mtls, links in ((True, True), (True, False), (True, True), (False, True), (True, False), (False, False)):
        ch, _ = model.site_save(f, site["id"], {**site, "mtls": mtls, "links": links})
        f.update({k: v for k, v in ch.items() if v is not None})
        site = next(x for x in model.sites(f) if x["id"] == site["id"])
        assert (site["mtls"], site["links"]) == (mtls, mtls and links), (mtls, links)
    assert f[model.SNIP + "/mtls.conf"] == keep


def test_firewall_of_ports():
    t = "*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT\n-A INPUT -s 192.168.0.0/16 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"
    f = lambda text, nets, listen="993", v=4: fw.for_port(text, v, "published port mail", "tcp", listen, nets)
    last = lambda l: [(r["source"], r["ports"]) for r in l if r["comment"] == "published port mail"]
    assert last(f(t, [""])) == [("", "993")] and f(t, [""], "443") is None
    own = f(t, ["192.168.0.0/16", "127.0.0.0/8", "fd00::/8"])
    assert last(own) == [("192.168.0.0/16", "993")] and f(t, ["192.168.0.0/16"], "22") is None
    done = fw.write(t, own, False)
    assert f(done, ["192.168.0.0/16"]) is None and last(f(done, [""], "1000-1005")) == [("", "1000:1005")]      # the old rule is replaced
    gone = fw.for_port(done, 4, "published port mail", None, None, [])
    h3 = fw.read(fw.write(t, fw.for_port(t, 4, "published port HTTP/3", "udp", "443", [""]), False))["rules"]
    assert [(r["proto"], r["ports"], r["action"]) for r in h3 if r["comment"] == "published port HTTP/3"] == [("udp", "443", "ACCEPT")]
    assert not last(gone) and len(gone) == 3 and fw.for_port(t, 4, "published port mail", None, None, []) is None


def test_geo_and_blocks():
    g = {"db": "/a.mmdb", "trusted": [{"net": "10.0.0.0/8", "note": "office"}], "admin": [{"net": "10.1.0.0/16", "note": ""}], "mode": "block", "countries": ["CN", "RU"], "sites": {"a.example.com": {"mode": "off", "countries": []}, "b.example.com": {"mode": "allow", "countries": ["CZ"]}}}
    r = model.geo_read({model.GEO: model.geo_write(g)})
    assert r["mode"] == "block" and r["countries"] == ["CN", "RU"] and r["sites"] == g["sites"] and {"net": "10.0.0.0/8", "note": "office"} in r["trusted"]
    l = model.block_read({model.BLOCK: model.block_write([{"net": "192.0.2.1", "note": 'x "y" }', "until": 5, "by": "me", "at": 1}], [])})
    assert l == [{"net": "192.0.2.1/32", "note": 'x "y" }', "until": 5, "by": "me", "at": 1}]
    assert refuses(model.block_write, [{"net": "0.0.0.0/0"}], [])
    f = {model.BLOCK: model.block_write(l, []), model.WAF + "/base.conf": "x\n", model.LIMITS: "map $trusted_net $limit_key {\n"}
    f.update(model.allow_write(f, [{"net": "192.0.2.0/24", "waf": True}, {"net": "2001:db8::/64"}]))
    assert model.block_read(f) == [] and [(x["net"], x["waf"]) for x in model.allow_read(f)] == [("192.0.2.0/24", True), ("2001:db8::/64", False)]
    assert "@ipMatch 192.0.2.0/24" in f[model.ALLOWED] and "2001" not in f[model.ALLOWED] and model.ALLOWED in f[model.WAF + "/base.conf"]
    assert list(model.passing(f)) == [model.LIMITS]


def test_waf():
    f = fixture()
    w = model.waf_site(f, "files")
    w["exceptions"] = [{"rule": 942100, "path": "/a", "target": "ARGS:q"}, {"rule": 941100}]
    g = use(f, model.waf_site_write(f, "files", w))
    r = model.waf_site(g, "files")["exceptions"]
    assert [(e["rule"], e["path"], e["target"]) for e in r] == [(942100, "/a", "ARGS:q"), (941100, "", "")]
    for bad in ({"rule": 949110}, {"rule": "1; x"}, {"rule": 942100, "path": '/a"'}, {"rule": 942100, "target": "ARGS:a'b"}):
        assert refuses(model.waf_site_write, f, "files", {**w, "exceptions": [bad]}), bad
    w["exceptions"] = []
    assert model.waf_site_write(g, "files", w)[model.WAF + "/before-files.conf"] == f[model.WAF + "/before-files.conf"]


def test_waf_address_and_off():
    f = fixture()
    w = model.waf_site(f, "files")
    w["exceptions"] = [{"ip": "192.0.2.7"}, {"ip": "198.51.100.9/24", "rule": 942100, "path": "/a", "target": "ARGS:q"}]
    g = use(f, model.waf_site_write(f, "files", w))
    t = g[model.WAF + "/before-files.conf"]
    assert '@ipMatch 192.0.2.7"' in t and "ctl:ruleEngine=Off" in t and '@ipMatch 198.51.100.0/24"' in t and "chain" in t
    assert [e.get("ip") for e in model.waf_site(g, "files")["exceptions"]] == ["192.0.2.7", "198.51.100.0/24"]
    assert model.waf_site_write(g, "files", model.waf_site(g, "files"))[model.WAF + "/before-files.conf"] == t
    for bad in ({"ip": "0.0.0.0/0"}, {"ip": "x"}, {}, {"ip": "192.0.2.7", "target": "ARGS:q"}):
        assert refuses(model.waf_site_write, f, "files", {**w, "exceptions": [bad]}), bad
    f = {**f, model.CUSTOM: "# own\nSecRule x\n"}
    g = {**f, **model.waf_off_write(f, [{"rule": 942100, "msg": "SQL"}, {"rule": 920350}])}
    assert [x["rule"] for x in model.waf_off(g)] == [920350, 942100] and "SecRuleRemoveById 942100\n" in g[model.CUSTOM]
    assert model.waf_custom(g) == f[model.CUSTOM] and [x["rule"] for x in model.waf_off({**g, **model.waf_custom(g, "# new")})] == [920350, 942100]
    assert model.waf_off_write(g, [])[model.CUSTOM] == f[model.CUSTOM] and refuses(model.waf_off_write, f, [{"rule": 949110}])


def test_refused():
    f = fixture()
    g = use(f, model.refused(f))
    assert "include snippets/refused.conf;" in g[model.COMMON] and not model.refused(g)
    assert max(len(x) for x in g[model.REFUSED_SNIP].split("'")) < 4000                 # the longest value that nginx can read
    r = collect.parse_access('192.0.2.1 [CZ] - - [01/Jan/2027:10:00:00 +0100] "GET / HTTP/2.0" 403 10 "-" "x" TLSv1.3 rt=0.010 up=- us=- sh= id=0a1b-2c3d-4e5f')
    assert r["uid"] == "0a1b-2c3d-4e5f" and r["sh"] == "" and collect.kind(r, "x") == "waf"


def test_pools_and_ports():
    f = fixture()
    sv = [{"addr": "192.0.2.1:443", "weight": 2}, {"addr": "[2001:db8::1]:443", "max_fails": 2, "fail_timeout": "20s"}]
    f = use(f, balance.pool_save(f, None, {"name": "farm", "servers": sv, "method": "least_conn", "sticky": "srv", "keepalive": 8}))
    p = balance.pools(f)[0]
    assert p["method"] == "least_conn" and p["keep"]["name"] == "srv" and [s["addr"] for s in p["servers"]] == [s["addr"] for s in sv]
    for bad in ([], [{"addr": "x;y:1"}], [{"addr": "a:1", "down": True}], [{"addr": "a:1"}, {"addr": "a:1"}]):
        assert refuses(balance.pool_save, f, None, {"name": "b", "servers": bad}), bad
    port = {"name": "imaps", "listen": "993", "proto": "tcp", "servers": [{"addr": "192.0.2.1:993"}], "access": "nets", "nets": ["198.51.100.0/24"]}
    f = use(f, balance.port_save(f, None, port, False))
    assert balance.ports(f)[0]["listen"] == "993" and not balance.ports(f)[0]["edited"] and "stream {" in f[balance.MAIN]
    for bad in ({"listen": "443"}, {"listen": "990-995"}, {"access": "same"}, {"nets": []}, {"name": "../x"}):
        assert refuses(balance.port_save, f, None, {**port, "name": "other", **bad}, False), bad
    # the same port for IPv4 and IPv6
    assert balance.with_port("2001:db8::12", 53) == "[2001:db8::12]:53" == balance.with_port("[2001:db8::12]:53", 9) and balance.with_port("a.example.com", 5) == "a.example.com:5" and balance.with_port("192.0.2.1:7", 5) == "192.0.2.1:7"
    v = {"name": "call", "listen": "10000", "proto": "udp", "servers": [{"addr": "192.0.2.12"}], "access": "any"}
    f = use(f, balance.port_save(f, None, v, False))
    new = {**v, "name": "call6", "family": "6", "servers": [{"addr": "2001:db8::12"}]}
    assert refuses(balance.port_save, f, None, new, False) and refuses(balance.port_save, f, None, {**new, "family": "", "split": True}, False) and refuses(balance.port_save, f, None, {**new, "split": True, "access": "nets", "nets": ["192.0.2.0/24"]}, False)
    f = use(f, balance.port_save(f, None, {**new, "split": True}, False))
    p = {x["id"]: x for x in balance.ports(f)}
    lines = lambda n: [l.strip() for l in f[p[n]["file"]].splitlines() if l.strip().startswith("listen")]
    assert lines("call") == ["listen 10000 udp reuseport;"] and lines("call6") == ["listen [::]:10000 udp reuseport;"], (lines("call"), lines("call6"))
    assert p["call"]["family"] == "4" and p["call6"]["servers"][0]["addr"] == "[2001:db8::12]:10000" and not any(x["edited"] for x in p.values())
    assert refuses(balance.port_save, f, None, {**new, "name": "x", "split": True}, False)
    assert {("udp", "10000"), ("tcp", "8079"), ("udp", "8079"), ("tcp", "993"), ("tcp", "443")} <= agent.listens(f)


def test_methods():
    f = fixture()
    only = lambda g: balance.guard_read(g, "files")["methods"]
    g = use(f, balance.guard_write(f, "files", {"methods": balance.BASIC}))
    b = model.WAF + "/before-files.conf"
    g[b] = g.get(b, "").replace("|PROPFIND|", "")
    assert not balance.dav_methods(g)
    g[b] = g.get(b, "") + "# |GET| |PROPFIND| |"
    h = use(g, balance.dav_methods(g))
    assert only(h) == balance.BASIC + balance.DAV and not balance.dav_methods(h)
    g = use(g, balance.guard_write(g, "files", {"methods": ["GET"]}))
    assert not balance.dav_methods(g)


def test_guard_and_tree():
    f = fixture()
    d = {"csp": balance.CSP["frame"], "frame": "DENY", "cookies": True, "hidden": True, "methods": ["GET", "POST"], "nets": ["10.0.0.0/8"]}
    g = use(f, balance.guard_write(f, "files", d))
    r = balance.guard_read(g, "files")
    assert all(r[k] == v for k, v in d.items()), r
    off = {"csp": "", "frame": "", "cookies": False, "hidden": False, "methods": [], "nets": []}
    assert use(g, balance.guard_write(g, "files", off)) == f
    t = f[model.CONF + "/20-files.conf"]
    x = balance.tree_edit(t, {"do": "add", "at": [0, 0], "name": "gzip", "args": "off"})
    assert balance.tree_edit(x, {"do": "del", "at": [0, 0]}) == t
    assert refuses(balance.tree_edit, t, {"do": "add", "at": [0, 0], "name": "gzip", "args": "on; x off"})


def test_shield():
    f = fixture()
    g = use(f, shield.write(f, {**shield.PRESET, "sites": {"files.example.com": {"ai": "allow", "all": 1}}}, "ab" * 16))
    r = shield.read(g)
    assert r["bots"]["ai"] == "block" and r["sites"]["files.example.com"]["all"] == 1 and "snippets/shield.conf" in g[model.COMMON]
    assert refuses(shield.write, f, {**shield.PRESET, "traps": ['a" {']}, "ab" * 16)
    g = use(g, shield.ips_write(g, shield.IPS_PRESET))
    assert "waf/ips.conf" in g[model.WAF + "/site-files.conf"] and shield.ips_read(g)["sets"]["java"] == "on"
    a = shield.openapi('{"openapi":"3.0.0","servers":[{"url":"https://x/v1"}],"paths":{"/o/{id}":{"parameters":[{"in":"path","name":"id","schema":{"type":"integer"}}],"get":{}}}}')
    assert a["endpoints"][0]["rx"] == r"/v1/o/-?\d{1,19}"
    assert a["warn"] == ["nosign"] and a["hosts"] == ["x"] and not a["auth"] and "open" not in a["endpoints"][0]
    with open(os.path.join(os.path.dirname(shield.__file__), "static/data/api-guide.md")) as g_:       # the example in the guide for developers has to work
        a = shield.openapi(re.search(r"```json\n(.*?)```", g_.read(), re.S)[1])
    assert (a["base"], a["hosts"], a["auth"], a["warn"], a["types"]) == ("/api/v1", ["api.example.com"], "bearer", [], ["application/json"])
    assert [e["path"] for e in a["endpoints"] if e.get("open")] == ["/api/v1/login"]
    r_ = shield.api_rules([{"path": a["base"], "auth": "bearer", "methods": ["GET", "DELETE"], "types": ["application/json", "application/merge-patch+json"], "endpoints": a["endpoints"]}])
    assert "api_open_30000=1" in r_ and "|DELETE|'" in r_ and "|application/merge-patch+json|'" in r_ and "api_open" not in shield.api_rules([{"path": "/a", "auth": "bearer", "endpoints": [{**e, "open": False} for e in a["endpoints"]]}])
    a = shield.openapi('{"swagger":"2.0","host":"b.example.com:8443","basePath":"/v2","schemes":["http"],"securityDefinitions":{"k":{"type":"apiKey","in":"header","name":"X-Key"},"q":{"type":"basic"}},"security":[{"k":[]}],"paths":{"/a":{"get":{}}}}')
    assert (a["auth"], a["header"], a["hosts"], a["base"], a["warn"]) == ("header", "X-Key", ["b.example.com"], "/v2", ["plain"])
    a = shield.openapi('{"openapi":"3.1.0","servers":[{"url":"https://{h}.example.com","variables":{"h":{"default":"c"}}}],"components":{"securitySchemes":{"a":{"type":"http","scheme":"basic"}}},"security":[{"a":[]}],"paths":{"/a":{"get":{"security":[]}},"/b":{"get":{}}}}')
    assert shield.openapi('{"openapi":"3.0.0","paths":{"/api/v2/a":{"get":{}},"/api/v2/b/{id}":{"get":{}}}}')["base"] == "/api/v2"
    assert a["hosts"] == ["c.example.com"] and a["warn"] == ["whole", "othersign"] and not any(e.get("open") for e in a["endpoints"])
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as tar:
        for name, text in (("rules/a.rules", "alert http any any -> any any (msg:\"old\"; sid:2;)\n# alert http any any -> any any (sid:9;)\nalert dns any any -> any any (sid:8;)\n"), ("rules/b.rules", "alert http any any -> any any (msg:\"new\"; sid:30;)\n"), ("rules/x-deleted.rules", "alert http any any -> any any (sid:7;)\n"), ("rules/c.map", "alert http any (sid:6;)\n")):
            m = tarfile.TarInfo(name)
            m.size = len(text)
            tar.addfile(m, io.BytesIO(text.encode()))
    x = shield.et_rules(b.getvalue())
    assert [l.split("sid:")[1] for l in x.split("\n")] == ["30;)", "2;)"], x
    try:
        shield.et_rules(b.getvalue(), 100)
        raise AssertionError("an archive that is too large was unpacked")
    except ValueError:
        pass
    t, n, skip = shield.convert('alert http any any -> $HOME_NET any (msg:"ET A"; flow:to_server; http.uri; content:"/setup/apply.cgi"; nocase; sid:2030001;)\nalert http any any -> any any (msg:"ET B"; http.uri; content:"/a"; sid:2030002;)', "on")
    assert n == 1 and skip == 1 and "(?i)/setup/apply\\x2ecgi" in t


def test_collector():
    """Requests and events of the WAF reach the database, also with SQLite 3.34 of AlmaLinux 9."""
    import re
    import sqlite3
    import tempfile
    import time
    src = "".join(open(p, encoding="utf-8").read() for p in glob.glob(os.path.join(ROOT, "sslproxyadmin", "*.py")))
    assert not re.search(r"ON CONFLICT DO UPDATE|\bRETURNING\b", src), "SQLite 3.34 does not know it"
    with tempfile.TemporaryDirectory() as d:
        old = collect.LOGS, collect.AUDIT
        collect.LOGS, collect.AUDIT = d, d + "/audit"
        try:
            now = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())
            line = f'192.0.2.7 [CZ] - - [{now}] "GET /config.json HTTP/2.0" 403 548 "-" "Mozilla" TLSv1.3 rt=0.001 up=- us=- sh=\n'
            audit = f'---Ab1---A--\n[{now}] 1.2 192.0.2.7 1 192.0.2.1 443\n---Ab1---B--\nGET /config.json HTTP/2.0\nhost: oc.example.com\n\n---Ab1---H--\nModSecurity: Access denied with code 403 (phase 2). [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"]\n\n---Ab1---Z--\n'
            with open(d + "/oc.example.com.log", "w") as f:
                f.write(line * 2)
            with open(d + "/audit", "w") as f:
                f.write(audit)
            c = collect.Collector(d + "/s.db")
            c.db.execute("ALTER TABLE waf RENAME TO away")       # an error in the middle must lose nothing
            try:
                c.step()
                raise AssertionError("the error was hidden")
            except sqlite3.Error:
                pass
            assert not c.db.in_transaction and not c.q("SELECT * FROM pos") and not c.q("SELECT * FROM minute")
            c.db.execute("ALTER TABLE away RENAME TO waf")
            assert len(c.step()) == 1 and c.step() == []
            with open(d + "/oc.example.com.log", "a") as f:
                f.write(line)
            c.step()
            assert c.q("SELECT SUM(total) n FROM hour")[0]["n"] == 3 and c.events()["total"] == 1 and c.stats(24)["total"]["waf"] == 3
            c.db.execute("DELETE FROM hour")
            c.db.execute("DELETE FROM waf")                      # a database that an older version left empty
            c = collect.Collector(d + "/s.db")
            assert len(c.step()) == 1
            c.db.close()
        finally:
            collect.LOGS, collect.AUDIT = old


def test_firewall():
    t = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp --syn --dport 443 -j ACCEPT\n-A INPUT -s 10.0.0.0/8 -p tcp --syn --dport 22 -j ACCEPT\nCOMMIT\n"
    r = fw.read(t)
    assert fw.write(t, r["rules"], False) == t
    assert fw.passes(t, "192.0.2.1", 443) and not fw.passes(t, "192.0.2.1", 22) and fw.passes(t, "10.1.1.1", 22)
    assert refuses(fw.write, t, [*r["rules"], {"simple": False, "raw": "-A INPUT -j ACCEPT"}], False)
    assert refuses(fw.write, t, [{"simple": True, "action": "ACCEPT", "proto": "tcp", "ports": "1; x"}], False)


def test_logs():
    r = collect.parse_access('192.0.2.1 [CZ] - - [01/Jan/2027:10:00:00 +0100] "GET /a?b=1 HTTP/2.0" 403 10 "-" "GPTBot" TLSv1.3 rt=0.010 up=- us=- sh=bot')
    assert r["cc"] == "CZ" and collect.kind(r, "x") == "bots"
    r = collect.parse_access('192.0.2.1 [CZ] - - [01/Jan/2027:10:00:00 +0100] "GET / HTTP/2.0" 403 10 "-" "x" TLSv1.3 rt=0.010 up=- us=-')
    assert collect.kind(r, "x") == "waf"


def test_visitor_check():
    guard.secret = lambda: "ab" * 16
    import time
    t = int(time.time())
    c, n = f"{t}." + guard.sign("192.0.2.1", t), 0
    while not guard.solved(c, n):
        n += 1
    assert guard.check("192.0.2.1", {"c": c, "n": n}) and not guard.check("192.0.2.2", {"c": c, "n": n}) and not guard.check("192.0.2.1", {"c": c, "n": n, "w": True})


def test_hide():
    """A path of the backend is hidden, the setting survives another save and can be taken back."""
    from sslproxyadmin import model
    f = {model.CONF + "/20-w.conf": "server {\n    listen 443 ssl;\n    server_name w.example.com;\n    include snippets/proxy.conf;\n    location / { proxy_pass https://192.0.2.9/mail/; }\n}\n",
         model.DEFAULT: "server {\n    listen 80;\n    server_name w.example.com;\n}\n"}
    s = model.sites(f)[0]
    assert s["locations"][0]["hide"] is False
    def save(f, hide):
        s = model.sites(f)[0]
        s["locations"][0]["hide"] = hide
        ch, _ = model.site_save(f, s["id"], {**s, "waf": "off"})
        return {k: v for k, v in {**f, **ch}.items() if v is not None}
    a = save(f, True)
    t = a[model.CONF + "/20-w.conf"]
    assert "proxy_redirect /mail/ /;" in t and "Accept-Encoding" in t and model.sites(a)[0]["locations"][0]["hide"] is True, t
    assert save(a, True)[model.CONF + "/20-w.conf"] == t
    assert "return 302 /$1?$2;" in t and t.index("return 302") < t.index("proxy_pass")      # old addresses with /mail/
    b = save(a, False)[model.CONF + "/20-w.conf"]
    assert "sub_filter" not in b and "if (" not in b
    # what an older version wrote is corrected by an upgrade, once
    import re
    old = {**a, model.CONF + "/20-w.conf": re.sub(r"\n\s*if \(\$request_uri.*?\}", "", t, flags=re.S), model.SNIP + "/mtls-links.conf": "# old\n",
           model.SNIP + "/mtls.conf": "ssl_verify_client on;\nif ($ssl_client_verify != SUCCESS) { return 403; }\n"}
    assert "return 302" not in old[model.CONF + "/20-w.conf"]
    ch = model.again(old)
    assert "return 302 /$1?$2;" in ch[model.CONF + "/20-w.conf"] and "spa-guard" in ch[model.SNIP + "/mtls-links.conf"]
    assert model.again({**old, **ch}) == {} and model.again(fixture()) == {}
    assert model.again({**old, **ch, model.SNIP + "/mtls.conf": "# by hand\n"}) == {}


def test_lists():
    """A network is in one list only, and nothing is lost when another list is switched off."""
    import tempfile
    from sslproxyadmin import agent, shield
    was = agent.RAW, shield.LISTS
    with tempfile.TemporaryDirectory() as d:
        agent.RAW, shield.LISTS = d + "/raw", d
        a, b = list(shield.FEEDS)[:2]
        get = lambda k: open(f"{d}/{k}.list").read().split("\n")[:-1]
        for k, l in ((a, ("192.0.2.0/24 1;", "198.51.100.0/24 1;")), (b, ("192.0.2.0/24 1;", "203.0.113.0/24 1;"))):
            with open(f"{d}/{k}.list", "w") as f:
                f.write("".join(x + "\n" for x in l))
        assert agent.arrange([a, b]) and get(b) == ["203.0.113.0/24 1;"] and len(get(a)) == 2
        assert not agent.arrange([a, b])
        assert agent.arrange([b], [a, b]) and len(get(b)) == 2
        agent.arrange([a, b], [b])                               # the first one may still be refused, so the second stays whole
        assert len(get(b)) == 2
    agent.RAW, shield.LISTS = was


def test_site_tls():
    f = {model.CONF + "/20-a.conf": model.TEMPLATE.format(name="a.example.com", slug="a"), model.CONF + "/20-b.conf": model.TEMPLATE.format(name="b.example.com", slug="b"), model.WAF + "/site-a.conf": "", model.WAF + "/site-b.conf": "", model.DEFAULT: open(os.path.join(os.path.dirname(__file__), "../stack/base/conf.d/10-default.conf")).read(),
         model.TLS: f"ssl_certificate /etc/nginx/cert/wild.pem;\nssl_certificate_key /etc/nginx/cert/wild.key;\nssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers {model.CIPHERS};\n",
         model.GEO: model.geo_write({"db": "/x.mmdb", "trusted": [], "admin": [], "mode": "allow", "countries": ["CZ"], "sites": {}}),
         model.SNIP + "/mtls.conf": "# own\nssl_client_certificate /etc/nginx/client-ca/ca.pem;\nssl_verify_client      on;\nssl_verify_depth       1;\nif ($ssl_client_verify != SUCCESS) { return 403; }\n"}

    def save(sid, **k):
        s = next(x for x in model.sites(f) if x["id"] == sid)
        s = {**s, "locations": [{"mod": "", "path": "/", "kind": "proxy", "target": "http://192.0.2.1", "code": ""}] if not s["locations"] else s["locations"], **{a: b for a, b in k.items() if a != "tls"}, "tls": {**s["tls"], **k.get("tls", {})}}
        ch, _ = model.site_save(f, sid, s)
        for p, t in ch.items():
            f.pop(p, None) if t is None else f.__setitem__(p, t)
        return ch, next(x for x in model.sites(f) if x["id"] == sid)
    save("b")
    clean = save("a")[1] and f[model.CONF + "/20-a.conf"]
    assert "ssl_certificate" not in clean and "ssl_protocols" not in clean
    # everything of its own, the other site and common files stay
    other = {p: t for p, t in f.items() if "20-a" not in p}
    _, a = save("a", tls={"cert": "/etc/nginx/cert/own.pem", "key": "/etc/nginx/cert/own.key", "protocols": "TLSv1.3", "dh": "/etc/nginx/dh/ffdhe4096.pem"})
    t = f[model.CONF + "/20-a.conf"]
    assert "ssl_certificate /etc/nginx/cert/own.pem;" in t and "ssl_certificate_key /etc/nginx/cert/own.key;" in t and "ssl_protocols TLSv1.3;" in t and "ssl_dhparam" in t and a["tls"]["ciphers"].endswith(model.DHE), t
    assert {p: t for p, t in f.items() if "20-a" not in p} == other
    assert save("a")[0] == {}
    _, a = save("a", tls={"cert": "", "key": "", "protocols": "", "dh": ""})
    assert f[model.CONF + "/20-a.conf"] == clean, f[model.CONF + "/20-a.conf"]
    for bad in ({"cert": "/etc/shadow", "key": "/etc/shadow"}, {"cert": "/etc/nginx/cert/../x.pem", "key": "/etc/nginx/cert/x.key"}, {"cert": "/etc/nginx/cert/x.pem", "key": ""}, {"protocols": "SSLv3"}, {"ciphers": "A;\nload_module x"}, {"dh": "/etc/passwd"}, {"ca": "/etc/nginx/client-ca/x y.pem"}):
        try:
            save("a", mtls=True, tls=bad)
            raise AssertionError(bad)
        except model.ModelError:
            pass
    # authorities: another one for a site, with and without public links, and back
    own = model.SNIP + "/mtls-ca-firm.conf"
    _, a = save("a", mtls=True, tls={"ca": "/etc/nginx/client-ca/firm.pem"})
    assert a["mtls"] and a["tls"]["ca"].endswith("firm.pem") and "client-ca/firm.pem;" in f[own] and "return 403" in f[own] and "include snippets/mtls-ca-firm.conf;" in f[model.CONF + "/20-a.conf"]
    _, b = save("b", mtls=True)
    assert b["mtls"] and not b["tls"]["ca"] and "include snippets/mtls.conf;" in f[model.CONF + "/20-b.conf"]
    _, a = save("a", links=True)
    links = model.SNIP + "/mtls-links-ca-firm.conf"
    assert a["links"] and own not in f and "client-ca/firm.pem;" in f[links] and "optional;" in f[links] and "without_cert" in f[links]
    assert model.again({**f, links: f[links].replace("dav", "xxx")})[links] == f[links]
    ch = model.ca_default(f, "/etc/nginx/client-ca/new.pem")
    assert "client-ca/new.pem;" in ch[model.SNIP + "/mtls.conf"] and links not in ch
    _, a = save("a", mtls=False)
    assert links not in f and "mtls" not in f[model.CONF + "/20-a.conf"]
    ch = model.tls_default(f, "/etc/nginx/cert/new.pem", "/etc/nginx/cert/new.key")
    assert list(ch) == [model.TLS] and "cert/new.pem" in ch[model.TLS] and "TLSv1.2" in ch[model.TLS]


def test_groups_for_ports():
    f = fixture()
    sv = [{"addr": "192.0.2.1:993"}, {"addr": "192.0.2.2:993"}]
    port = {"name": "imaps", "listen": "993", "proto": "tcp", "servers": [sv[0]], "access": "any"}
    f = use(f, balance.port_save(f, None, port, False))
    one, file = f[balance.STREAM + "/20-imaps.conf"], balance.STREAM + "/20-imaps.conf"
    assert "lb_" not in one and balance.GROUPS not in f
    # a port leads to a group, a copy of it is made for ports and follows every change
    f = use(f, balance.pool_save(f, None, {"name": "mail", "servers": sv, "method": "uri", "sticky": ""}))
    assert balance.GROUPS not in balance.follow(f, {})
    save = lambda ch: use(f, balance.follow(f, ch))
    f = save(balance.port_save(f, "imaps", {**port, "group": "mail"}, False))
    assert "upstream lb_mail" in f[balance.GROUPS] and "hash $remote_addr consistent" in f[balance.GROUPS] and " lb_mail;" in f[file] and "upstream" not in f[file]
    p = balance.ports(f)[0]
    assert p["group"] == "mail" and not p["edited"] and balance.pools(f)[0]["ports"] == ["imaps"] and refuses(balance.pool_delete, f, "mail")
    assert [s["addr"] for s in balance.port_servers(p, {g["name"]: g for g in balance.pools(f)})] == [s["addr"] for s in sv]
    f = save(balance.pool_save(f, "mail", {"name": "post", "servers": sv[1:], "method": "", "sticky": ""}))
    assert "upstream lb_post" in f[balance.GROUPS] and "192.0.2.1" not in f[balance.GROUPS] and balance.ports(f)[0]["group"] == "post" and not balance.ports(f)[0]["edited"]
    assert refuses(balance.port_save, f, "imaps", {**port, "group": "nobody"}, False)
    f = save(balance.port_save(f, "imaps", port, False))
    assert balance.GROUPS not in f and f[file] == one
    # more servers of a port become a group of their own; by name as well
    f = save(balance.port_save(f, None, {**port, "name": "post", "listen": "465", "servers": sv, "method": "least_conn", "monitor": {"type": "tcp"}}, False))
    g = {x["name"]: x for x in balance.pools(f)}
    assert g["post-2"]["method"] == "least_conn" and g["post-2"]["monitor"]["type"] == "tcp" and g["post-2"]["ports"] == ["post"] and "upstream lb_post-2" in f[balance.GROUPS]
    f = save(balance.port_save(f, None, {**port, "name": "sni", "listen": "8883", "kind": "sni", "servers": [], "routes": [{"names": ["a.example.com"], "group": "post"}, {"names": ["b.example.com"], "servers": [sv[0]]}]}, False))
    assert "a.example.com                  lb_post;" in f[balance.STREAM + "/20-sni.conf"] and "upstream lb_post {" in f[balance.GROUPS]


def test_monitor_marks():
    f = fixture()
    sv = [{"addr": f"192.0.2.{i}:80"} for i in (1, 2, 3)]
    m = {"type": "http", "path": "/health", "headers": [["X-A", "b;{}\\\" # c"]], "has": "ok # {"}
    f = use(f, balance.pool_save(f, None, {"name": "web", "servers": sv, "method": "", "sticky": "", "keepalive": 4, "monitor": m}))
    clean, g = f[balance.POOLS], balance.pools(f)[0]
    assert g["monitor"]["path"] == "/health" and g["monitor"]["has"] == "ok # {" and g["monitor"]["headers"] == m["headers"] and g["monitor"]["act"]
    assert balance.mark(f, {}) == {} == balance.mark(f, {"web": {}})
    f = use(f, balance.mark(f, {"web": {"192.0.2.2:80": "out"}}))
    g = balance.pools(f)[0]["servers"]
    assert [(x["out"], x["down"]) for x in g] == [(False, False), (True, False), (False, False)] and "server 192.0.2.2:80 down;" in f[balance.POOLS] and "monitor will return" in f[balance.POOLS]
    assert balance.mark(f, {"web": {"192.0.2.2:80": "out"}}) == {}
    # saving keeps what is out, maintenance belongs to people
    h = use(f, balance.pool_save(f, "web", {"name": "web", "servers": [*g[:2], {**g[2], "down": True}], "method": "", "sticky": "", "keepalive": 4, "monitor": m}))
    assert [(x["out"], x["down"]) for x in balance.pools(h)[0]["servers"]] == [(False, False), (True, False), (False, True)]
    assert balance.pools(use(h, balance.mark(h, {})))[0]["servers"][2]["down"]
    h = use(f, balance.pool_save(f, "web", {"name": "web", "servers": g, "method": "", "sticky": "", "keepalive": 4}))
    assert "down" not in h[balance.POOLS] and "#@" not in h[balance.POOLS]
    assert use(f, balance.mark(f, {}))[balance.POOLS] == clean
    # somebody always stays
    s = balance.pools(f)[0]["servers"]
    assert balance.plan(s, {x["addr"] for x in s}) == {} and balance.plan(s, {"192.0.2.1:80", "x"}) == {"192.0.2.1:80": "out"}
    assert balance.plan([{**s[0], "down": True}, s[2]], {s[2]["addr"]}) == {}



def test_persistence():
    f = fixture()
    sv = [{"addr": f"192.0.2.{i}:80"} for i in (1, 2)]
    save = lambda g, old=None, **d: use(g, balance.follow(g, balance.pool_save(g, old, {"name": "web", "servers": sv, **d})))
    for k in ({"type": "cookie", "name": "srv", "time": "8h", "domain": "example.com", "path": "/app", "secure": True, "httponly": False, "samesite": "none"}, {"type": "addr", "v4": 24, "v6": 64, "time": "45m", "table": "10m", "gen": 2},
              {"type": "addr", "v4": 32, "v6": 128, "time": "1h", "table": "1m", "gen": 0}, {"type": "app", "name": "ASP.NET_SessionId", "time": "20m", "table": "1m", "gen": 0}, {"type": "header", "name": "x-user", "time": "5m", "table": "1m", "gen": 0},
              {"type": "arg", "name": "sid", "time": "5m", "table": "1m", "gen": 0}, {"type": "cert", "time": "5m", "table": "50m", "gen": 0}):
        g = save(f, method="least_conn", keep=k)
        p = balance.pools(g)[0]
        assert p["keep"] == k, (p["keep"], k)
        assert save(g, "web", **p) == g                          # saving without a change changes nothing
        assert (balance.KEYS in g) == (k.get("v4") == 24)
    g = save(f, keep={"type": "addr", "v4": 24, "v6": 64})
    assert "$lb_net_24_64" in g[balance.POOLS] and ".{3}).{1}" in g[balance.KEYS] and ".{8}).{8}" in g[balance.KEYS] and "timeout=30m" in g[balance.POOLS]
    assert balance.KEYS not in save(g, "web", keep={"type": ""})
    for bad in ({"type": "x"}, {"type": "cookie", "name": "a b"}, {"type": "addr", "v4": 31}, {"type": "addr", "time": "0"}, {"type": "app", "name": "a;b"}, {"type": "header", "name": "a$b"}, {"type": "cookie", "name": "a", "path": "/;x"},
                {"type": "cookie", "name": "a", "samesite": "none", "secure": False}, {"type": "addr", "table": "1;"}):
        assert refuses(balance.pool_save, f, None, {"name": "b", "servers": sv, "keep": bad}), bad
    assert refuses(balance.pool_save, f, None, {"name": "b", "servers": sv, "method": "hash", "keep": {"type": "addr"}})
    # a value of the request chooses the server
    for k in ({"by": "header", "name": "x-tenant"}, {"by": "cookie", "name": "id"}, {"by": "arg", "name": "id"}):
        p = balance.pools(save(f, method="key", key=k))[0]
        assert p["method"] == "key" and p["key"] == k
    assert refuses(balance.pool_save, f, None, {"name": "b", "servers": sv, "method": "key", "key": {"by": "cookie", "name": "a-b"}})
    for m in balance.METHODS:
        assert balance.pools(save(f, method=m))[0]["method"] == m
    # a port uses parts of addresses too, it only cannot forget after a time
    port = {"name": "imaps", "listen": "993", "proto": "tcp", "group": "web", "servers": [], "access": "any"}
    g = use(g, balance.port_save(g, None, port, False))
    g = use(g, balance.follow(g, {}))
    assert "hash $lb_net_24_64 consistent" in g[balance.GROUPS] and "map $binary_remote_addr $lb_net_24_64" in g[balance.GROUPS]


def test_order_of_servers():
    f = fixture()
    sv = [{"addr": f"192.0.2.{i}:80", "order": o} for i, o in ((1, 1), (2, 1), (3, 2), (4, 3))]
    a = lambda *n: {f"192.0.2.{i}:80" for i in n}
    s = [{**x, "down": False} for x in sv]
    kinds = lambda r: "".join({"out": "x", "wait": "-"}.get(r.get(x["addr"]), "+") for x in sv)
    assert [kinds(balance.plan(s, a(*b), n)) for b, n in (((), 1), ((1,), 1), ((1, 2), 1), ((1,), 2), ((1, 2, 3), 1), ((1, 2, 3, 4), 1), ((1, 2), 3))] == ["++--", "x+--", "xx+-", "x++-", "xxx+", "++++", "xx++"]
    d = {"name": "web", "servers": sv, "method": "hash", "least": 1, "monitor": {"type": "tcp"}, "keepalive": 8, "ka_idle": "30s", "ka_time": "10m", "ka_requests": 500}
    g = use(f, balance.pool_save(f, None, d))
    p = balance.pools(g)[0]
    assert [x["order"] for x in p["servers"]] == [1, 1, 2, 3] and [x["wait"] for x in p["servers"]] == [False, False, True, True] and g[balance.POOLS].count("waiting") == 2 and (p["ka_idle"], p["ka_time"], p["ka_requests"]) == ("30s", "10m", 500)
    assert use(g, balance.pool_save(g, "web", p)) == g
    h = use(g, balance.mark(g, {"web": balance.plan(p["servers"], a(1, 2), 1)}))
    q = balance.pools(h)[0]["servers"]
    assert [(x["out"], x["wait"], x["down"]) for x in q] == [(True, False, False)] * 2 + [(False, False, False), (False, True, False)]
    assert use(h, balance.mark(h, {"web": balance.plan(q, set(), 1)})) == g
    assert "down" not in use(h, balance.mark(h, {}))[balance.POOLS]
    for bad in ({"monitor": None}, {"monitor": {"type": "tcp", "act": False}}, {"method": "", "servers": [*sv, {"addr": "192.0.2.9:80", "backup": True}]}):
        assert refuses(balance.pool_save, f, None, {**d, **bad}), bad
    # a server that finishes its visitors gets no new ones and the monitor leaves it alone
    g = use(f, balance.pool_save(f, None, {"name": "web", "servers": [sv[0], {**sv[1], "drain": True}], "monitor": {"type": "tcp"}}))
    p = balance.pools(g)[0]["servers"]
    assert p[1]["drain"] and "192.0.2.2:80 drain;" in g[balance.POOLS] and balance.plan(p, a(1)) == {} and balance.mark(g, {"web": {"192.0.2.2:80": "out"}}) == {}


def test_group_failures():
    f = fixture()
    sv = [{"addr": "192.0.2.1:80"}, {"addr": "192.0.2.2:80"}]
    f = use(f, balance.pool_save(f, None, {"name": "web", "servers": sv}))
    f[balance.CONF + "/50-app.conf"] = "server {\n    listen 443 ssl;\n    server_name app.example.com;\n    location / {\n        proxy_pass https://web;  # mine\n    }\n    location /own {\n        proxy_next_upstream off;\n        proxy_pass https://web/x;\n    }\n    location /a { proxy_pass https://192.0.2.9; }\n}\n"
    save = lambda g, **d: use(g, balance.follow(g, balance.pool_save(g, "web", {"name": "web", "servers": sv, **d})))
    fail = {"on": ["http_502", "error"], "tries": 2, "time": "10s", "connect": "3s", "read": "", "unsafe": True}
    g = save(f, fail=fail)
    app, snip = g[balance.CONF + "/50-app.conf"], g[balance.FAILS + "web.conf"]
    assert "proxy_next_upstream error http_502 non_idempotent;\nproxy_next_upstream_tries 2;\nproxy_next_upstream_timeout 10s;\nproxy_connect_timeout 3s;\n" in snip
    assert app.count("include snippets/lb-web.conf;") == 1 and "# mine" in app and app.index("lb-web") < app.index("proxy_pass")
    assert balance.follow(g, {}) == {} and balance.pools(g)[0]["fail"]["on"] == ["error", "http_502"]
    h = save(g, name="farm", fail=fail)                          # a new name goes everywhere
    assert "snippets/lb-farm.conf" in h[balance.CONF + "/50-app.conf"] and balance.FAILS + "web.conf" not in h and "lb-web" not in h[balance.CONF + "/50-app.conf"]
    assert save(g, fail=None) == f
    assert "proxy_next_upstream off;" in save(f, fail={"on": []})[balance.FAILS + "web.conf"]
    assert refuses(balance.pool_save, f, "web", {"name": "web", "servers": sv, "fail": {"on": ["error"], "time": "x; y"}})


def test_monitor_decides():
    from sslproxyadmin import monitor
    f = fixture()
    m = {"type": "tcp", "fall": 2, "rise": 2, "interval": 5, "idle": 60, "wait": 30, "manual": True, "more": [{"type": "http", "path": "/a", "interval": 9}, {"type": "ping"}], "enough": 2}
    c = monitor.clean(m)
    assert c["idle"] == 60 and c["enough"] == 2 and [x["type"] for x in c["more"]] == ["http", "ping"] and "interval" not in c["more"][0] and monitor.clean(c) == c
    assert "enough" not in monitor.clean({**m, "enough": 3}) and refuses(monitor.clean, {**m, "act": False}) and refuses(monitor.clean, {**m, "more": [{"type": "ping"}] * 6}) and refuses(monitor.clean, {**m, "more": [{"type": "x"}]})
    old = monitor.one
    try:
        for bad, ok in (("", True), ("ping", True), ("ping http", False)):
            monitor.one = lambda a, x: {"ok": x["type"] not in bad.split(), "ms": 1, **({"why": x["type"]} if x["type"] in bad.split() else {})}
            r = monitor.check("192.0.2.1:80", c)
            assert r["ok"] == ok and len(r["checks"]) == 3, (bad, r)
    finally:
        monitor.one = old
    box = [use(f, balance.pool_save(f, None, {"name": "web", "servers": [{"addr": "192.0.2.1:80"}, {"addr": "192.0.2.2:80"}], "monitor": {k: v for k, v in m.items() if k not in ("more", "enough")}}))]
    mon = monitor.Monitors(lambda: box[0], lambda ch, base: box.__setitem__(0, use(box[0], ch)))
    mon.pool.submit = lambda *a: None                            # answers come from the test
    k = ("web", "192.0.2.1:80")
    now, real = [1000.0], monitor.time.monotonic
    monitor.time.monotonic = lambda: now[0]
    try:
        def tell(ok, n=1):
            for _ in range(n):
                mon._one(k, mon.state[k])
        def answer(ok):
            monitor.check = lambda a, x: {"ok": ok, "ms": 1}
        keep = monitor.check
        mon.step()
        out = lambda: [s["out"] for s in balance.pools(box[0])[0]["servers"]]
        answer(True); tell(1); mon.step()
        answer(False); tell(1); mon.step()
        assert out() == [False, False]
        tell(1); mon.step()
        assert out() == [True, False] and mon.state[k]["ok"] is False
        answer(True); tell(1, 3); mon.step()
        assert out() == [True, False] and not mon.show()["state"]["web"][k[1]]["ready"]       # too early
        now[0] += 31; tell(1); mon.step()
        assert mon.show()["state"]["web"][k[1]]["ready"] and out() == [True, False]
        assert refuses(mon.back, "web", "192.0.2.2:80")
        mon.back(*k); mon.step()
        assert out() == [False, False] and mon.events[-1]["ok"]
    finally:
        monitor.time.monotonic, monitor.check = real, keep


def test_emptied_log():
    with tempfile.TemporaryDirectory() as d:
        c, p = collect.Collector(d + "/s.db"), d + "/audit.log"

        def new(text, mode="a"):
            with open(p, mode) as f:
                f.write(text)
            c.moved = {}
            l = c._new(p)
            c.db.executemany("INSERT OR REPLACE INTO pos VALUES(?,?,?)", [(k, *v) for k, v in c.moved.items()])
            return l
        assert new("one\n") == ["one"] and new("", "w") == [] and new("a longer one\nnext\n") == ["a longer one", "next"]
        assert new("rotated and longer than before\n", "w") == ["rotated and longer than before"] and new("x\n") == ["x"]


def test_rotated_logs():
    """A new day starts with an empty log, older requests must stay visible."""
    import gzip
    import tempfile
    from sslproxyadmin import agent
    with tempfile.TemporaryDirectory() as d:
        p = d + "/a.example.com.log"
        put = lambda name, lines, t, f=open: (f(d + "/" + name, "wb").write("".join(x + "\n" for x in lines).encode()), os.utime(d + "/" + name, (t, t)))
        for names in (("-20270102", "-20270101.gz", "-20261231.gz"), (".1", ".2.gz", ".3.gz")):
            for f in os.listdir(d):
                os.unlink(d + "/" + f)
            put("a.example.com.log", [], 4000)
            put("a.example.com.log" + names[0], ["d1", "d2"], 3000)
            for n, l, t in ((names[1], ["c1", "c2"], 2000), (names[2], ["b1"], 1000)):
                with gzip.open(d + "/a.example.com.log" + n, "wb") as f:
                    f.write("".join(x + "\n" for x in l).encode())
                os.utime(d + "/a.example.com.log" + n, (t, t))
            put("a.example.com.log.bak", ["no"], 5000)
            want = lambda l: {"l": l}
            look = lambda n, key=None, w=want: [x["l"] for x in agent.tail_log(p, w, n, key)]
            assert look(10) == ["d2", "d1", "c2", "c1", "b1"], look(10)
            assert look(3) == ["d2", "d1", "c2"]
            assert look(10, "k") == look(10, "k") == look(10)
            only = lambda l: {"l": l} if l[0] == "c" else None
            assert look(10, "c", only) == ["c2", "c1"]
            with open(p, "w") as f:
                f.write("e1\n")
            assert look(2, "k") == ["e1", "d2"] and look(10, "k")[0] == "e1"


def test_names():
    import socket
    from sslproxyadmin import names, store
    db, tmp = store.DB, tempfile.TemporaryDirectory()
    store.DB = tmp.name + "/t.db"
    store.init()
    old, asked = socket.gethostbyaddr, []

    def fake(ip):
        asked.append(ip)
        if ip == "192.0.2.9":
            raise socket.herror(1, "no name")
        if ip == "192.0.2.10":
            raise socket.gaierror(-3, "no answer")
        return {"192.0.2.7": "Web-7.Example.com.", "192.0.2.8": "<b>evil</b>"}.get(ip, "v6.example.org"), [], []
    socket.gethostbyaddr = fake
    try:
        assert names.lookup("192.0.2.7") == ("web-7.example.com", names.WEEK)
        assert names.lookup("192.0.2.8")[0] == "" and names.lookup("192.0.2.9") == ("", names.DAY) and names.lookup("192.0.2.10") == ("", names.SOON)
        assert [names.address(x) for x in ("192.0.2.7/32", "2001:DB8::1/128", "192.0.2.0/24", "127.0.0.1", "x", "shop.example.com")] == ["192.0.2.7", "2001:db8::1", "", "", "", ""]
        assert [names.address(x) for x in ("192.0.2.7:443", "[2001:db8::1]:53", "https://192.0.2.7:8443/a", "https://shop.example.com/")] == ["192.0.2.7", "2001:db8::1", "192.0.2.7", ""]
        names.start()
        o = {"rows": [{"ip": "192.0.2.7", "k": "x"}, {"ip": "192.0.2.7"}], "sum": {"ips": [{"k": "2001:db8::1", "cc": "CZ"}], "sites": [{"k": "192.0.2.99"}]}}
        assert names.among(o) == {"192.0.2.7": None, "2001:db8::1": None}          # the answer does not wait
        for _ in range(100):
            if None not in names.among(o).values():
                break
            time.sleep(.02)
        assert names.among(o) == {"192.0.2.7": "web-7.example.com", "2001:db8::1": "v6.example.org"}
        for _ in range(250):                                                        # written a moment after it is known
            with store.connect() as c:
                x = store.one(c, "SELECT name FROM names WHERE ip='192.0.2.7'")
            if x:
                break
            time.sleep(.02)
        assert x["name"] == "web-7.example.com"
    finally:
        socket.gethostbyaddr = old
        store.DB = db


def test_query():
    """One filter gives the same results for rows of a log and in the database, and nothing typed there can break the command."""
    import sqlite3
    from sslproxyadmin import query
    f = {"address": ("ip", "ip"), "site": ("is", "site"), "status": ("num", "st"), "path": ("text", "p")}
    l = [{"ip": "192.0.2.1", "site": "a.example.com", "st": 403, "p": "/login page"}, {"ip": "2001:db8::5", "site": "b.example.com", "st": 200, "p": "/x.php"}, {"ip": "198.51.100.7", "site": "a.example.com", "st": 500, "p": "/100%_a"}]
    db = sqlite3.connect(":memory:")
    query.prepare(db)
    db.execute("CREATE TABLE r(ip,site,st,p)")
    for x in l:
        db.execute("INSERT INTO r VALUES(?,?,?,?)", tuple(x.values()))
    for q, want in (("", "111"), ("address:192.0.2.0/24", "100"), ("address:2001:db8::/32", "010"), ("-site:a*", "010"), ("status:4xx,>=500", "101"), ("status:200-403", "110"), ("(path:login OR path:php) site:a.example.com", "100"),
                    ("NOT (status:403)", "011"), ("- -login", "000"), ('"login page"', "100"), ('path:"login page"', "100"), ("address:", "111"), ("https://x", "000"), ("status:<300 OR address:192.0.2.1", "110"), ("((login", "100"), ("x*php", "010"),
                    ("100%_", "001"), ("%", "001"), ("' OR 1=1 --", "000"), ('path:"\'; DROP TABLE r"', "000"), ("address:192.0.2.0/99", "000"), ("status:abc", "000"), (")(" * 300, "111"), ("-" * 500 + "x", None), ("(" * 500, "111")):
        tree = query.parse(q, f)
        fits = query.predicate(tree, f)
        rows = "".join(str(int(bool(fits(x, " ".join(map(str, x.values())))))) for x in l)
        cond, a = query.sql(tree, f, ("ip", "site", "p"))
        assert "".join(str(r[0]) for r in db.execute(f"SELECT COALESCE({cond},0) FROM r ORDER BY rowid", a)) == rows, q
        assert want in (None, rows), (q, rows)
    assert query.only(query.parse("x site:a.example.com", f), "site") == "a.example.com" and not query.only(query.parse("site:a.example.com OR x", f), "site") and not query.only(query.parse("-site:b", f), "site")
    assert query.span({"from": "10", "to": "20"}) == (10, 20) and query.span({}) == (0, 0) and refuses(query.span, {"hours": "nan"})


def test_log_window():
    import tempfile
    from sslproxyadmin import agent
    with tempfile.TemporaryDirectory() as d:
        p = d + "/a.log"
        for name, l, t in (("a.log", range(3000, 3010), 3009), ("a.log.1", range(2000, 2010), 2009), ("a.log.2", range(1000, 1010), 1009)):
            with open(d + "/" + name, "w") as f:
                f.write("".join(f"{x}\n" for x in l))
            os.utime(d + "/" + name, (t, t))
        seen = []
        want = lambda l: seen.append(l) or {"t": int(l)}
        look = lambda **o: [x["t"] for x in agent.tail_log(p, want, 100, None, **o)]
        assert look(since=2005) == [*range(3009, 2999, -1), *range(2009, 2004, -1)] and not any(x.startswith("1") for x in seen)
        seen.clear()
        assert look(since=3005) == [3009, 3008, 3007, 3006, 3005] and len(seen) == 6
        seen.clear()
        info = {}
        look(until=1500, since=1, info=info)
        assert not any(x.startswith("3") for x in seen) and not info                # the newest file cannot hold anything so old
        agent.tail_log(p, want, 100, None, scan=60, info=info)
        assert info == {"cut": True}


def test_block_log():
    with tempfile.TemporaryDirectory() as d:
        c, now = collect.Collector(d + "/s.db", lambda ip: "CZ"), int(time.time())
        x = lambda n, **k: {"net": n, "note": "", "until": 0, "by": "admin", "at": now, **k}
        a, b = [x("192.0.2.7/32", by="auto", note="12 attacks", until=now + 60)], [x("198.51.100.0/24")]
        c.blocks_changed([], a, "auto")
        c.blocks_changed(a, a + b, "admin")
        c.blocks_changed(a + b, a + b, "admin")                  # nothing new
        c.blocks_changed(a + b, a, "eve")
        c.blocks_changed([{**a[0], "until": now - 1}], [], "eve")
        r = c.blocks()
        assert sorted((y["ip"], y["act"], y["by"], y["cc"]) for y in r["rows"]) == [("192.0.2.7", "add", "auto", "CZ"), ("192.0.2.7", "end", "", "CZ"), ("198.51.100.0/24", "add", "admin", ""), ("198.51.100.0/24", "remove", "eve", "")]
        assert sum(y["stop"] for y in r["series"]) == 2 and sum(y["pass"] for y in r["series"]) == 2
        assert [y["act"] for y in c.blocks(q="person:eve")["rows"]] == ["remove"] and c.blocks(q="-action:add")["total"] == 2
        assert c.values("blocks", "address", "192", (0, 0), "")[0]["k"] == "192.0.2.7"


def test_monitor_log():
    with tempfile.TemporaryDirectory() as d:
        c, now, n = collect.Collector(d + "/s.db", lambda ip: ""), int(time.time()), "web:shop:/app"
        bad = {"ok": False, "why": "code", "code": 502, "ms": 12}
        for t, act, r in ((100, "up", {"ok": True, "ms": 3}), (90, "up", {}), (80, "fail", bad), (70, "down", bad), (60, "fail", bad), (50, "down", bad), (10, "up", {"ok": True, "ms": 4})):
            c.checked(n, "192.0.2.9:80", act, r, now - t)         # what is known is not repeated
        c.checked("port:ssh", "[2001:db8::9]:22", "fail", {"why": "timeout"}, now - 5)
        c.checked("blue", "192.0.2.9:81", "down", {"why": "refused"}, now - 4)
        c.checked("blue", "192.0.2.9:81", "ready", {"why": "ready"}, now - 3)
        c.checked("blue", "192.0.2.9:81", "fail", {"why": "refused"}, now - 2)
        r = c.checks()
        assert [(x["kind"], x["service"], x["act"]) for x in r["rows"]] == [("group", "blue", "ready"), ("group", "blue", "down"), ("port", "ssh", "fail"), *[("web", "shop /app", a) for a in ("up", "down", "fail", "start")]], r["rows"]
        assert (r["down"], r["up"], r["fail"], r["longest"]) == (2, 1, 2, 60) and r["rows"][3]["lasted"] == 60 and r["rows"][4]["lasted"] == 30
        assert c.checks(q='service:"shop /app" status:5xx')["total"] == 2 and c.checks(q="server:2001*,*2001*")["total"] == 1 and c.checks(q="kind:group (result:down OR why:x)")["total"] == 1
        assert {x["k"] for x in c.values("monitor", "service", "", (0, 0), "")} == {"blue", "ssh", "shop /app"}
        c.save(d + "/b.db")
        e = collect.Collector(d + "/n.db", lambda ip: "")
        e.load(d + "/b.db")
        assert e.checks()["total"] == 7


def refused(f, *a):
    try:
        f(*a)
    except (ValueError, ngx.NgxError, ngx.ModelError):
        return True
    return False


def test_waf_ipv6():
    f = {model.WAF + "/base.conf": "", model.BLOCK: ""}
    ch = model.allow_write(f, [{"net": "2001:db8::7", "waf": True, "at": 1}, {"net": "2001:db8:5::/48", "waf": True, "at": 1}, {"net": "2001:db8::/32", "waf": True, "at": 1}, {"net": "198.51.100.7", "waf": True, "at": 1}])
    assert [x.split('"')[1] for x in ch[model.ALLOWED].splitlines()[1:]] == ["@ipMatch 2001:db8::7", "@ipMatch 2001:db8:5::/48", "@ipMatch 2001:db8::/32", "@ipMatch 198.51.100.7/32"]


def test_delivery():
    f = fixture()
    for n, k in (("blue", 11), ("green", 12), ("shadow", 13)):
        f = use(f, balance.pool_save(f, None, {"name": n, "servers": [{"addr": f"192.0.2.{k}:443"}]}))
    rules = [{"by": "share", "value": "10", "group": "green"}, {"by": "header", "name": "X-Beta", "value": "yes, on*", "group": "blue"}, {"by": "net", "value": "192.0.2.7/24", "group": "green"}]
    site = {"names": ["shop.example.com"], "locations": [
        {"mod": "", "path": "/", "kind": "proxy", "target": "https://app.example.com", "more": {"rules": rules, "mirror": "shadow", "cache": {"mode": "files", "time": "1h", "stale": True}, "read": "5m", "rate": "2m"}},
        {"mod": "", "path": "/api/", "kind": "proxy", "target": "https://blue", "more": {"http": "2", "rules": rules[:1]}}],
        "deliver": {"http3": True, "gzip": 5, "host": "inner.example.com", "real": "append", "out": [["X-Country", "$geoip2_cc"]], "add": [["X-Hello", "there; a"]], "hide": ["Server-Timing"]}}
    ch, sid = model.site_save(f, None, site)
    f2 = use(f, balance.follow(f, ch))
    get = lambda f: next(x for x in model.sites(f) if x["id"] == sid)
    s, conf = get(f2), f2[f"/etc/nginx/conf.d/20-{sid}.conf"]
    assert [l["target"] for l in s["locations"]] == ["https://app.example.com", "https://blue"]      # not the variable
    m = s["locations"][0]["more"]
    assert m["mirror"] == "shadow" and m["cache"]["mode"] == "files" and m["cache"]["time"] == "1h" and m["read"] == "5m" and m["rules"][2]["value"] == "192.0.2.0/24"
    d = s["deliver"]
    assert d["http3"] and d["http2"] and d["gzip"] == 5 and d["host"] == "inner.example.com" and d["add"] == [["X-Hello", "there; a"]] and d["hide"] == ["Server-Timing"]
    assert "listen 443 quic;" in conf and conf.count("X-Cache") == 1
    assert f2[balance.DEFAULT].count("quic reuseport") == 2 and delivery.CACHE in f2
    own = f2[f"/etc/nginx/snippets/proxy-{sid}.conf"]
    assert own.count("proxy_set_header Host ") == 1 and "$proxy_add_x_forwarded_for" in own
    # the same form again changes nothing, and neither does a form without the new parts
    assert not {p for p, t in balance.follow(f2, model.site_save(f2, sid, s)[0]).items() if t != f2.get(p)}
    old = {k: v for k, v in s.items() if k != "deliver"}
    old["locations"] = [{k: v for k, v in l.items() if k != "more"} for l in s["locations"]]
    assert not {p for p, t in balance.follow(f2, model.site_save(f2, sid, old)[0]).items() if t != f2.get(p)}
    # groups know who uses them, a new name gets everywhere and a used group stays
    used = {p["name"]: p["used"] for p in balance.pools(f2)}
    assert set(used) == {"blue", "green", "shadow"} and all(v == ["shop.example.com"] for v in used.values())
    assert refused(balance.pool_delete, f2, "green") and refused(balance.pool_delete, f2, "shadow")
    f3 = use(f2, balance.follow(f2, balance.pool_save(f2, "green", {**next(p for p in balance.pools(f2) if p["name"] == "green"), "name": "lime"})))
    assert [r["group"] for r in get(f3)["locations"][0]["more"]["rules"]] == ["lime", "blue", "lime"] and "green" not in f3[delivery.routes_file(sid)]
    # the common file changes, the own copy follows
    f4 = {**f3, delivery.PROXY: f3[delivery.PROXY] + "proxy_set_header X-New 1;\n"}
    assert "X-New" in balance.follow(f4, {})[f"/etc/nginx/snippets/proxy-{sid}.conf"]
    # everything goes away with the site
    f5 = use(f3, balance.follow(f3, model.site_delete(f3, sid)))
    assert not [p for p in f5 if "shop" in p] and "quic" not in f5[balance.DEFAULT]
    # what could break out of a value is refused
    for bad in ({"deliver": {"add": [["X-A", '"; evil']]}}, {"deliver": {"out": [["X-A", "$http_cookie"]]}}, {"deliver": {"add": [["Strict-Transport-Security", "x"]]}}, {"deliver": {"host": "a b"}}):
        assert refused(model.site_save, f, None, {**site, **bad}), bad
    for bad in ({"by": "header", "name": "X-A", "value": 'a"; }', "group": "blue"}, {"by": "share", "value": "100", "group": "blue"}, {"by": "net", "value": "nowhere", "group": "blue"}, {"by": "share", "value": "5", "group": "none"}):
        assert refused(delivery.rules_clean, [bad], {"blue"}), bad


def test_port_options():
    f = fixture()
    f = use(f, balance.pool_save(f, None, {"name": "blue", "servers": [{"addr": "192.0.2.11:143"}]}))
    p = {"name": "imaps", "listen": "993", "proto": "tcp", "kind": "tls", "servers": [{"addr": "192.0.2.10:143"}], "access": "any"}
    plain = use(f, balance.port_save(f, None, p, True))
    assert not set(balance.ports(plain)[0]) & {"tls", "accept", "up", "rules", "verify"}                # an old port keeps its text
    o = {**p, "tls": {"cert": "/etc/nginx/cert/a.pem", "key": "/etc/nginx/cert/a.key", "protocols": "TLSv1.3", "alpn": "imap", "ca": "/etc/nginx/client-ca/x.pem"}, "accept": ["192.0.2.0/24"], "up": "1m", "tries": 1, "half": True,
         "tls_backend": True, "verify": True, "verify_name": "mail.example.com", "rules": [{"by": "share", "value": "20", "group": "blue"}]}
    g = use(f, balance.port_save(f, None, o, True))
    t = g["/etc/nginx/stream.d/20-imaps.conf"]
    for x in ("listen 993 ssl proxy_protocol;", "set_real_ip_from 192.0.2.0/24;", "ssl_certificate /etc/nginx/cert/a.pem;", "ssl_verify_client on;", "proxy_next_upstream off;", "proxy_ssl_verify on;", "proxy_half_close on;", "proxy_upload_rate 1m;", "1 lb_blue;"):
        assert x in t, x
    assert not balance.ports(g)[0]["edited"] and balance.pools(g)[0]["ports"] and refused(balance.pool_delete, g, "blue")
    one = balance.port_save(f, None, {**{k: v for k, v in o.items() if k not in ("group", "rules")}, "servers": [{"addr": "192.0.2.7:993"}]}, True)["/etc/nginx/stream.d/20-imaps.conf"]
    zones = re.findall(r"zone (\w+)|shared:(\w+):", one)
    assert len(zones) == len({x or y for x, y in zones}) > 1, zones              # nginx refuses one name for the servers and the sessions
    assert refused(balance.port_save, f, None, {**p, "rules": [{"by": "header", "name": "A", "value": "1", "group": "blue"}]}, True)
    assert refused(balance.port_save, f, None, {**p, "tls": {"cert": "/etc/passwd", "key": "/etc/passwd"}}, True)



def test_job_progress():
    import tempfile
    from sslproxyadmin import agent
    sha = "0123456789" * 4
    with tempfile.TemporaryDirectory() as d:
        agent.SRC, was = d, agent.SRC
        try:
            log = "\n=== Sources\nnginx release-1.30.9 " + sha + "\nwarning: refs/tags/v1 " + sha + " is not a commit!\n"
            assert agent.job_progress("stack", "") == {} and agent.job_progress("stack", log) == {"step": "sources", "pct": 2}
            log += "\n=== ModSecurity, this takes a few minutes\n"
            assert agent.job_progress("stack", log) == {"step": "modsec", "pct": 8}
            os.makedirs(d + "/modsec/src")
            for n in range(4):
                open(f"{d}/modsec/src/{n}.Plo", "w").close()
            open(d + "/modsec/src/0.lo", "w").close()
            assert agent.job_progress("stack-auto", log)["pct"] == 28
            assert agent.job_progress("stack", log + "\n=== It did not work, the previous state comes back\n") == {"step": "back"}
        finally:
            agent.SRC = was
    assert agent.job_progress("dnf-all", "(1/4): a.rpm   1 MB/s | 1 MB  00:01\n") == {"step": "download", "pct": 9}
    assert agent.job_progress("dnf-all", "  Upgrading        : openssl-1:3.5.1-4.el9.x86_64     4/8 \n")["pct"] == 62
    assert agent.job_progress("dnf-all", "  Verifying        : openssl-1:3.5.1-4.el9.x86_64     8/8 \n")["pct"] == 100
    assert agent.job_progress("geoip", "anything") == {}


if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v()
            print("ok", k)
