"""Signatures of known attacks: conversion, recognised applications and the choice of rules by them. Nothing needed may ever be left out silently."""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sslproxyadmin import apps, shield  # noqa: E402


def rule(sid, msg, opts, action="alert"):
    return f'{action} http any any -> $HTTP_SERVERS any (msg:"ET {msg}"; flow:established,to_server; {opts} classtype:web-application-attack; sid:{sid}; rev:1;)'


RULES = "\n".join([
    rule(2000001, "WEB_SPECIFIC_APPS WordPress plugin upload", 'http.method; content:"POST"; http.uri; content:"/wp-content/plugins/evil/up.php";'),
    rule(2000002, "WEB_SPECIFIC_APPS Zabbix frontend bypass", 'http.uri; content:"/zabbix/setup.php";'),
    rule(2000003, "WEB_SERVER General percent trick", 'http.uri; content:"/run%"; pcre:"/id=\\d{3}%/U";'),
    rule(2000004, "WEB_SERVER Unknown condition", 'http.uri; content:"/unknown/thing"; brand_new_keyword:5;'),
])


def convert(only=None):
    index = []
    t, n, left = shield.convert(RULES, "on", only=only, index=index)
    return t, {x[0]: x for x in index}, left


def test_convert():
    t, index, left = convert()
    assert set(index) == {7000000 + i for i in (2000001, 2000002, 2000003)}, index
    assert left >= 1 and "thing" not in t                         # a condition that is not understood would make the rule too wide
    assert index[9000001][2] == "wordpress" and index[9000002][2] == "zabbix" and index[9000003][2] == "", index
    assert all(x[4] for x in index.values())
    assert "\\%" not in t and "\\x25" in t                        # ModSecurity reads \\%" wrong
    assert len(set(re.findall(r'"id:(\d+)', t))) == len(re.findall(r'"id:(\d+)', t))


def test_only_for_published():
    t, index, _ = convert(["zabbix"])
    assert index[9000001][4] in (0, False) and index[9000002][4] and index[9000003][4], index
    assert "wp-content" not in t and "zabbix" in t and "9000003" in t
    t, index, _ = convert([])                                     # general rules stay even when nothing is known
    assert "9000003" in t and "9000001" not in t


def test_scope_never_narrows_without_knowledge():
    site = lambda i, **k: {"id": i, "enabled": True, "admin": False, "locations": [{"kind": "proxy"}], **k}
    ips, found = {"scope": "apps", "mine": {}}, {"a": {"apps": ["zabbix"], "rest": []}}
    w = apps.wanted(ips, [site("a")], found)
    assert w["unknown"] == [] and "zabbix" in apps.choice(ips, w)
    w = apps.wanted(ips, [site("a"), site("new")], found)
    assert w["unknown"] == ["new"] and apps.choice(ips, w) is None
    w = apps.wanted(ips, [site("a")], {"a": {"apps": ["zabbix"], "rest": ["http://192.0.2.9:80"]}})      # one of its servers is unknown
    assert w["unknown"] == ["a"] and apps.choice(ips, w) is None
    w = apps.wanted({**ips, "mine": {"a": ["own"]}}, [site("a")], {})
    assert w["unknown"] == [] and apps.choice({**ips, "mine": {"a": ["own"]}}, w) is not None
    w = apps.wanted({"scope": "all", "mine": {}}, [site("a")], found)
    assert apps.choice({"scope": "all", "mine": {}}, w) is None   # the default: everything
    assert apps.choice(ips, apps.wanted(ips, [], {})) is None     # nothing is published yet, so nothing is known


def test_recognise():
    assert apps.recognise("Set-Cookie: roundcube_sessid=1", "") == ["roundcube"]
    assert "owncloud" in apps.recognise("", "<title>ownCloud</title>")
    assert apps.recognise("Server: nginx", "<h1>Welcome</h1>") == []
    for k, (name, kind, marks, names) in apps.PRODUCTS.items():
        assert name and kind in apps.KINDS and re.compile(marks) and re.compile(names), k


def test_settings():
    f = {}
    assert shield.ips_read(f)["scope"] in ("", "all")
    d = shield.ips_read(f)
    f.update(shield.ips_write(f, {**d, "scope": "apps", "mine": {"a": ["zabbix"]}}))
    r = shield.ips_read(f)
    assert r["scope"] == "apps" and r["mine"] == {"a": ["zabbix"]} and r["sets"] == d["sets"]
    for wrong in ({"scope": "nothing"}, {"mine": {"a": ["no-such-app"]}}):
        try:
            shield.ips_write(f, {**d, **wrong})
        except shield.ModelError:
            continue
        raise AssertionError(f"accepted {wrong}")
    ids = [x[0] for l in shield.SIGNATURES.values() for x in l]
    assert len(ids) == len(set(ids)) and all(40100 < i < 40900 for i in ids)


if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v()
            print("ok", k)
