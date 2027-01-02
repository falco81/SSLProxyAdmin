"""Commands for the server: sslproxyadmin passwd NAME | users | status | restore FILE."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import pwd
import re
import secrets
import sys
import time

from . import __version__, agent, balance, model, remote, shield, targets, web


def as_web() -> None:
    """The database belongs to the account of the web; files made by root would stop it."""
    if os.getuid() == 0:
        u = pwd.getpwnam("sslproxyadmin")
        os.setgroups([])
        os.setgid(u.pw_gid)
        os.setuid(u.pw_uid)
        os.umask(0o077)


def passwd(a):
    as_web()
    web.init()
    pw = secrets.token_urlsafe(12) if a.random else sys.stdin.readline().rstrip("\n") if a.stdin else getpass.getpass("New password: ")
    if len(pw) < 10:
        sys.exit("The password must have at least 10 characters.")
    with web.connect() as c:
        u = web.one(c, "SELECT id FROM users WHERE name=?", a.name)
        if u:
            c.execute("UPDATE users SET password=?, active=1, totp='' WHERE id=?", (web.hash_pw(pw), u["id"]))
            c.execute("DELETE FROM sessions WHERE user=?", (u["id"],))
        else:
            c.execute("INSERT INTO users(name,password,role,created) VALUES(?,?,?,?)", (a.name, web.hash_pw(pw), a.role, int(time.time())))
        web.audit(c, a.name, "console", "password.changed")
    print(pw if a.random else "The password was changed. Two-step sign-in of this account is off now.")


def users(_):
    as_web()
    with web.connect() as c:
        for u in web.rows(c, "SELECT name, role, active FROM users ORDER BY name"):
            print(f"{u['name']:<24}{u['role']:<10}{'' if u['active'] else 'switched off'}")


def status(_):
    print("SSLProxyAdmin", __version__)
    try:
        ok = agent.call("nginx_test")
        print("nginx configuration:", "correct" if ok["ok"] else ok["text"])
    except agent.AgentError as e:
        sys.exit(f"helper: {e}")


def restore(a):
    """Puts back a whole backup, also on a newly installed server."""
    try:
        pw = ""
        if a.password_file:
            with open(a.password_file, encoding="utf-8") as f:
                pw = f.read().rstrip("\r\n")
        with open(a.file, "rb") as f:                            # opened as root, everything else runs under the account of the web
            as_web()
            web.init()
            sys.exit(remote.restore_cli(a.file, f, a.only or list(remote.PARTS), a.yes, getpass.getpass, pw))
    except (remote.RemoteError, targets.TargetError, agent.AgentError, OSError) as e:
        sys.exit(f"Error: {e}")


def migrate(a):
    """Everything that an upgrade changes in the configuration."""
    migrate_nginx(a)
    if l := agent.join_allowed("install"):
        print("always allowed, before only exceptions of the router: " + ", ".join(l))


def migrate_nginx(a):
    """Adds to the configuration of nginx what this application needs. Prints what it changed; it can be run again."""
    f = agent.nginx_files()
    for p in (model.GEO, model.TLS, model.LIMITS, model.DEFAULT, model.COMMON, model.WAF + "/base.conf", model.WAF + "/crs-local.conf"):
        if p not in f:
            sys.exit(f"{p} was not found. This application expects the layout of the configuration made by sslproxy-nginx.")
    ch: dict = {}
    g = model.geo_read(f)
    if "$admin_net" not in f[model.GEO]:
        g["admin"] = [dict(x) for x in g["trusted"]]
    if "$geo_site" not in f[model.GEO] or "$admin_net" not in f[model.GEO]:
        ch[model.GEO] = model.geo_write(g)
    if model.BLOCK not in f:
        ch[model.BLOCK] = model.block_write([], [])
    t = f[model.COMMON]
    if "$blocked_ip" not in t:
        ch[model.COMMON] = re.sub(r"(?m)^if \(\$geo_block\)", "if ($blocked_ip) { return 444; }\nif ($geo_block)", t, count=1)
        if ch[model.COMMON] == t:
            sys.exit(f"{model.COMMON} has no line with $geo_block")
    t = f[model.DEFAULT]
    if "$blocked_ip" not in t:
        t = re.sub(r"(?m)^(\s*)if \(\$geo_block\)", r"\1if ($blocked_ip) { return 444; }\n\1if ($geo_block)", t, count=1)
    if re.search(r"ssl_reject_handshake on;\s*\}", t):
        t = re.sub(r"(ssl_reject_handshake on;)(\s*\})", r"\1\n    return 444;\2", t, count=1)
    if t != f[model.DEFAULT]:
        ch[model.DEFAULT] = t
    if model.CUSTOM not in f:
        ch[model.CUSTOM] = "# Own rules of the WAF for all sites. Use numbers from 50000 to 59999.\n"
    for p, t in f.items():
        m = re.fullmatch(re.escape(model.WAF) + r"/site-(.+)\.conf", p)
        if m and "waf/custom.conf" not in t:
            ch[p] = re.sub(r"(?m)^(Include \S*/after-)", "Include /etc/nginx/waf/custom.conf\n\\1", t, count=1)
    with open(os.path.join(a.source, "deploy/nginx-admin.conf"), encoding="utf-8") as x:
        adm = x.read().replace("@HOST@", a.host).replace("@NAMES@", " ".join(dict.fromkeys([a.host, *a.names])))
    if not os.path.exists("/proc/net/if_inet6"):
        adm = re.sub(r"(?m)^(\s*)(listen \[::)", r"\1#\2", adm)
    if f.get(model.ADMIN) != adm:
        ch[model.ADMIN] = adm
    if model.CONF + "/15-acme-check.conf" in f:                  # the page for tests of the certificate is replaced by the administration
        ch[model.CONF + "/15-acme-check.conf"] = None
    new = {k: v for k, v in {**f, **ch}.items() if v is not None}
    for fn in (lambda x: shield.write(x, shield.PRESET, agent.op_shield_info({})["secret"]) if shield.SHIELD not in x else {}, lambda x: shield.ips_write(x, shield.IPS_PRESET if shield.IPS not in x else shield.ips_read(x)), model.refused, model.timings, model.passing, model.redirects, model.again, balance.dav_methods, lambda x: balance.follow(x, {})):
        c = fn(new)
        ch.update(c)
        new.update(c)
    ch = {p: t for p, t in ch.items() if f.get(p) != t}
    for p in sorted(ch):
        print(("deleted  " if ch[p] is None else "changed  " if p in f else "new      ") + p)
    if not ch:
        if agent.selinux_ports(f):                               # files of an older version that nginx could not load
            agent.nginx_reload()
        print("nothing to change")
        return
    r = agent.op_apply({"changes": ch, "user": "install", "note": f"SSLProxyAdmin {__version__}"})
    if not r["ok"]:
        sys.exit("nginx refused the change, nothing was changed:\n" + r["error"])


def base(a):
    """Countries and networks of a new server."""
    g = {"db": "/usr/share/GeoIP/GeoLite2-Country.mmdb", "trusted": [{"net": n, "note": ""} for n in a.nets], "admin": [{"net": n, "note": ""} for n in a.nets], "sites": {},
         "mode": "allow" if a.countries else "block", "countries": [c.upper() for c in a.countries]}
    try:
        agent.write(model.GEO, model.geo_write(g), 0o644)
    except model.ModelError as e:
        sys.exit(str(e))


def rules(a):
    """Rules of the firewall for a new server: sites for everybody, SSH only from own networks."""
    import ipaddress
    for v in (4, 6):
        nets = [str(n) for n in (ipaddress.ip_network(x, strict=False) for x in a.nets) if n.version == v]
        icmp = ["-A INPUT -p icmp -m icmp --icmp-type 8 -m limit --limit 10/sec -j ACCEPT", "-A INPUT -p icmp -m icmp --icmp-type 3 -j ACCEPT", "-A INPUT -p icmp -m icmp --icmp-type 11 -j ACCEPT"] if v == 4 else ["-A INPUT -p ipv6-icmp -j ACCEPT", "-A INPUT -d fe80::/64 -p udp --dport 546 -j ACCEPT"]
        t = "\n".join(["*filter", ":INPUT DROP [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]", "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-A INPUT -m conntrack --ctstate INVALID -j DROP", "-A INPUT -i lo -j ACCEPT", *icmp,
                       '-A INPUT -p tcp -m multiport --dports 80,443 --syn -m comment --comment "published sites" -j ACCEPT', *(f'-A INPUT -s {n} -p tcp --syn --dport {a.ssh} -m comment --comment "administration" -j ACCEPT' for n in nets), "COMMIT", ""])
        agent.write(agent.IPT[v], t, 0o600)


def inside(a):
    """Ends with 0 when the address is in one of the networks."""
    import ipaddress
    try:
        i = ipaddress.ip_address(a.ip)
        sys.exit(0 if any(i in ipaddress.ip_network(n, strict=False) for n in a.nets) else 1)
    except ValueError as e:
        sys.exit(str(e))


def main():
    p = argparse.ArgumentParser(prog="sslproxyadmin", description=__doc__)
    s = p.add_subparsers(required=True)
    x = s.add_parser("passwd", help="set a password, also a forgotten one"); x.add_argument("name"); x.add_argument("--role", default="admin", choices=list(web.ROLES)); x.add_argument("--random", action="store_true"); x.add_argument("--stdin", action="store_true"); x.set_defaults(f=passwd)
    s.add_parser("users", help="list of accounts").set_defaults(f=users)
    s.add_parser("status", help="state of the application and of nginx").set_defaults(f=status)
    x = s.add_parser("restore", help="put back a whole backup, also on a newly installed server")
    x.add_argument("file", help="sslproxyadmin-*.tar.gz.enc")
    x.add_argument("--only", choices=list(remote.PARTS), action="append", help="app: users, settings, history and statistics; nginx: nginx, WAF and countries; certs: certificates (default: all)")
    x.add_argument("--password-file", default="", help="read the password from a file instead of asking")
    x.add_argument("--yes", action="store_true", help="do not ask for a confirmation")
    x.set_defaults(f=restore)
    x = s.add_parser("migrate", help="used by the installer"); x.add_argument("--host", required=True); x.add_argument("--source", required=True); x.add_argument("--names", nargs="*", default=[]); x.set_defaults(f=migrate)
    for n, f, h in (("base", base, ("nets", "countries")), ("rules", rules, ("nets",)), ("inside", inside, ("nets",))):
        x = s.add_parser(n, help="used by the installer")
        for k in h:
            x.add_argument("--" + k, nargs="*", default=[])
        x.add_argument("--ssh", default="22") if n == "rules" else x.add_argument("--ip", default="")
        x.set_defaults(f=f)
    a = p.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
