"""Whole backups without a server: sealing, names, retention, checks of targets, the lock and hostile archives."""
import hashlib, io, json, os, shutil, sqlite3, subprocess, sys, tarfile, tempfile
from datetime import datetime, timedelta
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
tmp = tempfile.mkdtemp()
os.environ.update(SPA_DATA=tmp, SPA_KEY=tmp + "/root/secret.key", SPA_DB=tmp + "/web.db", SPA_STATE=tmp + "/root")
os.mkdir(tmp + "/root")
from sslproxyadmin import agent, collect, remote, store, targets  # noqa: E402
from sslproxyadmin.release import ReleaseError  # noqa: E402

fails = 0


def ok(name, v):
    global fails
    fails += not v
    print("ok  " if v else "FAIL", name)


def refused(fn, text="", err=(targets.TargetError, remote.RemoteError, agent.AgentError, ReleaseError)):
    try:
        fn()
    except err as e:
        return text in str(e)
    return False


# --- retention
now = datetime(2026, 5, 20, 12)
name = lambda t, host=remote.HOST: f"sslproxyadmin-{host}-{t:%Y%m%d-%H%M%S}.tar.gz.enc"
files = [{"name": name(now - timedelta(days=i)), "size": 1} for i in range(6)]
files += [{"name": files[5]["name"] + ".sha256", "size": 1}, {"name": name(now - timedelta(days=900), "other"), "size": 1}, {"name": "notes.txt", "size": 1}, {"name": "sslproxyadmin-x-20261399-000000.tar.gz.enc", "size": 1}]
gone = remote.surplus(files, {"keep": 3, "keep_days": 0}, files[0]["name"], now)
ok("only the count", sorted(gone) == sorted([files[i]["name"] for i in (3, 4, 5)] + [files[6]["name"]]))
ok("the sent one stays", files[5]["name"] not in remote.surplus(files, {"keep": 1, "keep_days": 1}, files[5]["name"], now))
ok("by age", remote.surplus(files, {"keep": 100, "keep_days": 4}, files[0]["name"], now) == [files[4]["name"], files[5]["name"], files[6]["name"]])
ok("the newest never goes", remote.surplus([{"name": name(now - timedelta(days=99)), "size": 1}], {"keep": 1, "keep_days": 1}, "", now) == [])

# --- targets
base = {"kind": "sftp", "host": "backup.example.net", "port": 22, "user": "bak", "path": "a/b", "password": "secret"}
t = targets.clean(base)
k = targets.seal("Größe 1")
ok("sealing", targets.unseal(k) == "Größe 1" and k != targets.seal("Größe 1") and os.stat(targets.KEY_FILE).st_mode & 0o777 == 0o600)
ok("changed or foreign", refused(lambda: targets.unseal(k[:-6] + "AAAAAA")) and refused(lambda: targets.unseal(k, b"other")) and refused(lambda: targets.unseal("x")))
ok("password is sealed", "secret" not in json.dumps(t) and targets.secret(t, "password") == "secret" and "password" not in targets.public(t))
ok("password stays with the server", targets.clean({**base, "password": ""}, t)["password"] == t["password"])
ok("not with another one", refused(lambda: targets.clean({**base, "password": "", "host": "evil.example.net"}, t), "again"))
for bad in ({"host": "-oProxyCommand=id"}, {"host": "a b"}, {"user": "-l"}, {"path": "../x"}, {"path": 'a"b'}, {"path": "a;b"}, {"port": "x"}, {"kind": "scp", "path": "$(id)"}, {"kind": "smb", "share": "a/b"}, {"kind": "smb", "share": "x", "path": "!id"},
            {"kind": "local", "path": "relative"}, {"kind": "local", "path": "/"}, {"kind": "gopher"}, {"path": "a\nb"}, {"kind": "ftps", "check": "pin", "pin": "ab"}):
    ok(f"refused {bad}", refused(lambda: targets.clean({**base, **bad})))
ok("nothing mounted", refused(lambda: targets.transport({"kind": "folder", "path": tmp + "/none"}).open(), "mounted") or os.path.ismount("/tmp"))
agent.call = lambda op, **a: os.makedirs(a["path"], exist_ok=True)
r = targets.test({"kind": "local", "path": tmp + "/store"})
ok("folder", r["ok"] and r["steps"] == ["open", "write", "list", "read", "delete"] and os.listdir(tmp + "/store") == [])
for p in ("/etc/x", "/var/backups/sslproxyadmin/x", "/srv", "/usr/share/x", "/srv/../etc/x", "relative/x"):
    ok(f"folder {p} refused", refused(lambda: agent.op_folder({"path": p})))
for p, k in (("/etc/nginx/nginx.conf", "nginx"), ("/etc/nginx/waf/crs/rules/a.data", "nginx"), ("/etc/nginx/cert/site.key", "certs"), ("/etc/nginx/conf.d/15-admin.conf", "system"), ("/etc/nginx/modules/x", ""), ("/etc/nginx/x.so", ""), ("/etc/nginx/../shadow", ""),
             ("/etc/shadow", ""), (agent.CONFIG, "app"), (agent.HIST + "/../x.json", ""), (agent.HIST + "/20260101-000000-000001.json", "app"), ("/etc/firewalld/zones/public.xml", "system"), ("/etc/cron.d/../shadow", ""), ("/etc/ssh/ssh_host_ed25519_key", ""), ("/etc/sudoers", ""),
             ("/root/.ssh/authorized_keys", "system"), ("/root/.ssh/id_ed25519", "")):
    ok(f"in a backup: {p}", agent.backup_kind(p) == k)

# --- lock
pw = "Correct horse 9 ěš"
open(tmp + "/a", "wb").write(b"\x1f\x8bdata" * 999)
remote.lock(tmp + "/a", tmp + "/a.enc", pw)
ok("locked", remote.is_locked(tmp + "/a.enc") and remote.unlock(tmp + "/a.enc", tmp + "/b", ["wrong", pw]) == pw and open(tmp + "/b", "rb").read() == open(tmp + "/a", "rb").read())
ok("wrong password", refused(lambda: remote.unlock(tmp + "/a.enc", tmp + "/b", ["wrong", ""]), "does not open"))

# --- archives
sha = lambda b: hashlib.sha256(b).hexdigest()
n = 0


def archive(change=lambda m: None, extra=(), top="x"):
    global n
    n += 1
    db, key, zone = b"db", b"key", b"zone\n"
    m = {"app": "sslproxyadmin", "format": 1, "version": "1.8.0", "database": {"sha": sha(db)}, "key_sha": sha(key), "files": [{"path": "/etc/nginx/conf.d/x.conf", "sha": sha(zone)}]}
    change(m)
    p = f"{tmp}/t{n}"
    with tarfile.open(p, "w:gz") as t:
        for name, b, typ in [("database.jsonl.gz", db, None), ("secret.key", key, None), ("files/etc/nginx/conf.d/x.conf", zone, None), ("RESTORE.md", b"", None), ("manifest.json", json.dumps(m).encode(), None), *extra]:
            i = tarfile.TarInfo(name if name.startswith(("/", "y/")) else f"{top}/{name}")
            i.size = len(b)
            if typ:
                i.type, i.linkname, i.size = typ, "/etc/shadow", 0
            t.addfile(i, io.BytesIO(b))
    return p


ok("good archive", remote.unpack(archive(), f"{tmp}/o0")["format"] == 1)
for i, (what, a) in enumerate({
    "path up": dict(extra=[("../../etc/x", b"x", None)]), "absolute path": dict(extra=[("/etc/x", b"x", None)]), "another folder": dict(extra=[("y/files/x", b"x", None)]), "link": dict(extra=[("files/etc/l", b"", tarfile.SYMTYPE)]),
    "hard link": dict(extra=[("files/etc/l", b"", tarfile.LNKTYPE)]), "file twice": dict(extra=[("secret.key", b"other", None)]), "unknown file": dict(extra=[("run.sh", b"x", None)]), "file missing in the manifest": dict(extra=[("files/etc/x", b"x", None)]),
    "changed file": dict(change=lambda m: m["files"][0].update(sha="0" * 64)), "other application": dict(change=lambda m: m.update(app="x")), "newer format": dict(change=lambda m: m.update(format=2)), "manifest without parts": dict(change=lambda m: m.pop("files"))}.items(), 1):
    ok("refused: " + what, refused(lambda: remote.unpack(archive(**a), f"{tmp}/o{i}")))
ok("nothing outside", not os.path.exists("/etc/x"))
pack = "package/sslproxyadmin-1.2.3.tar.gz"
ex = lambda b: lambda m: m.update(extra={"system.txt": sha(b"info"), pack: sha(b)})
both = [("system.txt", b"info", None), (pack, b"package", None)]
ok("system and package", remote.unpack(archive(ex(b"package"), both), f"{tmp}/e1")["extra"] and os.path.isfile(f"{tmp}/e1/{pack}"))
ok("refused: changed package", refused(lambda: remote.unpack(archive(ex(b"other"), both), f"{tmp}/e2")))
ok("refused: package missing", refused(lambda: remote.unpack(archive(ex(b"package"), both[:1]), f"{tmp}/e3")))
ok("refused: package not in the manifest", refused(lambda: remote.unpack(archive(extra=both), f"{tmp}/e4")))
ok("settings of the server are never restored", "system" not in agent.RESTORED and agent.backup_kind("/etc/hosts") == "system")
g = remote.restore_md({"counts": dict(sites=1, ports=1, groups=0, users=1), "version": "1.2.3", "host": "h", "created": "c", "site": "proxy.example.net", "files": [{"path": "/etc/sysconfig/iptables"}], "skipped": ["/etc/big"], "links": [["/etc/nginx/a b", "/srv/x"]]}, "sslproxyadmin-h-20260101-000000.tar.gz.enc")
ok("guide", all(x in g for x in ("HOST=proxy.example.net bash /root/sslproxyadmin-1.2.3/install.sh", "- `/etc/big`", "ln -sfn /srv/x '/etc/nginx/a b'", "systemctl restart iptables\n", "cd sslproxyadmin-h-20260101-000000\n")))

# --- database
store.init()
with store.connect() as c:
    c.execute("INSERT INTO users(id,name,password,role,created) VALUES(7,'admin','x','admin',1)")
    c.execute("INSERT INTO sessions(token,user,at,seen) VALUES('t',7,1,1)")
store.put("rbackup_targets", {"l": [t]})
n = remote.dump(tmp + "/database.jsonl.gz")
shutil.copy(targets.KEY_FILE, tmp + "/secret.key")
man = {"database": {"rows": n}}
ok("the database is checked", remote.check_db(tmp, man)["admin"] == 1 and remote.check_db(tmp, man)["opens"] and "sessions" not in n)
open(tmp + "/secret.key", "w").write("other")
ok("a foreign key is noticed", not remote.check_db(tmp, man)["opens"])
with store.connect() as c:
    c.execute("DELETE FROM users")
    c.execute("INSERT INTO users(id,name,password,role,created) VALUES(1,'admin','new','admin',1),(2,'other','x','viewer',1)")
    c.execute("INSERT INTO sessions(token,user,at,seen) VALUES('mine',1,1,1),('his',2,1,1)")
    remote.load_db(c, tmp + "/database.jsonl.gz", "admin")
with store.connect() as c:
    ok("the database is put back", [(u["id"], u["password"]) for u in store.rows(c, "SELECT * FROM users")] == [(7, "x")] and [(x["token"], x["user"]) for x in store.rows(c, "SELECT * FROM sessions")] == [("mine", 7)])
a = collect.Collector(tmp + "/a.db")
a.db.execute("INSERT INTO sys VALUES(1,2,3,4,5)")
a.save(tmp + "/copy.db")
b = collect.Collector(tmp + "/b.db")
b.db.execute("INSERT INTO pos VALUES('/log',1,2)")
b.db.execute("INSERT INTO sys VALUES(9,2,3,4,5)")
b.load(tmp + "/copy.db")
ok("statistics", [x["t"] for x in b.q("SELECT t FROM sys")] == [1] and len(b.q("SELECT * FROM pos")) == 1)

# --- certificates
k, c = targets.make_cert("sslproxyadmin@test")
ok("client certificate", "sslproxyadmin@test" in targets.cert_info(c)["subject"] and len(targets.cert_info(c)["fingerprint"]) == 64)
for n, x in (("k", k), ("c", c)):
    open(f"{tmp}/{n}.pem", "w").write(x)
subprocess.run(["openssl", "pkcs12", "-export", "-inkey", tmp + "/k.pem", "-in", tmp + "/c.pem", "-out", tmp + "/x.pfx", "-passout", "pass:geheim-ü"], check=True)
pfx = open(tmp + "/x.pfx", "rb").read()
ok("PFX", targets.own_cert(pfx, "geheim-ü")[1].strip() == c.strip() and refused(lambda: targets.own_cert(pfx, "x"), "cannot be read"))
ok("PEM", targets.own_cert((k + c).encode(), "")[0] == k and refused(lambda: targets.own_cert((k + targets.make_cert("x")[1]).encode(), ""), "does not belong"))

# --- schedule
at = {"weekday": -1, "time": "02:30"}
D = datetime
ok("every day", remote.due(at, D(2026, 5, 1, 2, 29)) == D(2026, 4, 30, 2, 30) and remote.due(at, D(2026, 5, 1, 2, 30)) == D(2026, 5, 1, 2, 30))
ok("every week", remote.due({**at, "weekday": 6}, D(2026, 12, 22, 12)) == D(2026, 12, 20, 2, 30))
ok("bad time", refused(lambda: remote.clean({**remote.DEFAULT, "time": "25:00"}, remote.DEFAULT)))
s = remote.clean({"enabled": True, "weekday": -1, "time": "04:15", "keep": 30, "keep_days": 0, "verify": "weekly", "log": True, "password": "long enough password"}, remote.DEFAULT)
ok("settings", remote.password(s) == "long enough password" and s["hint"] == "rd")
ok("the previous password is kept", remote.unseal(remote.clean({**s, "password": "another long password"}, s)["old_password"]) == "long enough password")
ok("an unchanged one is not doubled", remote.clean({**s, "password": "long enough password"}, s)["old_password"] == "")
sys.exit(bool(fails) and print(fails, "failed") is None)
