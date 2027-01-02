"""Export and import: what belongs to which item, what a package without secrets leaves out, and packages changed by tools/package.py."""
import base64, json, os, shutil, sqlite3, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
tmp = tempfile.mkdtemp()
os.environ.update(SPA_DATA=tmp, SPA_KEY=tmp + "/secret.key", SPA_DB=tmp + "/web.db", SPA_STATE=tmp + "/root", SPA_PACKAGE=tmp + "/none")
os.mkdir(tmp + "/root")
from sslproxyadmin import agent, balance, model, remote, store, targets, transfer  # noqa: E402

fails = 0


def ok(name, v):
    global fails
    fails += not v
    print("ok  " if v else "FAIL", name)


def refused(fn, text=""):
    try:
        fn()
    except (remote.RemoteError, agent.AgentError) as e:
        return text in str(e)
    return False


site = lambda n, to: f"server {{\n    listen 443 ssl;\n    server_name {n}.example.com;\n    modsecurity on;\n    modsecurity_rules_file /etc/nginx/waf/site-{n}.conf;\n    location / {{ proxy_pass http://{to}; }}\n}}\n"
geo = lambda nets, sites: model.geo_write({"db": "/x.mmdb", "trusted": [], "admin": [{"net": n, "note": ""} for n in nets], "mode": "allow", "countries": ["CZ"], "sites": sites})
C, W = model.CONF, model.WAF
SECRET = "5e" * 32
disk = {"/etc/nginx/nginx.conf": "events {}\nhttp {}\n", model.GEO: geo(["192.0.2.0/24"], {"shop.example.com": {"mode": "block", "countries": ["US"]}}), model.ADMIN: "server { }\n",
        C + "/05-pools.conf": "upstream farm { server 192.0.2.50:80; }\n", C + "/20-shop.conf": site("shop", "farm"), C + "/20-wiki.conf": site("wiki", "192.0.2.60"),
        W + "/site-shop.conf": "# s\n", W + "/before-shop.conf": "# b\n", W + "/site-wiki.conf": "# w\n", W + "/custom.conf": "# c\n",
        "/etc/nginx/cert/site.pem": "-----BEGIN CERTIFICATE-----\n", "/etc/nginx/cert/site.key": "-----BEGIN PRIVATE KEY-----\nx\n", agent.CONFIG: json.dumps({"secret": SECRET, "keep_days": 30, "ban": {"on": True}, "mikrotik": {"host": "192.0.2.1", "password": "router-pass"}}),
        "/etc/GeoIP.conf": "LicenseKey abc\n", "/etc/NetworkManager/system-connections/a": "[wifi]\npsk=wifi-pass\nid=a\n", "/var/log/nginx/access.log": "192.0.2.9 GET /\n"}
staged, applied = {}, []


def call(op, **a):
    if op == "files":
        f = {p: t for p, t in disk.items() if agent.EDITABLE.fullmatch(p)}
        return {"files": f, "sha": {p: agent.sha(t) for p, t in f.items()}}
    if op == "backup_files":
        return {"files": [{"path": p, "kind": agent.backup_kind(p), "size": len(t), "mode": 0o644, "owner": "root", "group": "root"} for p, t in sorted(disk.items()) if agent.backup_kind(p) != "log" or "logs" in a], "skipped": [], "links": [], "system": "x"}
    if op == "backup_read":
        return {"data": base64.b64encode(disk[a["path"]].encode()[a.get("pos", 0):]).decode()}
    if op == "restore_compare":
        return {"files": {p: "new" if p not in disk else "same" if agent.sha(disk[p]) == s else "changed" for p, s in a["files"].items()}}
    if op == "restore_put":
        if a["first"]:
            staged.clear()
        staged[a["path"]] = staged.get(a["path"], b"") + base64.b64decode(a["data"])
        return {}
    if op == "restore_apply":
        ch = [p for p in staged if disk.get(p, "").encode() != staged[p]] + [p for p in a["gone"] if p in disk]
        assert all(agent.sha(staged[f["path"]].decode()) == f["sha"] for f in a["files"])
        if not a.get("dry"):
            applied.append(a)
            for p in a["gone"]:
                disk.pop(p)
            disk.update({p: b.decode() for p, b in staged.items() if p != agent.CONFIG})
        return {"changed": sorted(ch)}
    raise AssertionError(op)


agent.call = call
store.init()
with store.connect() as db:
    db.execute("INSERT INTO users(id,name,password,role,totp) VALUES(1,'admin','scrypt$x','admin','TOTPSECRET')")
    db.execute("INSERT INTO sessions(token,user,at,seen) VALUES('tok',1,1,1)")
    db.execute("INSERT INTO audit(at,user,ip,action) VALUES(1,'admin','192.0.2.9','login')")
store.setting("clock.zone", "Europe/Prague")
store.put("rbackup", {"password": targets.seal("backup-password")})
store.put("rbackup_targets", {"l": [{"id": "a", "name": "nas", "password": targets.seal("nas-pass")}]})
PW = "package-password"


def make(**k):
    r = transfer.export(lambda *_: None, PW, k.get("logs", 0), k.get("safe", False))
    p = f"{tmp}/{time.time_ns()}.enc"
    shutil.copy(remote.STAGED[r["id"]]["file"], p)
    return p


def load(p):
    sid = ""
    with open(p, "rb") as f:
        sid = remote.upload({"pos": 0, "name": "a.enc", "data": base64.b64encode(f.read()).decode()})["id"]
    remote.inspect(lambda *_: None, upload=sid, pw=PW)
    return sid


def tool(*a):
    return subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "../tools/package.py"), *a], env={**os.environ, "PACKAGE_PASSWORD": PW}, capture_output=True, text=True, check=False)


full, safe = make(), make(safe=True)
ok("a short password is refused", refused(lambda: transfer.export(lambda *_: None, "short", None, False), "10 to 200"))
sid = load(full)
c = transfer.contents(sid)
by = {x["id"]: x for x in c["items"]}
ok("items", {"site:shop", "site:wiki", "ports", "countries", "waf", "nginx", "certs", "users", "settings", "ban", "mikrotik", "places"} <= set(by) and c["logs"] == 1)
ok("every file is in one item", sorted(p for l in transfer.items(*transfer.opened(sid)).values() for p in l) == sorted(p for p in disk if agent.backup_kind(p) in ("nginx", "certs")))
ok("nothing differs", all(x["same"] for k, x in by.items() if x["files"] or k.startswith("site:")))
ok("nothing to preview", transfer.preview(sid, ["site:shop"], False, "192.0.2.9")["changed"] == [])

# one site comes back with what it needs and with its countries, nothing else changes
other = dict(disk)
for p in (C + "/20-shop.conf", C + "/05-pools.conf", W + "/site-shop.conf", W + "/before-shop.conf"):
    disk.pop(p)
disk[model.GEO] = geo(["192.0.2.0/24", "198.51.100.0/24"], {})
disk[C + "/20-wiki.conf"] = site("wiki", "192.0.2.61")
p = transfer.preview(sid, ["site:shop"], True, "192.0.2.9")
ok("one site", {x["path"] for x in p["changed"]} == {C + "/20-shop.conf", C + "/05-pools.conf", W + "/site-shop.conf", W + "/before-shop.conf", model.GEO} and p["more"] == [C + "/05-pools.conf"] and not p["exact"])
ok("nothing was written by a preview", C + "/20-shop.conf" not in disk)
r = transfer.bring(lambda *_: None, sid, ["site:shop"], False, "admin", "192.0.2.9")
g = model.geo_read(disk)
ok("the site is back", disk[C + "/20-shop.conf"] == other[C + "/20-shop.conf"] and g["sites"]["shop.example.com"]["countries"] == ["US"] and len([n for n in g["admin"] if n["net"].startswith("198")]) == 1)
ok("the other site stays", "192.0.2.61" in disk[C + "/20-wiki.conf"] and applied[-1]["partial"] and os.path.exists(r["before"]))

# a site that is switched off here
disk[C + "/20-wiki.conf.off"] = disk.pop(C + "/20-wiki.conf")
sid = load(full)
ok("the switched off file goes away", transfer.choose(sid, ["site:wiki"], False)["gone"] == [C + "/20-wiki.conf.off"])
disk[C + "/20-wiki.conf"] = disk.pop(C + "/20-wiki.conf.off")
disk[model.GEO] = geo(["203.0.113.0/24"], {})
ok("nobody locks himself out", refused(lambda: transfer.preview(sid, ["countries"], False, "203.0.113.5"), "lose access"))
ok("whole configuration may remove", transfer.choose(sid, [x for x in by if x not in transfer.APP and x != "certs"], True)["exact"] and not transfer.choose(sid, ["nginx"], True)["exact"])
ok("nothing chosen", refused(lambda: transfer.choose(sid, ["nonsense"], False), "choose"))

# settings and places, with passwords sealed by another key
old = targets.read_key()
os.unlink(targets.KEY_FILE)
store.setting("clock.zone", "UTC")
store.put("rbackup_targets", {"l": []})
store.put("rbackup", {})
transfer.bring(lambda *_: None, sid, ["settings", "places", "users", "mikrotik"], False, "admin", "")
t = store.get("rbackup_targets", {"l": []})["l"]
ok("another key", targets.read_key() != old and targets.unseal(t[0]["password"]) == "nas-pass" and targets.unseal(store.get("rbackup", {})["password"]) == "backup-password")
with store.connect() as db:
    ok("accounts and the session", store.one(db, "SELECT password FROM users")["password"] == "scrypt$x" and store.one(db, "SELECT token FROM sessions")["token"] == "tok")
ok("settings", store.setting("clock.zone") == "Europe/Prague" and set(json.loads(staged[agent.CONFIG])) == {"mikrotik", "keep_days"})

# without secrets
d = tmp + "/safe"
ok("the tool opens it", "without passwords" in tool("open", safe, d).stdout)
every = b"".join(open(os.path.join(a, n), "rb").read() for a, _, l in os.walk(d) for n in l if not n.endswith(".gz"))
import gzip  # noqa: E402
every += gzip.open(d + "/database.jsonl.gz").read()
ok("no secrets in it", not any(x in every for x in (b"PRIVATE KEY", SECRET.encode(), b"router-pass", b"wifi-pass", b"scrypt$x", b"TOTPSECRET", b"spa1.", b"LicenseKey abc", old.strip())))
ok("what is useful stays", b"192.0.2.9 GET" in every and b"shop.example.com" in every and os.path.exists(d + "/files/etc/nginx/cert/site.pem"))
ok("a wrong password", subprocess.run([sys.executable, "tools/package.py", "open", safe, tmp + "/w"], env={**os.environ, "PACKAGE_PASSWORD": "wrong-password"}, capture_output=True, cwd=os.path.join(os.path.dirname(__file__), ".."), check=False).returncode == 1)

# changed by somebody and brought back
disk.clear()
disk.update(other)
with open(d + "/files" + C + "/20-shop.conf", "a") as f:
    f.write("# better\n")
with open(d + "/files" + C + "/20-new.conf", "w") as f:
    f.write(site("new", "192.0.2.70"))
with open(d + "/files" + W + "/site-new.conf", "w") as f:
    f.write("# n\n")
with open(tmp + "/notes", "w") as f:
    f.write("The shop is better now.\n")
out = tool("pack", d, tmp + "/edited.tar.gz.enc", "--notes", tmp + "/notes")
ok("the tool packs it", "changed  " + C + "/20-shop.conf" in out.stdout and "new      " + C + "/20-new.conf" in out.stdout)
sid = load(tmp + "/edited.tar.gz.enc")
c = transfer.contents(sid)
by = {x["id"]: x for x in c["items"]}
ok("edited items", {k for k, x in by.items() if x["edited"]} == {"site:shop", "site:new"} and by["site:new"]["new"] and not by["site:shop"]["moved"] and "better now" in c["notes"] and c["safe"])
ok("no accounts from a package without passwords", "users" not in by and refused(lambda: transfer.bring(lambda *_: None, sid, ["users"], False, "admin", ""), "administrator"))
disk[C + "/20-shop.conf"] += "# changed meanwhile\n"
ok("a change in the meantime is announced", {x["id"]: x for x in transfer.contents(sid)["items"]}["site:shop"]["moved"])
transfer.bring(lambda *_: None, sid, ["site:shop", "site:new"], False, "admin", "192.0.2.9")
ok("edited sites are used", disk[C + "/20-shop.conf"].endswith("# better\n") and C + "/20-new.conf" in disk and "PRIVATE" in disk["/etc/nginx/cert/site.key"])
for bad in ("/etc/passwd", "/etc/nginx/modules/x.so", "/var/log/nginx/access.log"):
    ok(f"never imported: {bad}", agent.backup_kind(bad) not in agent.RESTORED)
for p, want in (("/var/log/nginx/modsec/audit.log", "log"), ("/var/log/nginx/shop.example.com.log-20260101.gz", "log"), ("/var/log/messages-20260101", "log"), ("/var/log/nginx/../../../etc/shadow", ""), ("/var/log/lastlog", "")):
    ok(f"log: {p}", agent.backup_kind(p) == want)
for p, want in (("/etc/pam.d/sshd", "system"), ("/etc/shadow", ""), ("/etc/gshadow-", ""), ("/etc/ssh/ssh_host_rsa_key", ""), ("/etc/ssh/ssh_host_rsa_key.pub", "system"), ("/etc/x/../shadow", ""), ("/etc/pki/tls/private/a.key", ""), ("/root/x", "")):
    ok(f"only in an export: {p}", agent.etc_kind(p) == want)
# files made from groups always match the groups that are here after an import
app = "server {\n    listen 443 ssl;\n    server_name app.example.com;\n    location / {\n        proxy_pass http://farm;\n    }\n}\n"
def full(**k):
    f = {C + "/20-app.conf": app}
    f.update(balance.pool_save(f, None, {"name": "farm", "servers": [{"addr": "192.0.2.1:80"}, {"addr": "192.0.2.2:80"}], **k}))
    f.update(balance.follow_sites(f))
    return f
rich, plain = full(keep={"type": "addr", "v4": 24, "v6": 64}, fail={"on": ["http_503"]}), full()
snip = balance.FAILS + "farm.conf"
ok("groups have their files", balance.KEYS in rich and snip in rich and balance.KEYS not in plain and {transfer.group_of(p, {}, rich) for p in (balance.KEYS, snip, balance.POOLS)} == {"ports"})
def after(here, take, src):
    gone, ch = [], {}
    drop = transfer.fit(here, src, take, gone, ch)
    f = {**{p: t for p, t in here.items() if p not in gone}, **{p: src[p] for p in take - drop}, **ch}
    return f, balance.follow_sites(f)
ok("only the group", after(plain, {balance.POOLS}, rich) == (rich, {}))
ok("the group without its settings", after(rich, {balance.POOLS}, plain) == (plain, {}))
f, left = after(plain, {C + "/20-app.conf", snip}, rich)
ok("only the site", left == {} and snip not in f and "snippets/lb-" not in f[C + "/20-app.conf"])

# --- log files in ordinary backups
def made(logs, free=None, gone=False):
    d, old, ask = tempfile.mkdtemp(dir=tmp), remote.shutil.disk_usage, agent.call
    def lost(op, **k):
        if op == "backup_read" and k["path"].startswith("/var/log"):
            raise agent.AgentError("the file is not here any more")
        return ask(op, **k)
    if free is not None:
        remote.shutil.disk_usage = lambda _: type("U", (), {"free": free})
    if gone:
        agent.call = lost
    try:
        m = remote.build(d, {**remote.DEFAULT, **store.get("rbackup", {})}, logs=remote.days({"logs": logs}))["manifest"]
    finally:
        remote.shutil.disk_usage, agent.call = old, ask
    return [f["path"] for f in m["files"] if f["path"].startswith("/var/log")], m["skipped"], any(f["path"] == "/etc/nginx/nginx.conf" for f in m["files"])


L = ["/var/log/nginx/access.log"]
ok("a backup has logs", made(0) == (L, [], True) and remote.DEFAULT["logs"] == 0)
ok("a backup without logs", made(-1) == ([], [], True))
ok("no space for logs", made(0, 600 << 20) == ([], ["/var/log"], True))
ok("a log rotated away does not stop a backup", made(0, gone=True)[::2] == ([], True))
ok("days of logs", refused(lambda: remote.clean({**remote.DEFAULT, "logs": 9999}, remote.DEFAULT), "whole numbers"))
shutil.rmtree(tmp)
print("problems:", fails)
sys.exit(bool(fails))
