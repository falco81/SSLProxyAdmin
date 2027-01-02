"""Whole backups: accounts and settings, keys, the configuration of nginx with certificates and the settings of the server in one locked file, sent to the
chosen places on a schedule, tried by reading them back, and put back from the web or from the command line."""
from __future__ import annotations

import base64
import copy
import gzip
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import sqlite3
import subprocess
import tarfile
import threading
import time
from datetime import datetime, timedelta

from . import __version__, agent, balance, model, store, targets
from .release import ReleaseError, folder, number, package_name
from .store import connect, get, one, put, rows
from .targets import TargetError, seal, unseal

STATE = targets.STATE
WORK, BEFORE = targets.WORK, STATE + "/before-restore"
DEFAULT = {"enabled": True, "weekday": -1, "time": "04:15", "keep": 30, "keep_days": 0, "verify": "weekly", "log": True, "logs": 0, "password": "", "old_password": "", "hint": ""}
STATUS = {"last": "", "error": "", "tried": 0, "fails": 0, "due": "", "begun": 0}
HOST = re.sub(r"[^A-Za-z0-9]+", "-", socket.gethostname().split(".")[0]).strip("-")[:40] or "server"
NAME = re.compile(r"sslproxyadmin-([A-Za-z0-9-]+)-(\d{8}-\d{6})\.tar\.gz\.enc")
CIPHER = ["-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha256"]
MAX_TARGETS, MAX_FILE = 20, 8 * 2 ** 30
LOCK, JOB_LOCK = threading.RLock(), threading.Lock()
JOB: dict = {"running": False}
STAGED: dict[str, dict] = {}
PARTS = ("app", "nginx", "certs")
PACKAGE = os.environ.get("SPA_PACKAGE", "/opt/sslproxyadmin/package")    # left there by install.sh
EXTRA = re.compile(r"system\.txt|CHANGES\.md|package/sslproxyadmin-\d+\.\d+\.\d+\.tar\.gz")


class RemoteError(ValueError):
    pass


def due(s: dict, now: datetime) -> datetime:
    """The last moment at which a backup should have run."""
    h, m = map(int, s["time"].split(":"))
    t = now.replace(hour=h, minute=m, second=0, microsecond=0)
    while t > now or s["weekday"] >= 0 and t.weekday() != s["weekday"]:
        t -= timedelta(days=1)
    return t


# -------------------------------------------------------------------- settings

def load_targets() -> list[dict]:
    return get("rbackup_targets", {"l": []})["l"]


def save_targets(l: list[dict]) -> None:
    put("rbackup_targets", {"l": l})


def find(tid: str) -> dict:
    t = next((x for x in load_targets() if x["id"] == tid), None)
    if not t:
        raise RemoteError("this target does not exist any more")
    return t


def change(tid: str, **kw) -> None:
    """Changes one target without losing what somebody saved in the meantime."""
    with LOCK:
        l = load_targets()
        for t in l:
            if t["id"] == tid:
                t.update(kw)
        save_targets([{k: v for k, v in t.items() if v is not None} for t in l])


def set_target(d: dict) -> dict:
    with LOCK:
        l = load_targets()
        old = next((x for x in l if x["id"] == d.get("id")), None)
        if d.get("id") and not old:
            raise RemoteError("this target does not exist any more")
        if not old and len(l) >= MAX_TARGETS:
            raise RemoteError("there can be at most 20 targets")
        t = targets.clean(d, old)
        t["name"] = next(n for i in range(1, 99) if (n := t["name"] + (f" {i}" if i > 1 else "")) not in [x["name"] for x in l if x is not old])
        save_targets([t if x is old else x for x in l] if old else [*l, t])
    return t


def clean(d: dict, old: dict) -> dict:
    try:
        o = {"enabled": bool(d["enabled"]), "weekday": int(d["weekday"]), "time": str(d["time"]), "keep": int(d["keep"]), "keep_days": int(d["keep_days"]), "verify": str(d["verify"]), "log": bool(d["log"]), "logs": int(d.get("logs", old.get("logs", 0)))}
    except (KeyError, TypeError, ValueError):
        raise RemoteError("enter whole numbers") from None
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", o["time"]) or not -1 <= o["weekday"] <= 6:
        raise RemoteError("enter a valid time")
    if not -1 <= o["logs"] <= 3650:
        raise RemoteError("enter whole numbers")
    if not 1 <= o["keep"] <= 1000 or not 0 <= o["keep_days"] <= 3650 or o["verify"] not in ("off", "after", "weekly"):
        raise RemoteError("keep 1 to 1000 backups for at most 3650 days")
    pw = str(d.get("password") or "")
    if pw:
        if not 10 <= len(pw) <= 200 or re.search(r"[\x00-\x1f\x7f]", pw):
            raise RemoteError("the password of backups needs 10 to 200 characters on one line")
        try:
            same = old["password"] and unseal(old["password"]) == pw
        except TargetError:                                      # sealed with another key, the new one simply replaces it
            same = False
        o |= {k: old[k] for k in ("password", "old_password", "hint")} if same else {"password": seal(pw), "old_password": old["password"], "hint": pw[-2:]}
    else:
        o |= {k: old[k] for k in ("password", "old_password", "hint")}
    return o


def password(s: dict) -> str:
    if not s["password"]:
        raise RemoteError("set the password of backups first, nothing leaves this server unlocked")
    try:
        return unseal(s["password"])
    except TargetError as e:
        raise RemoteError(str(e)) from None


# ------------------------------------------------------------------- the lock

def openssl(args: list[str], pw: str) -> str:
    """Runs `openssl enc`; empty when it went well."""
    code, _, err = targets.openssl(["enc", *args, *CIPHER, "-pass", "@PW"], pw, timeout=3 * 3600)
    return "" if code == 0 else err[:300] or "openssl failed"


def lock(src: str, dst: str, pw: str) -> None:
    if e := openssl(["-e", "-salt", "-in", src, "-out", dst], pw):
        raise RemoteError(f"the backup could not be locked: {e}")
    with open(dst, "rb") as f:
        if f.read(8) != b"Salted__":
            raise RemoteError("the backup could not be locked: wrong header")


def is_locked(p: str) -> bool:
    with open(p, "rb") as f:
        return f.read(8) == b"Salted__"


def unlock(src: str, dst: str, passwords: list[str]) -> str:
    for pw in dict.fromkeys(p for p in passwords if p):
        if not openssl(["-d", "-in", src, "-out", dst], pw):
            with open(dst, "rb") as f:
                if f.read(2) == b"\x1f\x8b":
                    return pw
    raise RemoteError("the password does not open this backup, or the file is damaged")


sha_file = agent.sha_file


# --------------------------------------------------------------------- building

def tables(db) -> dict[str, list[str]]:
    return {r["name"]: [c["name"] for c in rows(db, f"PRAGMA table_info(`{r['name']}`)")] for r in rows(db, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'sessions' ORDER BY name")}


def dump(path: str, safe: bool = False) -> dict[str, int]:
    """All tables as lines of JSON, read in one transaction. With `safe` without passwords and places of backups."""
    counts: dict = {}
    with connect() as db, gzip.open(path, "wt", encoding="utf-8", compresslevel=6) as f:
        db.execute("BEGIN")
        for name, cols in tables(db).items():
            f.write(json.dumps({"table": name, "columns": cols}) + "\n")
            n = 0
            for row in db.execute(f"SELECT {', '.join(f'`{x}`' for x in cols)} FROM `{name}`"):
                if safe and name == "settings" and str(row[cols.index("k")]).startswith("rbackup"):
                    continue
                if safe and name == "users":
                    row = ["" if c in ("password", "totp") else v for c, v in zip(cols, row)]
                f.write(json.dumps([{"b": base64.b64encode(v).decode()} if isinstance(v, bytes) else v for v in row], ensure_ascii=False, separators=(",", ":")) + "\n")
                n += 1
            counts[name] = n
    return counts


def space(need: int) -> None:
    if shutil.disk_usage(STATE).free < need + 100 * 2 ** 20:
        raise RemoteError("there is not enough free space on this server")


def workdir() -> str:
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    d = f"{WORK}/{secrets.token_hex(8)}"
    os.mkdir(d, 0o700)
    return d


def pack_application(p: str) -> bool:
    """The installation package of the running version, so that a new server does not depend on a download."""
    try:
        with open(PACKAGE + "/sslproxyadmin/__init__.py") as f:
            if f'"{__version__}"' not in f.read():
                return False
        with tarfile.open(p, "w:gz") as t:
            t.add(PACKAGE, folder(__version__))
        return True
    except OSError:
        return False


def counts_now() -> dict:
    f = agent.call("files")["files"]
    with connect() as db:
        users = one(db, "SELECT COUNT(*) n FROM users")["n"]
    return {"sites": sum(not x["admin"] for x in model.sites(f)), "ports": len(balance.ports(f)), "groups": len(balance.pools(f)), "users": users}


PRIVATE = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY")
HIDE = re.compile(r"(?im)^(\s*[\w.-]*(?:password|passwd|psk|secret|token|licensekey|private-key)[\w.-]*\s*[=:]\s*).+$")


def without_secrets(path: str, kind: str, data: bytes) -> bytes | None:
    """The content for a package that somebody else will see; None when the file has to stay here."""
    if kind == "certs" and not path.endswith((".pem", ".crt", ".cer", ".crl")) or PRIVATE.search(data) or re.search(r"htpasswd|\.(key|p12|pfx)$|^/etc/(acme-agent/|GeoIP\.conf)", path):
        return None
    if path == agent.CONFIG:
        c = json.loads(data)
        c.pop("secret", None)
        if isinstance(c.get("mikrotik"), dict):
            c["mikrotik"].pop("password", None)
        if isinstance(c.get("login"), dict):
            c["login"] = {k: [{a: b for a, b in x.items() if a not in ("password", "secret")} for x in v] if k in ("dirs", "otps") else v for k, v in c["login"].items() if k != "key"}
        return json.dumps(c, indent=1).encode()
    if kind == "system":
        return HIDE.sub(r"\1(left out)", data.decode("utf-8", "replace")).encode()
    return data


def days(s: dict) -> int | None:
    """Days of log files in an ordinary backup, as build() takes them."""
    return None if s.get("logs", 0) < 0 else s.get("logs", 0)


def build(d: str, s: dict, step=lambda *_: None, logs: int | None = None, safe: bool = False, name: str = "") -> dict:
    """Creates the locked file with its two companions in the folder `d`. `logs`: days of logs, 0 for all, None without them."""
    pw = password(s)
    step("collect")
    found, counts = agent.call("backup_files", log=s["log"], system=True, **({} if logs is None else {"logs": logs, "all": not safe and name == "export-"})), counts_now()
    if name != "export-" and logs is not None and shutil.disk_usage(STATE).free < 2 * os.path.getsize(store.DB) + 3 * sum(f["size"] for f in found["files"]) + 2 ** 30:
        # a backup without logs is better than none
        found["files"] = [f for f in found["files"] if f["kind"] != "log"]
        found["skipped"].append("/var/log")
    space(2 * os.path.getsize(store.DB) + 3 * sum(f["size"] for f in found["files"]))
    now = datetime.now()
    base = f"sslproxyadmin-{name}{HOST}-{now:%Y%m%d-%H%M%S}"
    in_tar, plain, out = base + "/", d + "/plain.tar.gz", f"{d}/{base}.tar.gz.enc"
    step("database")
    count = dump(d + "/database.jsonl.gz", safe)
    step("files")
    files = []
    with tarfile.open(plain, "w:gz", compresslevel=6) as t:
        def add(path, name):
            t.add(path, in_tar + name, recursive=False, filter=lambda i: (setattr(i, "mode", 0o600), setattr(i, "uname", "root"), setattr(i, "gname", "root"), setattr(i, "uid", 0), setattr(i, "gid", 0), i)[-1])
        for f in found["files"]:
            if safe and f["path"].startswith(agent.HIST + "/"):  # old versions can hold what was removed here
                continue
            pos = 0
            with open(d + "/file", "wb") as o:
                try:
                    while chunk := base64.b64decode(agent.call("backup_read", path=f["path"], pos=pos)["data"]):
                        o.write(chunk)
                        pos += len(chunk)
                except agent.AgentError:                         # a log that was rotated away in the meantime
                    if f["kind"] != "log":
                        raise
                    continue
            if safe and f["kind"] != "log" and f["path"] not in (agent.STATS, agent.SENT):
                with open(d + "/file", "rb") as o:
                    data = without_secrets(f["path"], f["kind"], o.read())
                if data is None:
                    found["skipped"].append(f["path"])
                    continue
                pos = len(data)
                with open(d + "/file", "wb") as o:
                    o.write(data)
            files.append({**f, "size": pos, "sha": sha_file(d + "/file")})
            add(d + "/file", "files" + f["path"])
        extra = {}
        with open(d + "/file", "w") as o:
            o.write(found["system"])
        extra["system.txt"] = sha_file(d + "/file")
        add(d + "/file", "system.txt")
        if not safe and pack_application(d + "/file"):
            name = "package/" + package_name(__version__)
            extra[name] = sha_file(d + "/file")
            add(d + "/file", name)
        targets.read_key()                                       # creates the key when nothing has needed it yet
        add(d + "/database.jsonl.gz", "database.jsonl.gz")
        key = targets.KEY_FILE
        if safe:
            key = d + "/no.key"
            targets.write_secret(key, secrets.token_hex(32) + "\n")
        add(key, "secret.key")
        m = {"format": 1, "app": "sslproxyadmin", "version": __version__, "host": socket.gethostname(), "created": now.astimezone().isoformat(timespec="seconds"), "counts": counts,
             "database": {"sha": sha_file(d + "/database.jsonl.gz"), "rows": count}, "key_sha": sha_file(key), "files": files, "skipped": found["skipped"], "links": found["links"], "extra": extra, "site": site_name(), **({"safe": True} if safe else {})}
        guide = restore_md(m, base + ".tar.gz.enc")
        for name, text in (("manifest.json", json.dumps(m, indent=1, ensure_ascii=False)), ("RESTORE.md", guide)):
            with open(d + "/file", "w") as o:
                o.write(text)
            add(d + "/file", name)
    for x in ("/file", "/database.jsonl.gz", *(["/no.key"] if safe else [])):
        os.unlink(d + x)
    step("lock")
    lock(plain, out, pw)
    os.chmod(out, 0o600)
    os.unlink(plain)
    digest = sha_file(out)
    with open(out + ".sha256", "w") as f:
        f.write(f"{digest}  {os.path.basename(out)}\n")
    with open(f"{d}/{base}-RESTORE.md", "w") as f:
        f.write(guide)
    return {"name": os.path.basename(out), "size": os.path.getsize(out), "sha": digest, "manifest": m, "files": [f"{base}-RESTORE.md", os.path.basename(out) + ".sha256", os.path.basename(out)]}


def site_name() -> str:
    """The name of the administration, asked from its nginx site by the helper."""
    try:
        text = base64.b64decode(agent.call("backup_read", path=model.ADMIN)["data"]).decode("utf-8", "replace")
    except agent.AgentError:
        return ""
    m = re.search(r'\$host != "([A-Za-z0-9.-]+)"', text)
    return m[1] if m else ""


def restore_md(m: dict, name: str) -> str:
    c, plain = m["counts"], name[:-4] if name.endswith(".enc") else name
    base, v = plain[:-len(".tar.gz")], m["version"]
    have = {f["path"] for f in m.get("files", [])}
    host = f"HOST={m['site']} " if m.get("site") else ""
    fw = [n for n in ("iptables", "ip6tables") if f"/etc/sysconfig/{n}" in have]
    firewall = ("The installation has made a new one: sites for everybody, SSH for your networks. The rules of the old server are in the backup. Look into them first, they can name addresses and interfaces of the old server:\n\n```\n"
                + "".join(f"cp files/etc/sysconfig/{n} /etc/sysconfig/\n" for n in fw) + "".join(f"{n}-restore --test < /etc/sysconfig/{n}\n" for n in fw) + f"systemctl restart {' '.join(fw)}\n```" if fw else
                "Rules of the old server are in `files/etc/firewalld` or `files/etc/nftables`.")
    missing = "".join(f"\n- `{p}`" for p in m.get("skipped", []))
    links = "".join(f"ln -sfn {shlex.quote(to)} {shlex.quote(p)}\n" for p, to in m.get("links", []))
    links = f"The old server had these links in the configuration of nginx, create them again:\n\n```\n{links}```\n\n" if links else ""
    logs = any(f.get("kind") == "log" or f["path"].startswith("/var/log/") for f in m.get("files", []))
    package = any(k.startswith("package/") for k in m.get("extra", {"package/": ""}))
    return f"""# How to put this backup back

- **Backup:** `{name}`
- **Server:** `{m['host']}`, SSLProxyAdmin {v}, created {m['created']}
- **Holds:** {c['sites']} sites, {c['ports']} published ports, {c['groups']} groups of servers, {c['users']} users

You need the **password of the backups**. It is not in this file and nobody can open the backup without it.

**In it:** the whole configuration of nginx with the WAF, countries and blocked addresses, certificates with their keys, the database of SSLProxyAdmin (users, settings, places of backups), the history of changes, the key that opens stored passwords, the installation package, and the settings of the server (firewall, network, name resolution, cron, SSH service, kernel, system services) with the list of its packages.{" Logs are in `files/var/log` and only for reading, also the rotated ones." if logs else ""}

**Not in it:** programs of the system, nginx and ModSecurity, which are installed again, {"" if logs else "log files, "}the database of countries, which is downloaded again, private keys of the SSH service, and accounts of the system with their passwords.
{f"{chr(10)}**These files could not be stored, copy them yourself:**{chr(10)}{missing}{chr(10)}" if missing else ""}
## 1. The server still works

In the web open **Settings, Backups** and choose **Restore from a file**, or **Backups there** at the place where the backups are. The current state is saved first.

## 2. A new server

All commands run as root on AlmaLinux 9 or another Enterprise Linux 9.

Copy the backup to an empty folder and open it. `openssl` asks for the password:

```
sha256sum -c {name}.sha256
openssl enc -d {' '.join(CIPHER)} -in {name} | tar xz
cd {base}
```

Give the server its name and network. Addresses, routes, disks, services and packages of the old server are listed in `system.txt`, its settings are in `files/etc`:

```
hostnamectl set-hostname {m['host']}
less system.txt
ls files/etc/NetworkManager/system-connections files/etc/sysconfig
```

Install nginx, the WAF and SSLProxyAdmin. {"The package is in the backup, only system packages and sources of nginx and the WAF are downloaded" if package else f"Download `{package_name(v)}` into the folder `package` first"}. Keep the name of the administration, a temporary certificate is enough:

```
dnf -y install tar
tar xzf package/{package_name(v)} -C /root
{host}bash /root/{folder(v)}/install.sh
```

{links}Put the data back. The command asks for the password, shows what the backup holds and asks once more:

```
sslproxyadmin restore ../{name}
```

**Firewall.** {firewall}

Check the result:

```
nginx -t
systemctl status nginx sslproxyadmin-web sslproxyadmin-agent
sslproxyadmin status
```

Sign in with the names and passwords from the time of the backup. A forgotten one is replaced with `sslproxyadmin passwd NAME`. The administration opens only from the networks that the old server had set.

## 3. Settings of the server

They belong to one machine, so a restore never writes them. Compare them and take what you need, for example your own cron jobs, `chrony.conf`, `resolv.conf`, `GeoIP.conf` with the key of MaxMind, or keys for SSH in `files/root/.ssh`:

```
diff -r files/etc /etc 2>/dev/null | less
```

## Only one part

`sslproxyadmin restore FILE --only app` puts back users, settings, history and statistics, `--only nginx` nginx with the WAF and countries, `--only certs` the certificates. It can be repeated.

## nginx alone, without SSLProxyAdmin

Copy `files/etc/nginx` to `/etc/nginx`, except `conf.d/15-admin.conf`, run `restorecon -R /etc/nginx` and `nginx -t`, and start `nginx`. It needs the modules ModSecurity and GeoIP2 built for the installed nginx, and the database of countries in `/usr/share/GeoIP`; `stack/stack.sh` in the package makes both.
Owners and modes of all files are in `manifest.json`. The database is in `database.jsonl.gz`, one JSON line per row.

## What a restore does

What is on the server is saved first, locked with the same password, into `{BEFORE}`, the last three are kept. nginx tries the restored configuration on a copy. Then the files are replaced and loaded. When nginx refuses them, the previous files come back.
"""


def guide() -> dict:
    now, f = datetime.now(), agent.call("backup_files")
    return {"text": restore_md({"host": socket.gethostname(), "version": __version__, "created": now.astimezone().isoformat(timespec="seconds"), "counts": counts_now(), "site": site_name(), **{k: f[k] for k in ("files", "skipped", "links")}},
                               f"sslproxyadmin-{HOST}-{now:%Y%m%d-%H%M%S}.tar.gz.enc")}


# ---------------------------------------------------------------------- sending

def moment(name: str) -> datetime | None:
    m = NAME.fullmatch(name)
    try:
        return datetime.strptime(m[2], "%Y%m%d-%H%M%S") if m else None
    except ValueError:
        return None


def backups_in(files: list[dict], host: str | None = None) -> list[dict]:
    """Backups among the files of a folder, the newest first."""
    out = [{**f, "at": at, "host": NAME.fullmatch(f["name"])[1]} for f in files if (at := moment(f["name"]))]
    return sorted([x for x in out if host in (None, x["host"])], key=lambda x: x["at"], reverse=True)


def surplus(files: list[dict], s: dict, sent: str, now: datetime | None = None) -> list[str]:
    """Which files the retention deletes: only backups of this server, never the newest one or the one just sent."""
    now, own = now or datetime.now(), backups_in(files, HOST)
    gone = [x["name"] for i, x in enumerate(own) if i and x["name"] != sent and (i >= s["keep"] or s["keep_days"] and (now - x["at"]).days >= s["keep_days"])]
    have = {f["name"] for f in files}
    return [f for n in gone for f in (n, n + ".sha256", n.removesuffix(".tar.gz.enc") + "-RESTORE.md") if f in have]


def send(t: dict, d: str, b: dict, s: dict) -> dict:
    began, tr, r = time.time(), None, {"id": t["id"], "name": t["name"], "ok": False}
    try:
        tr = targets.transport(t)
        tr.open()
        for f in b["files"]:
            tr.put(f"{d}/{f}", f)
        there = tr.list()
        if next((x["size"] for x in there if x["name"] == b["name"]), -1) != b["size"]:
            raise TargetError("the file on the server has a different size than the sent one")
        r["ok"] = True
        try:
            gone = surplus(there, s, b["name"])
            for n in gone:
                tr.delete(n)
            r["deleted"] = sum(n.endswith(".enc") for n in gone)
        except Exception as e:                                   # noqa: BLE001  the backup itself is there
            r["warning"] = targets.reason(e)
    except Exception as e:                                       # noqa: BLE001
        r["error"] = targets.reason(e)
    finally:
        if tr:
            try:
                tr.close()
            except Exception:                                    # noqa: BLE001
                pass
    r["secs"] = round(time.time() - began, 1)
    change(t["id"], last={"at": int(time.time()), "ok": r["ok"], "error": r.get("error", ""), "size": b["size"]})
    return r


def note(key: str, item: dict, most: int) -> None:
    with LOCK:
        put(key, {"l": [item, *get(key, {"l": []})["l"]][:most]})


def audit(user: str, ip: str, action: str, detail: str = "") -> None:
    with connect() as db:
        store.audit(db, user, ip, action, detail)


def run(step, by: str = "", ip: str = "") -> dict:
    """One backup to every enabled target."""
    s, l = get("rbackup", DEFAULT), [t for t in load_targets() if t["enabled"]]
    if not l:
        raise RemoteError("add a target and turn it on first")
    began, d = time.time(), workdir()
    r = {"at": int(began), "by": by, "ok": False, "targets": []}
    try:
        b = build(d, s, step, logs=days(s))
        r |= {"name": b["name"], "size": b["size"], "skipped": b["manifest"]["skipped"]}
        for i, t in enumerate(l):
            step("send", t["name"], i + 1, len(l))
            r["targets"].append(send(t, d, b, s))
        r["ok"] = all(x["ok"] for x in r["targets"])
        r["error"] = "; ".join(f"{x['name']}: {x['error']}" for x in r["targets"] if not x["ok"])
    except Exception as e:                                       # noqa: BLE001
        r["error"] = str(e) if isinstance(e, RemoteError) else targets.reason(e)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    r["secs"] = round(time.time() - began, 1)
    note("rbackup_runs", r, 60)
    audit(by, ip, "remote.backup" if r["ok"] else "remote.backup.failed", r.get("name", "") + (" " + r["error"] if r["error"] else ""))
    return r


# ------------------------------------------------------- opening, trying, restoring

def unpack(src: str, dst: str) -> dict:
    """Unpacks into an empty folder. Nothing but the expected regular files is accepted, and every one must match the manifest."""
    os.mkdir(dst, 0o700)
    total, names = 0, set()
    try:
        with tarfile.open(src, "r:gz") as t:
            top = None
            for m in t:
                parts = m.name.split("/")
                top = top or parts[0]
                if not m.isreg() or m.name.startswith("/") or parts[0] != top or any(p in ("", ".", "..") for p in parts) or "\\" in m.name or "\0" in m.name or m.name in names:
                    raise RemoteError("the backup contains something that does not belong there, it was not used")
                rel = "/".join(parts[1:])
                if rel not in ("manifest.json", "RESTORE.md", "secret.key", "database.jsonl.gz") and not rel.startswith("files/") and not EXTRA.fullmatch(rel):
                    raise RemoteError("the backup contains something that does not belong there, it was not used")
                total += m.size
                if total > MAX_FILE:
                    raise RemoteError("the backup is too large")
                space(m.size)
                names.add(m.name)
                p = f"{dst}/{rel}"
                os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
                with t.extractfile(m) as a, open(p, "xb") as b:
                    shutil.copyfileobj(a, b, 1 << 20)
        with open(dst + "/manifest.json") as f:
            man = json.load(f)
        if man["app"] != "sslproxyadmin" or man["format"] != 1:
            raise RemoteError("this is not a backup of SSLProxyAdmin")
        for p, want in [("database.jsonl.gz", man["database"]["sha"]), ("secret.key", man["key_sha"]), *man.get("extra", {}).items(), *[("files" + f["path"], f["sha"]) for f in man["files"]]]:
            if sha_file(f"{dst}/{p}") != want:
                raise RemoteError("the backup is damaged, a file does not match its checksum")
        if len(names) != len(man["files"]) + len(man.get("extra", {})) + 4:
            raise RemoteError("the backup contains something that does not belong there, it was not used")
        number(man["version"])
        return man
    except (tarfile.TarError, EOFError, OSError, KeyError, TypeError, ValueError, AttributeError, ReleaseError) as e:
        if isinstance(e, RemoteError):
            raise
        raise RemoteError("the backup is damaged") from None


def read_db(path: str):
    """Yields (table, columns, row) for every row and (table, columns, None) at the start of each table."""
    with gzip.open(path, "rt", encoding="utf-8") as f:
        table = cols = None
        for line in f:
            o = json.loads(line)
            if isinstance(o, dict):
                table, cols = str(o["table"]), [str(c) for c in o["columns"]]
                if not all(re.fullmatch(r"\w{1,64}", x) for x in (table, *cols)):
                    raise RemoteError("the backup is damaged")
                yield table, cols, None
            else:
                yield table, cols, [base64.b64decode(v["b"]) if isinstance(v, dict) else v for v in o]


def check_db(d: str, man: dict, count: bool = True) -> dict:
    """Reads the whole database of the backup: does it have an administrator, does the key open the stored passwords."""
    have, admin, opens, sealed_n = {}, 0, True, 0
    with open(d + "/secret.key", "rb") as f:
        key = f.read()
    for table, cols, row in read_db(d + "/database.jsonl.gz"):
        if row is None:
            have[table] = 0
            continue
        have[table] += 1
        r = dict(zip(cols, row))
        if len(row) != len(cols):
            raise RemoteError("the backup is damaged")
        if table == "users" and r["role"] == "admin" and r["active"] and r.get("password", "-"):
            admin += 1
        for x in re.findall(r"spa1\.[A-Za-z0-9_=-]+", r["v"]) if table == "settings" and r["k"].startswith("rbackup") else []:
            sealed_n += 1
            try:
                unseal(x, key)
            except TargetError:
                opens = False
    same = have == man["database"]["rows"]
    if count and not same:
        raise RemoteError("the database in the backup is not complete")
    return {"admin": admin, "opens": opens, "sealed": sealed_n, "same": same, "tables": len(have), "rows": sum(have.values())}


def stage(x: str, files: list) -> None:
    """Hands files of an unpacked backup to the helper."""
    first = True
    for f in files:
        with open(f"{x}/files{f['path']}", "rb") as o:
            sent = False
            while (chunk := o.read(4 << 20)) or not sent:
                agent.call("restore_put", path=f["path"], data=base64.b64encode(chunk).decode(), first=first)
                first = False
                sent = True


def pick(man: dict, parts) -> list:
    return [{k: f[k] for k in ("path", "sha", "mode", "kind")} for f in man["files"] if f["kind"] in parts]


def check_nginx(x: str, man: dict) -> int:
    """nginx reads the whole configuration of the backup with its certificates, on a copy."""
    files = pick(man, ("nginx", "certs"))
    if not any(f["path"] == balance.MAIN for f in files):
        raise RemoteError("the configuration of nginx is not in the backup")
    stage(x, files)
    agent.call("restore_apply", files=files, dry=True)
    return len(files)


def check_networks(x: str, ip: str) -> None:
    """Who restores from the web must not lose access: the networks of the administration are in the configuration too."""
    import ipaddress
    p = f"{x}/files{model.GEO}"
    if not ip or not os.path.isfile(p):
        return
    with open(p, encoding="utf-8", errors="replace") as f:
        nets = model.geo_read({model.GEO: f.read()})["admin"]
    a = ipaddress.ip_address(ip)
    if not any(a in ipaddress.ip_network(model.network(n["net"]), strict=False) for n in nets):
        raise RemoteError(f"your own address {ip} is not in the networks of the administration in this backup, you would lose access. Restore it from the command line.")


def passwords(extra: str = "") -> list[str]:
    s = get("rbackup", DEFAULT)
    out = [extra]
    for k in ("password", "old_password"):
        try:
            out.append(unseal(s[k]) if s[k] else "")
        except TargetError:
            pass
    return out


def fetch(t: dict, name: str, d: str) -> str:
    """Copies one backup from a target and compares it with its checksum file."""
    if not NAME.fullmatch(name):
        raise RemoteError("backup not found")
    tr, p = targets.transport(t), f"{d}/{name}"
    try:
        tr.open()
        there = {f["name"]: f["size"] for f in tr.list()}
        if name not in there:
            raise RemoteError("backup not found")
        space(there[name] * 3)
        tr.get(name, p)
        if name + ".sha256" in there:
            tr.get(name + ".sha256", p + ".sha256")
            with open(p + ".sha256") as f:
                if f.read(64) != sha_file(p):
                    raise RemoteError("the backup is damaged, a file does not match its checksum")
    finally:
        tr.close()
    return p


def listing(t: dict) -> list[dict]:
    tr = targets.transport(t)
    try:
        tr.open()
        return [{"name": x["name"], "size": x["size"], "host": x["host"], "own": x["host"] == HOST, "at": x["at"].astimezone().isoformat(timespec="seconds")} for x in backups_in(tr.list())]
    except Exception as e:                                       # noqa: BLE001
        raise RemoteError(targets.reason(e)) from None
    finally:
        tr.close()


def erase(t: dict, name: str) -> None:
    """Deletes one stored backup with its two companions."""
    if not NAME.fullmatch(name):
        raise RemoteError("backup not found")
    tr = targets.transport(t)
    try:
        tr.open()
        there = {f["name"] for f in tr.list()}
        if name not in there:
            raise RemoteError("backup not found")
        for f in (name, name + ".sha256", name.removesuffix(".tar.gz.enc") + "-RESTORE.md"):
            if f in there:
                tr.delete(f)
    except RemoteError:
        raise
    except Exception as e:                                       # noqa: BLE001
        raise RemoteError(targets.reason(e)) from None
    finally:
        tr.close()


def verify(step, tid: str = "", name: str = "", by: str = "", ip: str = "") -> dict:
    """Reads a backup back and goes through everything a restore needs, without changing anything."""
    l = load_targets()
    t = next((x for x in l if x["id"] == tid), None) if tid else next((x for x in l if x["enabled"]), None)
    if not t:
        raise RemoteError("add a target and turn it on first")
    d = workdir()
    r = {"at": int(time.time()), "target": t["name"], "name": name, "ok": False, "checks": [], "by": by}
    done = lambda k, said="": r["checks"].append({"k": k, "ok": True, "said": said})
    at = "fetch"
    try:
        step("fetch", t["name"])
        if not name:
            tr = targets.transport(t)
            try:
                tr.open()
                own = backups_in(tr.list(), HOST)
            finally:
                tr.close()
            if not own:
                raise RemoteError("there is no backup of this server yet")
            r["name"] = name = own[0]["name"]
        p = fetch(t, name, d)
        r["size"] = os.path.getsize(p)
        done("fetch", str(r["size"]))
        at = "open"
        step("open")
        unlock(p, d + "/plain", passwords())
        done("open")
        at = "files"
        step("check")
        man = unpack(d + "/plain", d + "/x")
        done("files", str(len(man["files"])))
        at = "database"
        c = check_db(d + "/x", man, False)
        done("database", f"{c['tables']} / {c['rows']}")
        at = "rows"
        if not c["same"]:
            raise RemoteError("the database in the backup is not complete")
        done("rows")
        at = "admin"
        if not c["admin"]:
            raise RemoteError("no active administrator is in the backup")
        done("admin", str(c["admin"]))
        at = "key"
        if not c["opens"]:
            raise RemoteError("the key in the backup does not open the stored passwords")
        done("key", str(c["sealed"]))
        at = "nginx"
        step("nginx")
        done("nginx", str(check_nginx(d + "/x", man)))
        if any(k.startswith("package/") for k in man.get("extra", {})):
            done("package", man["version"])
        r |= {"ok": True, "created": man["created"]}
    except Exception as e:                                       # noqa: BLE001
        r["error"] = str(e) if isinstance(e, RemoteError) else targets.reason(e)
        r["checks"].append({"k": at, "ok": False, "said": r["error"]})
    finally:
        shutil.rmtree(d, ignore_errors=True)
    note("rbackup_verified", r, 30)
    audit(by, ip, "remote.verify" if r["ok"] else "remote.verify.failed", f"{name} {r.get('error', '')}".strip())
    return r


def verify_sent(r: dict, by: str = "", ip: str = "") -> dict:
    """The test of a backup that was just sent, when the settings ask for one after every backup. The weekly one is started by the schedule."""
    s, l = get("rbackup", DEFAULT), load_targets()
    got = {x["id"] for x in r["targets"] if x["ok"]}
    t = next((t for t in l if t["id"] in got), None)
    if t and s["verify"] == "after":
        JOB.update(kind="verify", of=len(STEPS["verify"]))
        r["verified"] = verify(lambda k, what="", *_: JOB.update(step=k, n=STEPS["verify"].index(k), what=what), t["id"], r["name"], by, ip)
    return r


def inspect(step, tid: str = "", name: str = "", upload: str = "", pw: str = "") -> dict:
    sid = secrets.token_hex(8) if tid else upload
    try:
        return _inspect(step, sid, tid, name, pw)
    except BaseException:
        if tid:
            drop(sid)                                            # an uploaded file stays for another try with the right password
        raise


def _inspect(step, sid: str, tid: str, name: str, pw: str) -> dict:
    """Opens a backup and shows what it holds. The unpacked files wait for the confirmation of the restore."""
    forget_staged()
    if tid:
        t = find(tid)
        d = workdir()
        STAGED[sid] = {"dir": d, "at": time.time()}
        step("fetch", t["name"])
        src = fetch(t, name, d)
    else:
        if sid not in STAGED:
            raise RemoteError("the file is not here any more, choose it again")
        d = STAGED[sid]["dir"]
        src, name = d + "/upload", STAGED[sid].get("name", "")
    step("open")
    if is_locked(src):
        unlock(src, d + "/plain", passwords(pw))
    else:
        shutil.copyfile(src, d + "/plain")
    step("check")
    shutil.rmtree(d + "/x", ignore_errors=True)
    man = unpack(d + "/plain", d + "/x")
    os.unlink(d + "/plain")
    c = check_db(d + "/x", man)
    STAGED[sid] |= {"man": man, "name": name, "at": time.time()}
    return {"id": sid, "name": name, "admin": bool(c["admin"]), "opens": c["opens"], "safe": bool(man.get("safe")), "skipped": man.get("skipped", []), "newer": number(man["version"]) > number(__version__), "log": any(f["path"] == agent.STATS for f in man["files"]), **{k: man[k] for k in ("version", "host", "created", "counts")},
            "files": {k: sum(f["kind"] == k for f in man["files"]) for k in ("nginx", "certs", "app", "system")}}


def drop(sid: str) -> None:
    if v := STAGED.pop(sid, None):
        shutil.rmtree(v["dir"], ignore_errors=True)


def forget_staged() -> None:
    """Prepared files stay an hour, at most three of them."""
    l = sorted(STAGED, key=lambda k: STAGED[k]["at"], reverse=True)
    for i, k in enumerate(l):
        if i >= 3 or time.time() - STAGED[k]["at"] > 3600:
            drop(k)


def upload(d: dict) -> dict:
    """A file from the browser in pieces, so that no limit of a web server gets in the way."""
    sid = str(d.get("id") or "")
    if not sid:
        forget_staged()
        sid = secrets.token_hex(8)
        STAGED[sid] = {"dir": workdir(), "at": time.time(), "name": re.sub(r"[^\w.-]", "_", str(d.get("name", "")))[:200]}
    if sid not in STAGED:
        raise RemoteError("the file is not here any more, choose it again")
    data, p = base64.b64decode(str(d["data"]), validate=True), STAGED[sid]["dir"] + "/upload"
    if (os.path.getsize(p) if os.path.exists(p) else 0) != int(d["pos"]):
        raise RemoteError("the file did not arrive complete, try again")
    if int(d["pos"]) + len(data) > MAX_FILE:
        raise RemoteError("the backup is too large")
    space(len(data) * 3)
    with open(p, "ab") as f:
        f.write(data)
    STAGED[sid]["at"] = time.time()
    return {"id": sid}


def load_db(db, path: str, by: str) -> None:
    """Replaces the rows of all tables inside the current transaction. Tables missing in the backup stay as they are."""
    have = tables(db)
    mine = rows(db, "SELECT s.* FROM sessions s JOIN users u ON u.id=s.user WHERE u.name=?", by)
    db.execute("DELETE FROM sessions")
    sql, use = "", []
    for table, cols, row in read_db(path):
        if row is None:
            use = [i for i, c in enumerate(cols) if c in have.get(table, [])]
            if use:
                db.execute(f"DELETE FROM `{table}`")
                sql = f"INSERT INTO `{table}` ({', '.join(f'`{cols[i]}`' for i in use)}) VALUES ({', '.join(['?'] * len(use))})"
        elif use:
            db.execute(sql, [row[i] for i in use])
    # who runs the restore stays signed in, when the backup knows the same administrator
    me = one(db, "SELECT id FROM users WHERE name=? AND active AND role='admin'", by)
    for x in mine if me else []:
        db.execute("INSERT INTO sessions(token,user,ip,agent,at,seen,sudo) VALUES(?,?,?,?,?,?,0)", (x["token"], me["id"], x["ip"], x["agent"], x["at"], x["seen"]))


def replace_key(data: bytes) -> None:
    tmp = targets.KEY_FILE + ".new"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, targets.KEY_FILE)


def save_before(s: dict) -> str:
    """The current state in a folder of this server before a restore; the last three are kept."""
    d = workdir()
    try:
        # without a password it is locked with a random one that is kept next to it, both readable only for this application
        pw = "" if s["password"] else secrets.token_urlsafe(24)
        b = build(d, {**s, "log": False, "password": s["password"] or seal(pw)})
        os.makedirs(BEFORE, mode=0o700, exist_ok=True)
        shutil.move(f"{d}/{b['name']}", f"{BEFORE}/{b['name']}")
        if pw:
            targets.write_secret(f"{BEFORE}/{b['name']}.password", pw + "\n")
        old = sorted((n for n in os.listdir(BEFORE) if NAME.fullmatch(n)), key=lambda n: moment(n) or datetime.min, reverse=True)[3:]
        for n in old:
            for x in (n, n + ".password"):
                if os.path.exists(f"{BEFORE}/{x}"):
                    os.unlink(f"{BEFORE}/{x}")
        return f"{BEFORE}/{b['name']}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def restore(step, sid: str, parts: list[str], by: str, ip: str = "") -> dict:
    st = STAGED.get(sid)
    if not st or "man" not in st:
        raise RemoteError("the file is not here any more, choose it again")
    parts, man, x = [p for p in PARTS if p in parts], st["man"], st["dir"] + "/x"
    if not parts:
        raise RemoteError("choose what to put back")
    if number(man["version"]) > number(__version__):
        raise RemoteError("the backup was made by a newer version, update this application first")
    if "app" in parts and not check_db(x, man)["admin"]:
        raise RemoteError("no active administrator is in the backup")
    if "nginx" in parts:
        check_networks(x, ip)
    s = get("rbackup", DEFAULT)
    step("before")
    before = save_before(s)
    step("restore")
    files = pick(man, parts)
    stage(x, files)
    old_key = targets.read_key()
    changed: list = []
    with connect() as db:
        try:
            if "app" in parts:
                db.execute("BEGIN IMMEDIATE")
                load_db(db, x + "/database.jsonl.gz", by)
                db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", ("rbackup_state", json.dumps({**STATUS, "last": datetime.now().isoformat()})))
                with open(x + "/secret.key", "rb") as f:
                    replace_key(f.read())
            if files:
                step("load")
                changed = agent.call("restore_apply", files=files, user=by)["changed"]
            db.commit()
        except BaseException:
            db.rollback()
            if "app" in parts:
                replace_key(old_key)
            raise
    audit(by, ip, "remote.restore", f"{st['name']} {','.join(parts)}")
    drop(sid)
    return {"changed": changed, "before": before, "parts": parts}


# ------------------------------------------------------------------------- jobs

STEPS = {"backup": ["collect", "database", "files", "lock", "send"], "download": ["collect", "database", "files", "lock"], "verify": ["fetch", "open", "check", "nginx"], "fetch": ["fetch"],
         "inspect": ["fetch", "open", "check"], "export": ["collect", "database", "files", "lock"], "import": ["before", "restore", "load"], "restore": ["before", "restore", "load"]}


def start(kind: str, fn) -> dict:
    """One long task at a time; the page asks for its progress."""
    with JOB_LOCK:
        if JOB["running"]:
            raise RemoteError("another backup task is running, wait until it finishes")
        JOB.clear()
        JOB.update(running=True, kind=kind, id=secrets.token_hex(4), step="", n=0, of=len(STEPS[kind]), what="", began=int(time.time()))

    def step(k, what="", i=1, n=1):
        JOB.update(step=k, n=STEPS[kind].index(k) + (i - 1) / n if k in STEPS[kind] else JOB["n"], what=what)

    def work():
        try:
            JOB["result"] = fn(step)
        except Exception as e:                                   # noqa: BLE001
            JOB["error"] = str(e) if isinstance(e, (RemoteError, agent.AgentError)) else targets.reason(e) if isinstance(e, (OSError, TargetError, EOFError, subprocess.SubprocessError)) else f"internal error: {type(e).__name__}"
            if not isinstance(e, (RemoteError, TargetError, agent.AgentError)):
                import traceback
                traceback.print_exc()
        finally:
            JOB["running"] = False
    threading.Thread(target=work, daemon=True).start()
    return job()


def job() -> dict:
    return copy.copy(JOB)


def offer(step, tid: str = "", name: str = "") -> dict:
    """Prepares a file for the browser: a new backup, or one from a target."""
    d, sid = workdir(), secrets.token_hex(8)
    forget_staged()
    STAGED[sid] = {"dir": d, "at": time.time()}
    try:
        if tid:
            t = find(tid)
            step("fetch", t["name"])
            fetch(t, name, d)
        else:
            s = get("rbackup", DEFAULT)
            name = build(d, s, step, logs=days(s))["name"]
    except BaseException:
        drop(sid)
        raise
    STAGED[sid]["file"] = f"{d}/{name}"
    return {"id": sid, "name": name}


# --------------------------------------------------------------------- schedule

def following(s: dict, now: datetime) -> str | None:
    return (due(s, now) + timedelta(days=7 if s["weekday"] >= 0 else 1)).astimezone().isoformat(timespec="seconds") if s["enabled"] else None


def problem(runs: list, tried: list) -> bool:
    """The last backup or the last test went wrong; the menu shows it."""
    return bool(runs and not runs[0]["ok"] or tried and not tried[0]["ok"])


def trouble() -> bool:
    return problem(get("rbackup_runs", {"l": []})["l"], get("rbackup_verified", {"l": []})["l"])


def view() -> dict:
    s, st, l = get("rbackup", DEFAULT), get("rbackup_state", STATUS), load_targets()
    runs, tried = get("rbackup_runs", {"l": []})["l"], get("rbackup_verified", {"l": []})["l"]
    on = [t for t in l if t["enabled"]]
    return {"settings": {k: v for k, v in s.items() if k not in ("password", "old_password")} | {"locked": bool(s["password"])}, "targets": [targets.public(t) for t in l], "runs": runs, "verified": tried, "host": HOST,
            "next": following(s, datetime.now()) if on and s["password"] else None, "fails": st["fails"], "problem": problem(runs, tried), "now": datetime.now().strftime("%H:%M"), "zone": time.strftime("%Z"), "before": BEFORE, "ports": targets.PORTS, "job": job(), "tools": {t: bool(shutil.which(t)) for t in targets.TOOLS}, "local": targets.LOCAL}


def updating() -> bool:
    return agent.call("update_status").get("state") == "running"


def tick(now: datetime | None = None) -> bool:
    """Starts a due backup, or the weekly test. A failed backup is repeated after an hour and one interrupted by a restart runs again, both at most three times."""
    now = now or datetime.now()
    s, st, l = get("rbackup", DEFAULT), get("rbackup_state", STATUS), load_targets()
    runs, tried = get("rbackup_runs", {"l": []})["l"], get("rbackup_verified", {"l": []})["l"]
    if not s["enabled"] or not s["password"] or not any(t["enabled"] for t in l) or JOB["running"]:
        return False
    plan = due(s, now).isoformat()
    if st["last"] >= plan:
        if s["verify"] != "weekly" or not any(r["ok"] for r in runs) or tried and time.time() - tried[0]["at"] < 7 * 86400 - 3600 or updating():
            return False
        start("verify", verify)
        return True
    if st["fails"] and time.time() - st["tried"] < 3600 or updating():
        return False
    begun = st["begun"] if st["due"] == plan else 0
    if begun - st["fails"] >= 3:                                 # it ends with the whole service every time, for example for lack of memory
        put("rbackup_state", {**STATUS, "last": now.isoformat(), "error": "the backup was interrupted three times"})
        note("rbackup_runs", {"at": int(time.time()), "by": "", "ok": False, "targets": [], "error": "the backup was interrupted three times", "secs": 0}, 60)
        return False
    put("rbackup_state", {**st, "due": plan, "begun": begun + 1})

    def work(step):
        r = run(step)
        fails = 0 if r["ok"] else st["fails"] + 1
        put("rbackup_state", {"last": now.isoformat() if r["ok"] or fails > 3 else st["last"], "error": r["error"], "tried": time.time(), "fails": 0 if fails > 3 else fails, "due": plan, "begun": begun + 1})
        return verify_sent(r)
    start("backup", work)
    return True


def scheduler() -> None:
    shutil.rmtree(WORK, ignore_errors=True)                      # left by an interrupted task
    while True:
        try:
            tick()
            forget_staged()
        except (RemoteError, sqlite3.Error, agent.AgentError, OSError) as e:
            print("remote backup:", e, flush=True)
        except Exception as e:                                   # noqa: BLE001
            print("remote backup:", type(e).__name__, e, flush=True)
        time.sleep(30)


def restore_cli(path: str, stream, parts: list[str], yes: bool, ask, pw: str = "") -> int:
    """sslproxyadmin restore FILE: the same steps as in the web, for an empty server. `stream` is the open file, this account may not read it itself."""
    show = lambda k, *_: print({"open": "Opening", "check": "Checking", "before": "Saving the current state", "restore": "Putting the files and the database back", "load": "Loading nginx"}.get(k, k), flush=True)
    d = workdir()
    STAGED["cli"] = {"dir": d, "at": time.time(), "name": os.path.basename(path)}
    try:
        with open(d + "/upload", "wb") as f:
            shutil.copyfileobj(stream, f, 1 << 20)
        if is_locked(d + "/upload") and not pw:
            pw = ask("Password of the backup: ")
        i = inspect(show, upload="cli", pw=pw)
        c = i["counts"]
        print(f"\nBackup of {i['host']}, SSLProxyAdmin {i['version']}, {i['created']}\n{c['sites']} sites, {c['ports']} published ports, {c['users']} users\n"
              f"Will be replaced: {', '.join({'app': 'users, settings, history and statistics', 'nginx': 'nginx, WAF and countries', 'certs': 'certificates'}[p] for p in parts)}\n")
        if not yes and input("Type yes to continue: ").strip() != "yes":
            print("Nothing was changed.")
            return 1
        r = restore(show, "cli", parts, "root")
        print(f"\nDone, {len(r['changed'])} files were replaced. The state before the restore is in {r['before']}.")
        return 0
    finally:
        shutil.rmtree(d, ignore_errors=True)
