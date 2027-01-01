#!/usr/bin/env python3
"""Opens an exported package of SSLProxyAdmin, and locks it again after changes. Works on any computer with Python and openssl.

  tools/package.py open FILE FOLDER                 unlocks and unpacks into a new folder
  tools/package.py pack FOLDER FILE [--notes TEXT]  locks the changed folder into a new package

The password is asked for, or taken from the variable PACKAGE_PASSWORD. Change files only under FOLDER/files, for example
FOLDER/files/etc/nginx/conf.d. Changed files are marked, so the import offers exactly them and warns when the server has changed in the meantime.
--notes names a text file that the import shows: what was changed and why."""
import argparse
import getpass
import hashlib
import json
import os
import subprocess
import sys
import tarfile
from datetime import datetime

CIPHER = ["-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha256"]
FIXED = ("manifest.json", "RESTORE.md", "secret.key", "database.jsonl.gz")


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def openssl(args, pw):
    r = subprocess.run(["openssl", "enc", *args, *CIPHER, "-pass", "env:PACKAGE_PASSWORD"], env={**os.environ, "PACKAGE_PASSWORD": pw}, capture_output=True, text=True, check=False)
    if r.returncode:
        sys.exit("The password does not open this package, or the file is damaged.")


def unpack(a, pw):
    os.mkdir(a.folder, 0o700)
    tmp = a.folder + "/.plain"
    try:
        openssl(["-d", "-in", a.file, "-out", tmp], pw)
        with tarfile.open(tmp, "r:gz") as t:
            for m in t:
                p = m.name.split("/")[1:]
                if not m.isreg() or m.name.startswith("/") or not p or any(x in ("", ".", "..") for x in p):
                    sys.exit("The package contains something that does not belong there.")
                q = os.path.join(a.folder, *p)
                os.makedirs(os.path.dirname(q), mode=0o700, exist_ok=True)
                with t.extractfile(m) as i, open(q, "xb") as o:
                    while b := i.read(1 << 20):
                        o.write(b)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    with open(a.folder + "/manifest.json", encoding="utf-8") as f:
        m = json.load(f)
    print(f"{m['host']}, SSLProxyAdmin {m['version']}, {m['created']}: {len(m['files'])} files{', without passwords and keys' if m.get('safe') else ''}")


def pack(a, pw):
    with open(a.folder + "/manifest.json", encoding="utf-8") as f:
        m = json.load(f)
    known, found, said = {x["path"]: x for x in m["files"]}, [], []
    for d, _, names in os.walk(a.folder + "/files"):
        for n in names:
            p = os.path.join(d, n)
            if os.path.islink(p):
                sys.exit(f"{p} is a link")
            path = p[len(a.folder) + len("/files"):].replace(os.sep, "/")
            x, s = known.get(path), sha(p)
            if x is None:
                x = {"path": path, "kind": "certs" if path.startswith(("/etc/nginx/cert/", "/etc/nginx/client-ca/")) else "nginx", "mode": 0o644, "owner": "root", "group": "root", "was": ""}
                said.append("new      " + path)
            elif x["sha"] != s:
                x = {"was": x["sha"], **x}
                said.append("changed  " + path)
            found.append({**x, "sha": s, "size": os.path.getsize(p)})
    said += ["left out " + p for p in sorted(set(known) - {x["path"] for x in found})]
    m["files"] = sorted(found, key=lambda x: x["path"])
    m["edited"] = datetime.now().astimezone().isoformat(timespec="seconds")
    if a.notes:
        with open(a.notes, encoding="utf-8") as i, open(a.folder + "/CHANGES.md", "w", encoding="utf-8") as o:
            o.write(i.read())
    m["extra"] = {k: sha(f"{a.folder}/{k}") for k in [*(k for k in m.get("extra", {}) if k != "CHANGES.md"), *(["CHANGES.md"] if os.path.exists(a.folder + "/CHANGES.md") else [])]}
    m["database"]["sha"] = sha(a.folder + "/database.jsonl.gz")
    with open(a.folder + "/manifest.json", "w", encoding="utf-8") as f:
        json.dump(m, f, indent=1, ensure_ascii=False)
    top, tmp = os.path.basename(a.file).split(".tar.gz")[0], a.file + ".plain"
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz", compresslevel=6) as t:
            for p in (*FIXED, *m["extra"], *("files" + x["path"] for x in m["files"])):
                t.add(f"{a.folder}/{p}", f"{top}/{p}", recursive=False)
        openssl(["-e", "-salt", "-in", tmp, "-out", a.file], pw)
    finally:
        os.unlink(tmp)
    print("\n".join(said) or "nothing was changed")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    o = s.add_parser("open")
    o.add_argument("file")
    o.add_argument("folder")
    o.set_defaults(f=unpack)
    o = s.add_parser("pack")
    o.add_argument("folder")
    o.add_argument("file")
    o.add_argument("--notes")
    o.set_defaults(f=pack)
    a = p.parse_args()
    a.folder = os.path.abspath(a.folder)
    a.f(a, os.environ.get("PACKAGE_PASSWORD") or getpass.getpass("Password of the package: "))


if __name__ == "__main__":
    main()
