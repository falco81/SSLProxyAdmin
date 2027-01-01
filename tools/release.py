#!/usr/bin/env python3
"""Builds and checks signed releases in the folder release/. Needs only Python and openssl.

  release.py keygen DIR        new pair of keys; DIR must be outside the repository
  release.py build --key FILE  package of the version in sslproxyadmin/__init__.py, signed with the private key
  release.py build --key FILE --new-keys   first release after sslproxyadmin/release.pub was replaced, older packages are removed
  release.py check             signatures, versions and that no private key is in the repository

Before `build` raise the version in sslproxyadmin/__init__.py and describe the changes in tools/changes.json."""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
from sslproxyadmin import __version__, release  # noqa: E402

OUT = ROOT / "release"
CONTENT = ("sslproxyadmin/", "stack/", "deploy/", "install.sh", "uninstall.sh", "LICENSE.md", "THIRD-PARTY-NOTICES.md", "README.md")
SKIP = {".git", "__pycache__", "node_modules"}
SECRET = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE[ ]KEY-----\s+[A-Za-z0-9+/=]{20}")


def files_of() -> list:
    out = []
    for d, ds, fs in os.walk(ROOT):
        ds[:] = [x for x in ds if x not in SKIP]
        out += [str(Path(d, f).relative_to(ROOT)) for f in fs if not f.endswith(".pyc")]
    return sorted(out)


def content() -> dict:
    return {n: ((ROOT / n).read_bytes(), 0o755 if n.endswith(".sh") else 0o644) for n in files_of() if n.startswith(CONTENT)}


def no_secrets(files: dict) -> None:
    for n, b in files.items():
        if SECRET.search(b) or n.endswith((".key", ".pem")):
            sys.exit(f"STOP: {n} looks like a private key")


def outside(p: str) -> Path:
    q = Path(p).resolve()
    if q == ROOT or ROOT in q.parents:
        sys.exit("STOP: the private key must never be inside the repository")
    return q


def openssl(*a, data=None) -> bytes:
    r = subprocess.run(["openssl", *map(str, a)], input=data, stdout=subprocess.PIPE)
    if r.returncode:
        sys.exit("STOP: openssl failed")
    return r.stdout


def sign(key: Path, data: bytes) -> bytes:
    with tempfile.NamedTemporaryFile() as f:
        f.write(data)
        f.flush()
        return openssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", f.name)


def keygen(a):
    d = outside(a.dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / "sslproxyadmin-release-private.pem"
    if p.exists():
        sys.exit(f"STOP: {p} already exists")
    os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    p.write_bytes(openssl("genpkey", "-algorithm", "ED25519"))
    (d / "release.pub").write_bytes(openssl("pkey", "-in", p, "-pubout"))
    print(f"Keys are in {d}. Copy release.pub to sslproxyadmin/release.pub, keep the private one offline.")


def build(a):
    key = outside(a.key)
    if openssl("pkey", "-in", key, "-pubout") != Path(release.KEY).read_bytes():
        sys.exit("STOP: this key does not belong to sslproxyadmin/release.pub")
    notes = json.loads((ROOT / "tools/changes.json").read_text("utf-8")).get(__version__)
    if not notes or not notes.get("en") or not notes.get("cs"):
        sys.exit(f"STOP: describe version {__version__} in tools/changes.json, in English and Czech")
    index = OUT / release.INDEX
    old, last = [], None
    if index.exists():
        last = json.loads(json.loads(index.read_bytes())["signed"])["versions"][0]["version"]
        try:
            old = release.read_index(index.read_bytes())
        except release.ReleaseError:
            if not a.new_keys:
                sys.exit("STOP: older releases were signed with a different key, use --new-keys to start again with the new one")
    if last and release.number(__version__) <= release.number(last):
        sys.exit(f"STOP: version {last} is already released, raise the version in sslproxyadmin/__init__.py")
    files = content()
    no_secrets({n: b for n, (b, _) in files.items()})
    data = release.pack(files, __version__)
    name = release.package_name(__version__)
    text = json.dumps({"product": release.PRODUCT, "kind": "index", "versions": [
        {"version": __version__, "released": date.today().isoformat(), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "notes": notes}, *old]}, ensure_ascii=False, indent=1)
    OUT.mkdir(exist_ok=True)
    if last and not old:                                         # they stay in the history of git
        for p in OUT.glob("sslproxyadmin-*.tar.gz*"):
            p.unlink()
    (OUT / name).write_bytes(data)
    (OUT / (name + ".sig")).write_bytes(sign(key, data))
    index.write_bytes(json.dumps({"signed": text, "signature": base64.b64encode(sign(key, text.encode())).decode()}, ensure_ascii=False, indent=1).encode() + b"\n")
    check(a)


def check(_):
    no_secrets({n: (ROOT / n).read_bytes() for n in files_of()})
    versions = release.read_index((OUT / release.INDEX).read_bytes())
    want = {release.INDEX}
    for v in versions:
        name = release.package_name(v["version"])
        want |= {name, name + ".sig"}
        data = (OUT / name).read_bytes()
        files = release.read_package(data, (OUT / (name + ".sig")).read_bytes(), v["version"])
        no_secrets({n: b for n, (b, _) in files.items()})
        if (len(data), hashlib.sha256(data).hexdigest()) != (v["size"], v["sha256"]):
            sys.exit(f"{name} does not match the list of versions")
        if v is versions[0] and (v["version"] != __version__ or files != content()):
            sys.exit(f"the application differs from the released version {v['version']}, raise the version and build a new release")
    extra = {p.name for p in OUT.iterdir()} - want
    if extra:
        sys.exit(f"unsigned files in release/: {', '.join(sorted(extra))}")
    print(f"RELEASE OK, {len(versions)} versions, the newest is {versions[0]['version']}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(required=True)
    x = s.add_parser("keygen"); x.add_argument("dir"); x.set_defaults(f=keygen)
    x = s.add_parser("build"); x.add_argument("--key", required=True); x.add_argument("--new-keys", action="store_true"); x.set_defaults(f=build)
    s.add_parser("check").set_defaults(f=check)
    a = p.parse_args()
    a.f(a)
