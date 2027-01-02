"""Signed releases: how they are found, verified and installed.

The web only downloads. The root helper verifies the signature again with the key that was installed with the application, and the service
sslproxyadmin-update replaces the application and goes back if the new version does not work. Signatures (Ed25519) are checked by openssl of the system.
Only updates from the web are verified. install.sh never checks signatures, so that an upgrade from the command line always works."""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from . import __version__

DEFAULT_URL = "https://raw.githubusercontent.com/falco81/SSLProxyAdmin/main/release"
INDEX = "index.json"
PRODUCT = "sslproxyadmin"
KEY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "release.pub")
MAX_PACKAGE = 24 << 20
VERSION_RE = re.compile(r"(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})")
WORK = "/run/sslproxyadmin-update"                               # root only, survives a restart of the services
APP = "/opt/sslproxyadmin"
UNIT = "sslproxyadmin-update.service"


class ReleaseError(Exception):
    pass


def number(v: str) -> tuple:
    if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
        raise ReleaseError("bad version number")
    return tuple(int(x) for x in v.split("."))


def folder(v: str) -> str:
    number(v)
    return f"{PRODUCT}-{v}"


def package_name(v: str) -> str:
    return folder(v) + ".tar.gz"


# ------------------------------------------------------------- verification

def verify(data: bytes, signature: bytes, key: str | None = None) -> None:
    with tempfile.TemporaryDirectory() as d:
        for n, b in (("data", data), ("sig", signature)):
            with open(f"{d}/{n}", "wb") as f:
                f.write(b)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key or KEY, "-rawin", "-in", d + "/data", "-sigfile", d + "/sig"], capture_output=True, timeout=60)
    if r.returncode or len(signature) != 64:
        raise ReleaseError("the signature does not match the key of this application, nothing was installed. If the release keys were replaced, upgrade once from the command line.")


def read_index(raw: bytes, key: str | None = None) -> list:
    """The list of versions. Text and signature are in one file so that a cache cannot serve a mismatched pair."""
    try:
        d = json.loads(raw)
        text, sig = d["signed"].encode(), base64.b64decode(d["signature"], validate=True)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ReleaseError("this address does not contain a list of versions") from None
    verify(text, sig, key)
    d = json.loads(text)
    if d.get("product") != PRODUCT or d.get("kind") != "index":
        raise ReleaseError("this address does not contain a list of versions")
    return sorted(d["versions"], key=lambda v: number(v["version"]), reverse=True)


def read_package(data: bytes, signature: bytes, version: str, key: str | None = None) -> dict:
    """Files of a verified package. The signature is checked before anything is unpacked, then every file against the signed list."""
    if len(data) > MAX_PACKAGE:
        raise ReleaseError("the package is too large")
    verify(data, signature, key)
    raw: dict = {}
    total, top = 0, folder(version) + "/"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        for m in t:
            total += m.size
            name = m.name[len(top):] if m.name.startswith(top) else ""
            if not m.isfile() or not name or name.startswith("/") or ".." in name.split("/") or name in raw or total > 4 * MAX_PACKAGE:
                raise ReleaseError("the package is damaged")
            raw[name] = (t.extractfile(m).read(), 0o755 if m.mode & 0o100 else 0o644)
    try:
        listing = raw.pop("MANIFEST.json")[0]
        d = json.loads(listing)
    except (KeyError, ValueError):
        raise ReleaseError("the package is damaged") from None
    if d.get("product") != PRODUCT or d.get("kind") != "package" or d.get("version") != version:
        raise ReleaseError("the package contains a different version")
    if {n: hashlib.sha256(b).hexdigest() for n, (b, _) in raw.items()} != d["files"]:
        raise ReleaseError("the package is damaged")
    return raw


def pack(files: dict, version: str) -> bytes:
    """The reverse of read_package; the same files always give the same package."""
    listing = json.dumps({"product": PRODUCT, "kind": "package", "version": version, "files": {n: hashlib.sha256(files[n][0]).hexdigest() for n in sorted(files)}}, indent=1).encode() + b"\n"
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for n, (b, mode) in {"MANIFEST.json": (listing, 0o644), **{n: files[n] for n in sorted(files)}}.items():
            i = tarfile.TarInfo(f"{folder(version)}/{n}")
            i.size, i.mode = len(b), mode
            t.addfile(i, io.BytesIO(b))
    return gzip.compress(tar.getvalue(), 9, mtime=0)


# ---------------------------------------------------------------- download

def clean_url(u) -> str:
    u = str(u or "").strip().rstrip("/")
    if u.endswith("/" + INDEX):
        u = u[:-len(INDEX) - 1]
    try:
        p = urlsplit(u)
        ok = p.scheme == "https" and p.hostname and not (p.username or p.password or p.query or p.fragment) and (p.port or 1)
    except ValueError:
        ok = False
    if not ok or len(u) > 500 or not re.fullmatch(r"[!-~]+", u):
        raise ReleaseError("enter a full address that starts with https://")
    return u


def fetch(url: str, limit: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "sslproxyadmin-update", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            b = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        raise ReleaseError("nothing has been published at this address yet" if e.code == 404 else f"the update server answered with code {e.code}") from None
    except Exception as e:                                      # noqa: BLE001  network, TLS and protocol errors
        raise ReleaseError(f"the update server is not reachable: {getattr(e, 'reason', None) or e}") from None
    if len(b) > limit:
        raise ReleaseError("the update server sent too much data")
    return b


def available(url: str) -> list:
    """Versions newer than the running one, the newest first."""
    return [{"version": v["version"], "released": str(v.get("released", "")), "size": int(v.get("size", 0)), "sha256": v["sha256"], "notes": {k: [str(x) for x in l] for k, l in v.get("notes", {}).items()}}
            for v in read_index(fetch(f"{url}/{INDEX}", 1 << 20)) if number(v["version"]) > number(__version__)]


def download(url: str, version: str) -> tuple:
    v = next((v for v in available(url) if v["version"] == version), None)
    if not v:
        raise ReleaseError("this version is not available")
    name = package_name(version)
    data, sig = fetch(f"{url}/{name}", MAX_PACKAGE), fetch(f"{url}/{name}.sig", 1024)
    if hashlib.sha256(data).hexdigest() != v["sha256"]:
        raise ReleaseError("the package does not match the list of versions, try again in a few minutes")
    read_package(data, sig, version)
    return data, sig


# --------------------------------------------------- installation, only root

def _write(name: str, data: bytes) -> None:
    p = os.path.join(WORK, name)
    with open(p + ".new", "wb") as f:
        f.write(data)
    os.replace(p + ".new", p)


def _state(**kw) -> None:
    _write("status.json", json.dumps({"at": int(time.time()), **kw}).encode())


def _saved() -> dict:
    try:
        with open(os.path.join(WORK, "status.json"), "rb") as f:
            return json.loads(f.read())
    except (FileNotFoundError, ValueError):
        return {}


def running() -> bool:
    r = subprocess.run(["systemctl", "show", "-p", "ActiveState", "--value", UNIT], capture_output=True, text=True, timeout=30)
    return r.stdout.strip() in ("active", "activating", "deactivating", "reloading")


def status() -> dict:
    s = _saved()
    if s.get("state") == "running" and time.time() - s.get("at", 0) > 5 and not running():
        s = _saved()                                             # it may have finished between the two questions
        if s.get("state") == "running":
            s.update(state="failed", error="the update was interrupted")
    return s


def stage(version: str, data: bytes, sig: bytes) -> None:
    """Called by the root helper, which trusts nothing that comes from the web application."""
    if number(version) <= number(__version__):
        raise ReleaseError("only a newer version can be installed")
    read_package(data, sig, version)
    if running():
        raise ReleaseError("an update is already running")
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    _write("package", data)
    _write("package.sig", sig)
    _state(state="running", version=version, old=__version__)
    r = subprocess.run(["systemctl", "start", "--no-block", UNIT], capture_output=True, text=True, timeout=30)
    if r.returncode:
        _state(state="failed", version=version, old=__version__, error=r.stderr.strip()[:500])
        raise ReleaseError("the update service did not start: " + r.stderr.strip()[:500])


KEEP = [APP + "/app", APP + "/package", *(f"/etc/systemd/system/sslproxyadmin-{x}.service" for x in ("agent", "web", "guard", "login", "update")), "/usr/local/sbin/sslproxyadmin"]
PREVIOUS = APP + "/previous"


def _remove(p: str) -> None:
    if os.path.isdir(p) and not os.path.islink(p):
        shutil.rmtree(p)
    elif os.path.lexists(p):
        os.unlink(p)


def _save_previous() -> None:
    _remove(PREVIOUS)
    os.mkdir(PREVIOUS, 0o700)
    for i, p in enumerate(KEEP):
        if os.path.exists(p):
            subprocess.run(["cp", "-a", p, f"{PREVIOUS}/{i}"], check=True)


def _restore_previous() -> None:
    for i, p in enumerate(KEEP):
        if os.path.exists(f"{PREVIOUS}/{i}"):
            _remove(p)
            subprocess.run(["cp", "-a", f"{PREVIOUS}/{i}", p], check=True)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "restart", "sslproxyadmin-agent", "sslproxyadmin-web", "sslproxyadmin-guard", "sslproxyadmin-login"], check=True)


def install() -> int:
    """The body of sslproxyadmin-update.service. It keeps running while both other services restart."""
    version = _saved().get("version", "")
    base = {"version": version, "old": __version__}
    src = os.path.join(WORK, "src")
    try:
        with open(WORK + "/package", "rb") as f, open(WORK + "/package.sig", "rb") as g:
            data, sig = f.read(), g.read()
        if number(version) <= number(__version__):
            raise ReleaseError("only a newer version can be installed")
        files = read_package(data, sig, version)
        _remove(src)
        for n, (b, mode) in files.items():
            p = os.path.join(src, n)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(b)
            os.chmod(p, mode)
        _save_previous()
    except Exception as e:                                      # noqa: BLE001
        for p in (PREVIOUS, src):
            try:
                _remove(p)                                       # a full disk must not stay full
            except OSError:
                pass
        _state(state="failed", error=str(e), **base)
        print(f"update to {version} failed, nothing was changed: {e}", flush=True)
        return 1
    try:
        try:
            r = subprocess.run(["bash", src + "/install.sh", "--upgrade"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
            code, out = r.returncode, r.stdout
        except subprocess.TimeoutExpired as e:
            code, out = 124, (e.stdout or b"") + b"\nthe installation took too long"
        log = re.sub(r"\x1b\[[0-9;]*m", "", out.decode("utf-8", "replace")).strip()
        print(log, flush=True)
        if code:
            try:
                _restore_previous()
                _remove(PREVIOUS)
                back = True
            except Exception as e:                              # noqa: BLE001
                back, log = False, f"{log}\n{e}"
            _state(state="failed", error="\n".join(log.splitlines()[-15:]), restored=back, **base)
            return 1
        _remove(PREVIOUS)
        _state(state="done", **base)
        return 0
    finally:
        for p in (src, WORK + "/package", WORK + "/package.sig"):
            _remove(p)


if __name__ == "__main__":
    sys.exit(install())
