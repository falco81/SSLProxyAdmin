#!/usr/bin/env python3
"""Checks of signed packages with a temporary key."""
import base64
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.dont_write_bytecode = True
from sslproxyadmin import release as r  # noqa: E402


def refuses(fn, *a):
    try:
        fn(*a)
    except r.ReleaseError:
        return True
    return False


with tempfile.TemporaryDirectory() as d:
    key, pub = d + "/k", d + "/p"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True)

    def sign(b):
        with open(d + "/x", "wb") as f:
            f.write(b)
        return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", d + "/x"], capture_output=True, check=True).stdout
    data = r.pack({"install.sh": (b"#!/bin/bash\n", 0o755), "a/b.py": (b"x = 1\n", 0o644)}, "1.2.3")
    s = sign(data)
    assert r.read_package(data, s, "1.2.3", pub)["install.sh"][1] == 0o755
    assert refuses(r.read_package, data, s, "1.2.4", pub) and refuses(r.read_package, data + b"x", s, "1.2.3", pub) and refuses(r.read_package, data, s, "1.2.3")
    t = json.dumps({"product": "sslproxyadmin", "kind": "index", "versions": [{"version": "1.2.3"}, {"version": "1.10.0"}]})
    i = json.dumps({"signed": t, "signature": base64.b64encode(sign(t.encode())).decode()}).encode()
    assert [v["version"] for v in r.read_index(i, pub)] == ["1.10.0", "1.2.3"] and refuses(r.read_index, i.replace(b"1.2.3", b"9.9.9"), pub)
for u in ("http://x", "https://u:p@x/y", "https://x/?q", "ftp://x", ""):
    assert refuses(r.clean_url, u), u
print("ok")
