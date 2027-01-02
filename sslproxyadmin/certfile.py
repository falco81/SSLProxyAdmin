"""Certificates from files as people have them: PEM or the binary form, one or many in a file, packages of a whole chain (.p7b)."""
from __future__ import annotations

import base64
import re
import ssl
import subprocess

CERT = re.compile(r"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END (?:TRUSTED |X509 )?CERTIFICATE-----")
P7 = re.compile(r"-----BEGIN (?:PKCS7|CMS|CERTIFICATE CHAIN)-----([A-Za-z0-9+/=\s]+?)-----END")
KEY = re.compile(r"-----BEGIN ([A-Z ]*)PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----", re.S)


def _openssl(*a: str, text: str) -> str:
    try:
        r = subprocess.run(["openssl", *a], input=text, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    return "" if r.returncode else r.stdout


def _pem(der: bytes, name: str) -> str:
    return f"-----BEGIN {name}-----\n" + base64.encodebytes(der).decode() + f"-----END {name}-----\n"


def _package(der: bytes) -> list[str]:
    return CERT.findall(_openssl("pkcs7", "-print_certs", text=_pem(der, "PKCS7")))


def read(data: bytes) -> tuple[list[str], list[str]]:
    """(certificates, private keys) of one file."""
    if b"-----BEGIN" in data:
        t = data.decode("utf-8", "replace")
        certs = CERT.findall(t)
        for m in P7.finditer(t):
            certs += _package(base64.b64decode(re.sub(r"\s", "", m[1]) or "", validate=False))
        return certs, [m[0] for m in KEY.finditer(t)]
    if re.fullmatch(rb"[A-Za-z0-9+/=\s]{100,}", data):           # Base64 without the first and the last line
        try:
            data = base64.b64decode(re.sub(rb"\s", b"", data), validate=True)
        except ValueError:
            return [], []
    if data[:1] != b"\x30":
        return [], []
    one = ssl.DER_cert_to_PEM_cert(data)
    return ([one] if _openssl("x509", "-noout", "-subject", text=one) else _package(data)), []


NAME = re.compile(r"\A#@ name (.+)\n")


def title(pem: str) -> str:
    """The name that people gave to an authority: the first line of its file, outside the certificates."""
    m = NAME.match(pem)
    return m[1].strip() if m else ""


def titled(pem: str, name: str) -> str:
    name = re.sub(r"[\x00-\x1f\x7f]+", " ", name).strip()
    return (f"#@ name {name}\n" if name else "") + NAME.sub("", pem)


def order(l: list[dict]) -> list[int]:
    """Places of certificates from the lowest one up to the root, each followed by the one that issued it."""
    left, out = list(range(len(l))), []
    while left:
        i = next((i for i in left if not any(j != i and l[j]["issuer"] == l[i]["subject"] for j in left)), left[0])
        while i is not None:
            left.remove(i)
            out.append(i)
            i = next((j for j in left if l[j]["subject"] == l[i]["issuer"]), None)
    return out


def missing(l: list[dict], have: list[dict]) -> list[str]:
    """Issuers that are needed for a complete chain of an authority and are not here."""
    names = {x["subject"] for x in [*l, *have]}
    return sorted({x["issuer"] for x in l if x["issuer"] not in names})
