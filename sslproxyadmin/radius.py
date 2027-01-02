"""One question to a RADIUS server: may this person in with this code? (RFC 2865, signed as RFC 3579 and the protection against BlastRADIUS say)"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import socket
import struct
import time

CODE = {2: "accept", 3: "reject", 11: "challenge"}


class RadiusError(Exception):
    def __init__(self, code: str, say: str = ""):
        super().__init__(say or code)
        self.code, self.say = code, say


def attr(k: int, v: bytes) -> bytes:
    if len(v) > 253:
        raise RadiusError("long", "a value is too long for RADIUS")
    return bytes((k, len(v) + 2)) + v


def hide(password: bytes, secret: bytes, auth: bytes) -> bytes:
    if len(password) > 128:
        raise RadiusError("long", "the code is too long for RADIUS")
    p, out, last = password + b"\0" * (-len(password) % 16 or (0 if password else 16)), b"", auth
    for i in range(0, len(p), 16):
        last = bytes(a ^ b for a, b in zip(p[i:i + 16], hashlib.md5(secret + last).digest()))     # noqa: S324  given by the protocol
        out += last
    return out


def attrs(b: bytes) -> list[tuple[int, bytes, int]]:
    """(kind, value, where the value starts in the packet)."""
    out, i = [], 20
    while i < len(b):
        if i + 2 > len(b) or b[i + 1] < 2 or i + b[i + 1] > len(b):
            raise RadiusError("protocol", "the answer is broken")
        out.append((b[i], b[i + 2:i + b[i + 1]], i + 2))
        i += b[i + 1]
    return out


def signed(b: bytes, auth: bytes, secret: bytes, must: bool) -> bytes | None:
    """The answer without what is after its end, or None when somebody else made it."""
    n = struct.unpack(">H", b[2:4])[0] if len(b) >= 20 else 0
    if not 20 <= n <= len(b):
        return None
    b = b[:n]
    if not hmac.compare_digest(hashlib.md5(b[:4] + auth + b[20:] + secret).digest(), b[4:20]):     # noqa: S324
        return None
    try:
        ma = [(v, i) for k, v, i in attrs(b) if k == 80]
    except RadiusError:
        return None
    if not ma:
        if must:
            raise RadiusError("unsigned", "the answer has no Message-Authenticator")
        return b
    v, i = ma[0]
    t = b[:4] + auth + b[20:i] + b"\0" * 16 + b[i + 16:]
    return b if len(ma) == 1 and len(v) == 16 and hmac.compare_digest(hmac.new(secret, t, "md5").digest(), v) else None


def split(s: str, port: int) -> tuple[str, int]:
    m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?|([^:]+)(?::(\d+))?|(.+)", s)
    return m[1] or m[3] or m[5], int(m[2] or m[4] or port)


def ask(o: dict, user: str, password: str, state: bytes = b"", visitor: str = "") -> dict:
    """{answer, message, state, server, ms}. The servers are asked one after another, the next one only when the one before is silent."""
    secret, last = o["secret"].encode(), RadiusError("timeout", "no server is set")
    for host in o["servers"]:
        h, port = split(host, 1812)
        try:
            return {**_ask(o, secret, h, port, user, password, state, visitor), "server": host}
        except RadiusError as e:
            if e.code in ("long", "unsigned"):
                raise
            last = RadiusError(e.code, f"{host}: {e.say}")
    raise last


def _ask(o: dict, secret: bytes, host: str, port: int, user: str, password: str, state: bytes, visitor: str) -> dict:
    try:
        fam, _, _, _, to = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    except (OSError, UnicodeError):
        raise RadiusError("dns", "has no address in DNS") from None
    begun, ident, auth = time.monotonic(), os.urandom(1)[0], os.urandom(16)
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        try:
            if o.get("source") and (":" in o["source"]) == (fam == socket.AF_INET6):
                s.bind((o["source"], 0))
            s.connect(to)
        except OSError as e:
            raise RadiusError("unreachable", str(e)) from None
        me = s.getsockname()[0]
        a = attr(1, user.encode()) + attr(2, hide(password.encode(), secret, auth))
        a += attr(4, socket.inet_aton(me)) if fam == socket.AF_INET else attr(95, socket.inet_pton(fam, me.split("%")[0]))
        a += attr(5, struct.pack(">I", 0)) + attr(32, (o.get("nas") or "sslproxyadmin").encode())
        if visitor:
            a += attr(31, visitor.encode()[:253])
        if state:
            a += attr(24, state)
        b = struct.pack(">BBH", 1, ident, 20 + len(a) + 18) + auth + a + bytes((80, 18))
        b += hmac.new(secret, b + b"\0" * 16, "md5").digest()
        foreign = False
        for _ in range(int(o.get("tries") or 2)):
            try:
                s.send(b)
                end = time.monotonic() + float(o.get("timeout") or 4)
                while (left := end - time.monotonic()) > 0:
                    s.settimeout(left)
                    r = s.recv(4096)
                    if len(r) < 20 or r[1] != ident or r[0] not in CODE:
                        continue
                    r = signed(r, auth, secret, o.get("signed", True))
                    if r is None:
                        foreign = True
                        continue
                    l = attrs(r)
                    return {"answer": CODE[r[0]], "message": b" ".join(v for k, v, _ in l if k == 18).decode("utf-8", "replace")[:400], "state": next((v for k, v, _ in l if k == 24), b""), "ms": int((time.monotonic() - begun) * 1000)}
            except (TimeoutError, socket.timeout):
                continue
            except OSError as e:
                raise RadiusError("refused" if isinstance(e, ConnectionRefusedError) else "unreachable", str(e)) from None
    raise RadiusError("secret" if foreign else "timeout", "the answer is signed with another secret" if foreign else "no answer")
