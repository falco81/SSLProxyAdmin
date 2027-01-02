"""A small client of LDAP: what is needed to find a person in Active Directory or another directory, check the password and the groups.

Filters are put together from parts, never from text, so a name typed by a visitor cannot change their meaning."""
from __future__ import annotations

import contextlib
import re
import socket
import ssl
import time

IN_CHAIN = "1.2.840.113556.1.4.1941"                             # Active Directory: a member also through other groups
MOST = 8 << 20


class LdapError(Exception):
    """code: what the web explains. say: the words of the server."""
    def __init__(self, code: str, say: str = ""):
        super().__init__(say or code)
        self.code, self.say = code, say


class Unreachable(LdapError):
    pass


# ---------------------------------------------------------------------- BER

def ber(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 128:
        return bytes((tag, n)) + body
    l = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((tag, 128 | len(l))) + l + body


def num(n: int, tag: int = 2) -> bytes:
    return ber(tag, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def text(s, tag: int = 4) -> bytes:
    return ber(tag, s if isinstance(s, bytes) else str(s).encode())


def head(b: bytes, at: int = 0) -> tuple[int, int, int] | None:
    """(tag, where the content starts, where it ends), or None when more is needed."""
    if len(b) < at + 2:
        return None
    n, p = b[at + 1], at + 2
    if n & 128:
        k = n & 127
        if not 1 <= k <= 4:
            raise LdapError("protocol", "a wrong length")
        if len(b) < p + k:
            return None
        n, p = int.from_bytes(b[p:p + k], "big"), p + k
    return b[at], p, p + n


def parts(b: bytes, at: int = 0, end: int | None = None) -> list[tuple[int, bytes]]:
    out, end = [], len(b) if end is None else end
    while at < end:
        h = head(b, at)
        if not h or h[2] > end:
            raise LdapError("protocol", "the answer is cut")
        out.append((h[0], b[h[1]:h[2]]))
        at = h[2]
    return out


# ------------------------------------------------------------------ filters

def eq(k: str, v) -> bytes:
    return ber(0xA3, text(k) + text(v))


def both(*f: bytes) -> bytes:
    return ber(0xA0, b"".join(f))


def either(*f: bytes) -> bytes:
    return ber(0xA1, b"".join(f))


def no(f: bytes) -> bytes:
    return ber(0xA2, f)


def has(k: str) -> bytes:
    return text(k, 0x87)


def like(k: str, v: str) -> bytes:
    """Contains the text."""
    return ber(0xA4, text(k) + ber(0x30, text(v, 0x81)))


def chain(k: str, v) -> bytes:
    return ber(0xA9, text(IN_CHAIN, 0x81) + text(k, 0x82) + text(v, 0x83))


# --------------------------------------------------------------- connection

def context(ca: str = "", verify: bool = True) -> ssl.SSLContext:
    c = ssl.create_default_context(cadata=ca or None)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify:
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    return c


class Ldap:
    """One connection. tls: ldaps, starttls or plain."""

    def __init__(self, host: str, port: int = 0, tls: str = "ldaps", ca: str = "", verify: bool = True, source: str = "", timeout: float = 6):
        self.host, self.port, self.n, self.buf = host, port or (636 if tls == "ldaps" else 389), 0, b""
        self.timeout, self.end = timeout, time.monotonic() + timeout
        self.cert, self.version = None, ""
        try:
            self.s = socket.create_connection((host, self.port), timeout, (source, 0) if source else None)
        except socket.gaierror:
            raise Unreachable("dns", f"{host} has no address in DNS") from None
        except (OSError, UnicodeError) as e:
            raise Unreachable("timeout" if isinstance(e, TimeoutError) or "timed out" in str(e) else "refused" if isinstance(e, ConnectionRefusedError) else "unreachable", str(e)) from None
        try:
            if tls == "starttls":
                r = self.ask(ber(0x77, text("1.3.6.1.4.1.1466.20037", 0x80)))[-1][1]
                if self.result(r)[0]:
                    raise LdapError("starttls", self.result(r)[1])
                if self.buf:
                    raise LdapError("protocol", "data before encryption")
            if tls != "plain":
                try:
                    self.s = context(ca, verify).wrap_socket(self.s, server_hostname=host)
                except ssl.SSLCertVerificationError as e:
                    raise LdapError("cert", e.verify_message or str(e)) from None
                except (ssl.SSLError, OSError) as e:
                    raise LdapError("tls", str(e)) from None
                self.version = self.s.version() or ""
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.s.close()

    def read(self) -> tuple[int, int, bytes]:
        """The next message: (number, tag, content)."""
        while True:
            h = head(self.buf)
            if h and h[2] > MOST:
                raise LdapError("protocol", "the answer is too long")
            if h and len(self.buf) >= h[2]:
                body, self.buf = self.buf[h[1]:h[2]], self.buf[h[2]:]
                p = parts(body)
                if h[0] != 0x30 or len(p) < 2 or p[0][0] != 2:
                    raise LdapError("protocol", "this is not LDAP")
                return int.from_bytes(p[0][1], "big"), *p[1]
            left = self.end - time.monotonic()
            if left <= 0:
                raise Unreachable("timeout", "the server did not answer in time")
            self.s.settimeout(left)
            try:
                b = self.s.recv(65536)
            except (TimeoutError, socket.timeout):
                raise Unreachable("timeout", "the server did not answer in time") from None
            except OSError as e:
                raise Unreachable("closed", str(e)) from None
            if not b:
                raise Unreachable("closed", "the server closed the connection")
            self.buf += b

    def ask(self, op: bytes) -> list[tuple[int, bytes]]:
        """Everything that came for one question, the last one is the result."""
        self.n, self.end, out = self.n + 1, time.monotonic() + self.timeout, []
        try:
            self.s.settimeout(self.timeout)
            self.s.sendall(ber(0x30, num(self.n) + op))
        except OSError as e:
            raise Unreachable("closed", str(e)) from None
        while True:
            n, tag, body = self.read()
            if n == 0 and tag == 0x78:
                raise Unreachable("closed", "the server ends the connection")
            if n != self.n:
                continue
            out.append((tag, body))
            if tag not in (0x64, 0x73):                          # an entry, a link to another server
                return out

    @staticmethod
    def result(b: bytes) -> tuple[int, str]:
        p = parts(b)
        if len(p) < 3:
            raise LdapError("protocol", "a wrong result")
        return int.from_bytes(p[0][1], "big"), p[2][1].decode("utf-8", "replace").rstrip("\0")

    def bind(self, name: str, password: str) -> None:
        """An empty password would be an anonymous sign-in, which servers accept for any name."""
        if not name or not password:
            raise LdapError("password", "the name or the password is empty")
        tag, b = self.ask(ber(0x60, num(3) + text(name) + text(password, 0x80)))[-1]
        code, say = self.result(b)
        if tag != 0x61:
            raise LdapError("protocol", "another answer than to a sign-in")
        if code == 49:
            d = re.search(r"data ([0-9a-f]{3,4})", say)
            raise LdapError({"532": "pw_expired", "773": "pw_change", "533": "disabled", "701": "expired", "775": "locked"}.get(d[1] if d else "", "password"), say)
        if code in (8, 13):
            raise LdapError("stronger", say)
        if code:
            raise LdapError("bind", f"{say} ({code})")

    def search(self, base: str, f: bytes, attrs: list, scope: int = 2, limit: int = 2) -> list[dict]:
        """Entries as {name in small letters: [bytes]}, the whole name of an entry is in "dn"."""
        op = ber(0x63, text(base) + num(scope, 10) + num(0, 10) + num(limit) + num(int(self.timeout)) + ber(1, b"\0") + f + ber(0x30, b"".join(text(a) for a in attrs)))
        *l, (tag, b) = self.ask(op)
        code, say = self.result(b)
        if tag != 0x65:
            raise LdapError("protocol", "another answer than to a question")
        if code not in (0, 4, 10) and not (code == 32 and scope == 0):            # 4: more than the limit, 32: no such entry
            raise LdapError("search", f"{say} ({code})")
        out = []
        for tag, b in l:
            if tag == 0x64:
                p = parts(b)
                e: dict = {"dn": [p[0][1]]}
                for _, a in parts(p[1][1]):
                    k, v = parts(a)
                    e[k[1].decode("utf-8", "replace").lower()] = [x for _, x in parts(v[1])]
                out.append(e)
        return out


def one(e: dict, k: str) -> str:
    return (e.get(k.lower()) or [b""])[0].decode("utf-8", "replace")
