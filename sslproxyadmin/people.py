"""People in a directory: who it is, whether the account may be used, and the groups. Used by the service that signs visitors in and by tests of connectors."""
from __future__ import annotations

import base64
import re
import time

from . import ldap
from .ldap import Ldap, LdapError, Unreachable, both, chain, either, eq, has, like, no, one

AD = ["sAMAccountName", "userPrincipalName", "displayName", "mail", "userAccountControl", "accountExpires", "msDS-User-Account-Control-Computed", "memberOf", "primaryGroupID", "objectSid"]
LDAP = ["uid", "cn", "displayName", "mail", "memberOf", "shadowExpire", "nsAccountLock", "pwdAccountLockedTime"]
STATES = {"disabled", "expired", "locked", "pw_expired", "pw_change"}


def split(s: str) -> tuple[str, int]:
    m = re.fullmatch(r"(\[[^\]]+\]|[^:]+)(?::(\d+))?", s)
    return m[1].strip("[]"), int(m[2] or 0)


def connect(d: dict, name: str = "", password: str = "", step=lambda *_: None) -> Ldap:
    """Signed in with the account of the connector, or with a given one. The next server is asked only when the one before does not answer."""
    last: LdapError = Unreachable("timeout", "no server is set")
    for s in d["servers"]:
        h, p = split(s)
        c = None
        try:
            c = Ldap(h, p, d["tls"], d["ca"], d["verify"], d["source"] if (":" in d["source"]) == (":" in h) or not re.fullmatch(r"[\d.]+|.*:.*", h) else "")
            step("open", s, c)
            c.bind(name or d["user"], password if name else d["password"])
            return c
        except LdapError as e:
            if c:
                c.close()
            if name and c and not isinstance(e, Unreachable):    # the server answered: this is the answer
                raise
            last = e
            step("failed", s, e)
    raise last


def base(c: Ldap, d: dict) -> str:
    if d["base"]:
        return d["base"]
    e = c.search("", has("objectClass"), ["defaultNamingContext", "namingContexts"], 0)
    b = e and (one(e[0], "defaultNamingContext") or one(e[0], "namingContexts"))
    if not b:
        raise LdapError("base", "the directory does not say where people are")
    return b


def dns(b: str) -> str:
    return ".".join(re.findall(r"(?i)(?:^|,)\s*dc=([^,]+)", b)).lower()


def find(c: Ldap, d: dict, typed: str) -> dict | None:
    """The only account with this name; two of them are nobody."""
    typed = typed.strip()
    if not typed or len(typed) > 256 or re.search(r"[\x00-\x1f\x7f]", typed):
        return None
    b = base(c, d)
    if d["kind"] == "ad":
        m = re.fullmatch(r"([^\\@]+)\\([^\\@]+)", typed)
        if m:
            if d["domain"] and m[1].lower() != d["domain"].lower():
                return None
            f = [eq("sAMAccountName", m[2])]
        elif "@" in typed:
            n, suffix = typed.rsplit("@", 1)
            f = [eq("userPrincipalName", typed)]
            if suffix.lower() == dns(b):
                f.append(eq("sAMAccountName", n))
        else:
            f = [eq("sAMAccountName", typed)]
        who = both(eq("objectClass", "user"), no(eq("objectClass", "computer")))
    else:
        f, who = [eq(d["by"] or "uid", typed)], has("objectClass")
    if d["mail"] and "@" in typed:
        f.append(eq("mail", typed))
    return only(c, d, both(who, either(*f)), b)


def only(c: Ldap, d: dict, f: bytes, b: str) -> dict | None:
    l = c.search(b, f, AD if d["kind"] == "ad" else [*LDAP, *([d["by"]] if d["by"] else [])])
    return l[0] if len(l) == 1 else None


def again(c: Ldap, d: dict, dn: str) -> dict | None:
    l = c.search(dn, has("objectClass"), AD if d["kind"] == "ad" else [*LDAP, *([d["by"]] if d["by"] else [])], 0)
    return l[0] if l else None


def of_cert(c: Ldap, d: dict, cert: dict, by: str) -> dict | None:
    v = cert.get(by)
    if not v:
        return None
    k = {"upn": "userPrincipalName", "mail": "mail", "name": "sAMAccountName"}[by] if d["kind"] == "ad" else {"upn": "mail", "mail": "mail", "name": d["by"] or "uid"}[by]
    who = both(eq("objectClass", "user"), no(eq("objectClass", "computer"))) if d["kind"] == "ad" else has("objectClass")
    return only(c, d, both(who, eq(k, v)), base(c, d))


def person(e: dict, d: dict) -> dict:
    sam = one(e, "sAMAccountName") if d["kind"] == "ad" else one(e, d["by"] or "uid")
    return {"dn": one(e, "dn"), "sam": sam, "upn": one(e, "userPrincipalName") or one(e, "mail"), "name": one(e, "displayName") or one(e, "cn") or sam, "mail": one(e, "mail"), "sid": sid((e.get("objectsid") or [b""])[0])}


def sid(b: bytes) -> str:
    if len(b) < 8 or len(b) != 8 + 4 * b[1]:
        return ""
    return f"S-{b[0]}-{int.from_bytes(b[2:8], 'big')}" + "".join(f"-{int.from_bytes(b[i:i + 4], 'little')}" for i in range(8, len(b), 4))


def state(e: dict, d: dict) -> str:
    """Why the account may not be used, or an empty text."""
    n = lambda k: int(one(e, k) or 0) if re.fullmatch(r"-?\d+", one(e, k) or "0") else 0
    if d["kind"] == "ad":
        if not one(e, "userAccountControl") or n("userAccountControl") & 2:
            return "disabled"                                    # also when the account that looks people up must not see it
        x = n("accountExpires")
        if 0 < x < 0x7FFFFFFFFFFFFFFF and x / 1e7 - 11644473600 < time.time():
            return "expired"
        more = n("msDS-User-Account-Control-Computed")
        return "locked" if more & 0x10 else "pw_expired" if more & 0x800000 else ""
    if one(e, "nsAccountLock").lower() == "true" or one(e, "pwdAccountLockedTime"):
        return "locked"
    return "expired" if n("shadowExpire") > 0 and n("shadowExpire") * 86400 < time.time() else ""


def group(c: Ldap, d: dict, name: str) -> dict | None:
    """A group by its whole name, or by a short one when there is only one such."""
    kinds = eq("objectClass", "group") if d["kind"] == "ad" else either(*(eq("objectClass", x) for x in ("groupOfNames", "groupOfUniqueNames", "posixGroup", "group")))
    attrs = ["cn", "primaryGroupToken"]
    if re.search(r"(?i)^\s*\w+=.*,", name):
        l = c.search(name, kinds, attrs, 0)
    else:
        l = c.search(base(c, d), both(kinds, either(eq("cn", name), *([eq("sAMAccountName", name)] if d["kind"] == "ad" else []))), attrs)
    return l[0] if len(l) == 1 else None


def member(c: Ldap, d: dict, e: dict, name: str) -> bool:
    g = group(c, d, name)
    if not g:
        return False
    dn, me = one(g, "dn"), one(e, "dn")
    if d["kind"] == "ad":
        if one(e, "primaryGroupID") and one(e, "primaryGroupID") == one(g, "primaryGroupToken"):
            return True
        return bool(c.search(me, chain("memberOf", dn), ["cn"], 0))
    if any(x.decode("utf-8", "replace").lower() == dn.lower() for x in e.get("memberof", [])):
        return True
    if c.search(dn, either(eq("member", me), eq("uniqueMember", me), eq("memberUid", one(e, d["by"] or "uid"))), ["cn"], 0):
        return True
    seen, now = {me.lower()}, [me]                               # a group inside a group, these servers do not follow it themselves
    for _ in range(6):
        up = [one(x, "dn") for m in now for x in c.search(base(c, d), either(eq("member", m), eq("uniqueMember", m)), ["cn"], limit=200)]
        now = [x for x in dict.fromkeys(up) if x.lower() not in seen]
        if any(x.lower() == dn.lower() for x in now):
            return True
        seen.update(x.lower() for x in now)
        if not now or len(seen) > 400:
            break
    return False


def groups(c: Ldap, d: dict, e: dict, wanted: list) -> list[str]:
    return [g for g in wanted if member(c, d, e, g)]


def allowed(c: Ldap, d: dict, e: dict, more: list) -> bool:
    """In one of the groups of the connector, and also in one of the groups of the site."""
    return all(not l or any(member(c, d, e, g) for g in l) for l in (d["groups"], more))


def seek_groups(c: Ldap, d: dict, part: str) -> list[dict]:
    kinds = eq("objectClass", "group") if d["kind"] == "ad" else either(*(eq("objectClass", x) for x in ("groupOfNames", "groupOfUniqueNames", "posixGroup", "group")))
    l = c.search(base(c, d), both(kinds, like("cn", part)) if part else kinds, ["cn", "description"], limit=40)
    return sorted(({"dn": one(e, "dn"), "name": one(e, "cn"), "note": one(e, "description")[:120]} for e in l), key=lambda x: x["name"].lower())


# ------------------------------------------------- what is in a certificate

def oid(b: bytes) -> str:
    out, n = [b[0] // 40, b[0] % 40] if b else [], 0
    for x in b[1:]:
        n = n << 7 | x & 127
        if not x & 128:
            out.append(n)
            n = 0
    return ".".join(map(str, out))


def cert(pem: str) -> dict:
    """{upn, mail, name, sid} of a certificate that nginx has already verified. Two different people in one certificate are nobody."""
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    o: dict = {"upn": set(), "mail": set(), "name": set(), "sid": set()}
    try:
        p = ldap.parts(ldap.parts(ldap.parts(base64.b64decode(m[1]))[0][1])[0][1])
        p = p[1:] if p[0][0] == 0xA0 else p
        for _, rdn in ldap.parts(p[4][1]):
            for _, a in ldap.parts(rdn):
                k, v = ldap.parts(a)
                if oid(k[1]) == "2.5.4.3":
                    o["name"].add(v[1].decode("utf-16-be" if v[0] == 0x1E else "utf-8"))
        for tag, x in p[6:]:
            for _, e in ldap.parts(ldap.parts(x)[0][1]) if tag == 0xA3 else []:
                f = ldap.parts(e)
                k, v = oid(f[0][1]), f[-1][1]
                if k == "2.5.29.17":
                    for t, b in ldap.parts(ldap.parts(v)[0][1]):
                        if t == 0x81:
                            o["mail"].add(b.decode("ascii"))
                        elif t == 0x86 and (s := re.fullmatch(r"tag:microsoft\.com,2022-09-14:sid:(S-[\d-]+)", b.decode("latin-1"))):
                            o["sid"].add(s[1])
                        elif t == 0xA0:
                            a, w = ldap.parts(b)
                            if oid(a[1]) == "1.3.6.1.4.1.311.20.2.3":
                                o["upn"].add(ldap.parts(w[1])[0][1].decode("utf-8"))
                elif k == "1.3.6.1.4.1.311.25.2":
                    o["sid"] |= {s.decode() for s in re.findall(rb"S-1-[\d-]+", v)}
    except (LdapError, IndexError, ValueError, TypeError):
        return {}
    return {k: next(iter(v)) if len(v) == 1 else "" for k, v in o.items()} | {"sids": sorted(o["sid"])}
